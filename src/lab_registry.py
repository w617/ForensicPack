"""Optional offline consolidation of signed, explicitly selected workstation runs."""
import base64
import json
import re
import tempfile

import lab_roles
from history import HistoryStore, utc_now
from provenance import sign_bytes, verify_bytes
from signed_custody import canonical
from transfer import publish_new
from vault import parts

SCHEMA = "org.forensicpack.lab-report/v1"
LIMIT = 8 * 1024 * 1024


def station_name(name):
    if not isinstance(name, str) or not re.fullmatch("[A-Za-z0-9_-]{1,64}", name):
        raise ValueError("Invalid workstation identifier")
    return name.upper()


def export_report(station, runs, key, trusted, output):
    lab_roles.require("Export")
    station = station_name(station)
    entries = []
    for run in dict.fromkeys(runs):
        row, volumes = parts(run)
        entries.append({"run": run, "manifest": row["manifest_sha256"].lower(),
                        "volumes": len(volumes), "status": row["status"],
                        "content_check": row["content_verification"] or "unknown"})
    store = HistoryStore()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS lab_sequences(station TEXT PRIMARY KEY, seq INTEGER)")
        db.execute("INSERT INTO lab_sequences VALUES(?,1) ON CONFLICT(station) DO UPDATE SET seq=seq+1", (station,))
        number = db.execute("SELECT seq FROM lab_sequences WHERE station=?", (station,)).fetchone()[0]
        body = {"schema": SCHEMA, "station": station, "sequence": number, "utc": utc_now(), "runs": entries}
        raw = canonical(body)
        signature = sign_bytes(raw, key)
        fingerprint = verify_bytes(raw, signature, trusted)
        data = canonical({"report": body, "signature": base64.b64encode(signature).decode()})
        if len(data) > LIMIT:
            raise ValueError("Select fewer packages")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        from pathlib import Path
        stage = Path(tmp) / "report"
        stage.write_bytes(data)
        publish_new(stage, output)
    return {"station": station, "sequence": number, "key": fingerprint, "runs": len(entries)}


def ingest(station, path, trusted, *, store=None):
    lab_roles.require("Import")
    station = station_name(station)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    return _accept(station, data, trusted, store)


def _accept(station, data, trusted, store, expected_seq=None):
    if len(data) > LIMIT:
        raise ValueError("Report too large")
    envelope = json.loads(data)
    if set(envelope) != {"report", "signature"} or canonical(envelope) != data:
        raise ValueError("Invalid report envelope")
    body = envelope["report"]
    fingerprint = verify_bytes(canonical(body), base64.b64decode(envelope["signature"], validate=True), trusted)
    validate_report(body, station, expected_seq)
    with (store or HistoryStore()).connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS lab_reports(
            station TEXT, seq INTEGER, fingerprint TEXT, received TEXT, envelope BLOB,
            PRIMARY KEY(station,seq))""")
        prior = db.execute("SELECT seq,fingerprint FROM lab_reports WHERE station=? ORDER BY seq DESC LIMIT 1",
                           (station,)).fetchone()
        from lab_policy import authorize
        managed = authorize(db, station, fingerprint)
        if expected_seq is not None and not managed:
            raise ValueError("Managed policy required")
        if prior and ((not managed and prior["fingerprint"] != fingerprint) or prior["seq"] >= body["sequence"]):
            raise ValueError("Station key changed or sequence already superseded")
        db.execute("INSERT INTO lab_reports VALUES(?,?,?,?,?)",
                   (station, body["sequence"], fingerprint, utc_now(), data))
    return {"station": station, "sequence": body["sequence"], "key": fingerprint, "accepted": len(body["runs"])}


def validate_report(body, station, expected_seq=None):
    """Apply the same format checks to an authenticated report on ingest and offline replay."""
    if (not isinstance(body, dict) or set(body) != {"schema", "station", "sequence", "utc", "runs"}
            or body["schema"] != SCHEMA or body["station"] != station or type(body["sequence"]) is not int
            or not 0 < body["sequence"] < 2**63 or not isinstance(body["runs"], list) or not body["runs"]):
        raise ValueError("Invalid workstation report")
    if expected_seq is not None and body["sequence"] != expected_seq:
        raise ValueError("Report filename sequence mismatch")
    seen = set()
    for item in body["runs"]:
        if (not isinstance(item, dict) or set(item) != {"run", "manifest", "volumes", "status", "content_check"}
                or not re.fullmatch("[0-9a-f]{64}", item["manifest"])
                or type(item["volumes"]) is not int or not 0 < item["volumes"] < 2**63
                or any(not isinstance(item[k], str) or not item[k].isprintable() or not 1 <= len(item[k]) <= 128
                       for k in ("run", "status", "content_check")) or item["run"] in seen):
            raise ValueError("Invalid or duplicate package entry")
        seen.add(item["run"])


def register(*, store=None):
    lab_roles.require("View")
    with (store or HistoryStore()).connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lab_reports'").fetchone():
            return []
        latest = {}
        for row in db.execute("SELECT * FROM lab_reports ORDER BY station,seq DESC"):
            for item in json.loads(row["envelope"])["report"]["runs"]:
                latest.setdefault((row["station"], item["run"]), dict(item, station=row["station"],
                                  sequence=row["seq"], received=row["received"], key=row["fingerprint"]))
        return list(latest.values())


def collect(inbox, keys, *, store=None):
    """Read signed STATION.SEQUENCE.json reports from a designated drop folder."""
    lab_roles.require("Import")
    from pathlib import Path
    from transfer import _identity
    from lab_policy import status
    from stat import S_ISREG
    store = store or HistoryStore()
    inbox, keys = Path(inbox), Path(keys)
    if not status(store)["managed"]:
        raise ValueError("Initialize managed lab policy before collection")
    for root in (inbox, keys):
        _identity(root)
        if not root.is_dir():
            raise ValueError("Require separate report and public key directories")
    if keys.resolve().is_relative_to(inbox.resolve()) or inbox.resolve().is_relative_to(keys.resolve()):
        raise ValueError("Isolate public keys from the inbox")
    results = []
    pending = []
    for path in inbox.iterdir():
        if path.suffix != ".json":
            continue
        match = re.fullmatch(r"([A-Z0-9_-]{1,64})\.([1-9][0-9]{0,18})\.json", path.name)
        if not match:
            results.append({"file": path.name, "status": "review"})
            continue
        pending.append((match[1], int(match[2]), path))
    blocked = set()
    for station, seq, path in sorted(pending):
        try:
            if station in blocked:
                raise ValueError("Earlier report needs review")
            key = keys / (station + ".pem")
            if not S_ISREG(_identity(path)[2]) or seq >= 2**63:
                raise ValueError("Invalid report file")
            with path.open("rb") as stream:
                data = stream.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError("Report too large")
            with store.connect() as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lab_reports'").fetchone():
                    prior = db.execute("SELECT envelope FROM lab_reports WHERE station=? AND seq=?",
                                       (station, seq)).fetchone()
                    if prior:
                        if prior[0] != data:
                            raise ValueError("Conflicting copy")
                        continue
            if not S_ISREG(_identity(key)[2]):
                raise ValueError("Invalid workstation key")
            report = _accept(station, data, key, store, seq)
            results.append({**report, "status": "accepted"})
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError):
            blocked.add(station)
            results.append({"file": path.name, "status": "review"})
    return {"reports": results, "status": "review" if any(r["status"] == "review" for r in results) else "pass"}
