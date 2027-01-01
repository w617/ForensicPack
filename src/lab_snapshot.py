"""Portable policy history and optional administrator-attested fleet audit."""
import base64
import hashlib
import json
import re
import sqlite3
import stat
import tempfile
from pathlib import Path

import lab_roles
from history import HistoryStore, utc_now
from lab_policy import public_id, read_state
from provenance import sign_bytes, verify_bytes, verify_pem
from signed_custody import canonical
from transfer import _identity, publish_new

LIMIT = 64 * 1024 * 1024
KEY_LIMIT = 16384
SCHEMA = "org.forensicpack.lab-snapshot/v1"


def _audit(db):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    queries = (
        ("lab_reports", "SELECT station,seq,fingerprint,received,envelope FROM lab_reports ORDER BY rowid"),
        ("lab_contacts", "SELECT station,fingerprint,seen,policy FROM lab_contacts ORDER BY rowid"),
        ("lab_dispatch", "SELECT job,station,fingerprint,admin,expires,envelope,outcome,completed,"
                          "receipt FROM lab_dispatch ORDER BY rowid"),
    )
    records = {}
    for table, query in queries:
        items = records[table] = []
        if table in tables:
            for row in db.execute(query):
                items.append({k: json.loads(v) if isinstance(v, bytes) else v for k, v in dict(row).items()})
    return records


def export_snapshot(output, private, public, expected_head, include_reports=False, *, store=None):
    lab_roles.require("Administer")
    lab_roles.require("Export")
    lab_roles.require("View")
    with (store or HistoryStore()).connect() as db:
        db.execute("BEGIN")
        state = read_state(db)
        if not expected_head or state.get("head") != expected_head:
            raise ValueError("Require current independent policy head")
        history = [{"event": json.loads(raw), "signature": base64.b64encode(signature).decode("ascii")}
                   for raw, signature in db.execute("SELECT event,signature FROM lab_changes ORDER BY seq")]
        body = dict(schema=SCHEMA, generated=utc_now(), head=expected_head, history=history)
        if include_reports:
            body["audit"] = _audit(db)
    raw = canonical(body)
    signature = sign_bytes(raw, private)
    if verify_bytes(raw, signature, public) != state["administrator"]:
        raise ValueError("Active administrator signature required")
    data = canonical(dict(body=body, signature=base64.b64encode(signature).decode("ascii")))
    if len(data) > LIMIT:
        raise ValueError("Snapshot exceeds 64 MiB")
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        stage = Path(directory) / "snapshot"
        stage.write_bytes(data)
        if stage.read_bytes() != data:
            raise ValueError("Snapshot readback mismatch")
        publish_new(stage, output)
    return dict(head=expected_head, sha256=hashlib.sha256(data).hexdigest(), includes_audit=include_reports)


def _key_paths(station_keys):
    """Expand independently supplied key files and folders into PEM paths."""
    paths = []
    for value in station_keys:
        value = Path(value)
        _identity(value)
        mode = value.lstat().st_mode
        if stat.S_ISDIR(mode):
            for entry in sorted(value.iterdir()):
                if entry.suffix.lower() != ".pem":
                    raise ValueError(f"Unexpected file in workstation key folder: {entry.name}")
                paths.append(entry)
        elif stat.S_ISREG(mode):
            if value.suffix.lower() != ".pem":
                raise ValueError(f"Workstation keys must be PEM files: {value.name}")
            paths.append(value)
        else:
            raise ValueError(f"Unsupported workstation key path: {value}")
    if not paths:
        raise ValueError("Supply at least one workstation public key")
    return paths


def _station_keys(station_keys):
    """Map uppercase station names to supplied keys. File stems name the workstation."""
    from lab_registry import station_name
    keys = {}
    for path in _key_paths(station_keys):
        _identity(path)
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"Not a regular workstation key: {path.name}")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", path.stem):
            raise ValueError(f"Invalid workstation key name: {path.name}")
        with path.open("rb") as stream:
            pem = stream.read(KEY_LIMIT + 1)
        if len(pem) > KEY_LIMIT:
            raise ValueError(f"Workstation key too large: {path.name}")
        fingerprint = public_id(pem)
        keys.setdefault(station_name(path.stem), {})[fingerprint] = pem
    return keys


def _decode(value, what):
    try:
        return base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid stored {what} signature") from exc


def _check_signature(raw, signature, key, fingerprint, what, station):
    """Require a valid detached signature from the exact recorded key."""
    try:
        signer = verify_pem(raw, signature, key)
    except ValueError as exc:
        raise ValueError(f"Stored {what} signature mismatch for {station}") from exc
    if signer != fingerprint:
        raise ValueError(f"Stored {what} signature mismatch for {station}")


def _verify_reports(rows, keys):
    """Reverify stored workstation reports against independently supplied keys."""
    from lab_registry import station_name, validate_report
    prior = {}
    counts = {}
    packages = set()
    for row in rows:
        station = station_name(row["station"])
        if station not in keys:
            raise ValueError(f"Supply an independently trusted public key for workstation {station}")
        key = keys[station].get(row["fingerprint"])
        if key is None:
            raise ValueError(f"Supply the recorded public key for workstation {station}")
        envelope = row["envelope"]
        if not isinstance(envelope, dict) or set(envelope) != {"report", "signature"}:
            raise ValueError("Invalid stored workstation report")
        body = envelope["report"]
        sequence = row["seq"]
        if type(sequence) is not int:
            raise ValueError("Stored workstation report does not match its registry row")
        if prior.get(station, 0) >= sequence:
            raise ValueError(f"Workstation report sequence is not increasing for {station}")
        prior[station] = sequence
        _check_signature(canonical(body), _decode(envelope["signature"], "report"), key,
                         row["fingerprint"], "workstation report", station)
        validate_report(body, station, sequence)
        packages.update((station, row["fingerprint"], item["run"], item["manifest"]) for item in body["runs"])
        counts[station] = counts.get(station, 0) + 1
    return counts, packages


def _verify_dispatch(rows, keys, admin_keys, periods, packages):
    """Require an authorized administrator and an independently signed report for every assignment."""
    from lab_assignment import SCHEMA as REQUEST
    from lab_network import RESULT
    from lab_registry import station_name
    receipts = 0
    jobs = set()
    for row in rows:
        station = station_name(row["station"])
        if station not in keys:
            raise ValueError(f"Supply an independently trusted public key for workstation {station}")
        envelope = row["envelope"]
        if not isinstance(envelope, dict) or set(envelope) != {"request", "signature"}:
            raise ValueError("Invalid stored assignment")
        request = envelope["request"]
        if (not isinstance(request, dict)
                or set(request) != {"schema", "station", "key", "run", "manifest", "issued", "expires", "job"}
                or request["schema"] != REQUEST or request["station"] != station
                or request["key"] != row["fingerprint"] or request["job"] != row["job"]
                or request["expires"] != row["expires"]
                or not re.fullmatch(r"[0-9a-f]{64}", request["manifest"])
                or not isinstance(request["run"], str) or not re.fullmatch("[0-9a-f]{32}", request["job"])
                or request["job"] in jobs or type(request["issued"]) is not int or type(request["expires"]) is not int
                or not 0 < request["expires"] - request["issued"] <= 86400):
            raise ValueError("Stored assignment does not match its registry row")
        jobs.add(request["job"])
        admin = admin_keys.get(row["admin"])
        if admin is None:
            raise ValueError("Assignment administrator absent from signed policy history")
        start, end = periods[row["admin"]]
        enrolled, retired = periods[row["fingerprint"]]
        if max(start, enrolled) >= min(end, retired):
            raise ValueError("Assignment keys were never active together")
        _check_signature(canonical(request), _decode(envelope["signature"], "assignment"), admin,
                         row["admin"], "assignment", station)
        if (station, row["fingerprint"], request["run"], request["manifest"]) not in packages:
            raise ValueError("Missing signed report for assigned package")
        receipt = row["receipt"]
        if receipt is None:
            continue
        if not isinstance(receipt, dict) or set(receipt) != {"result", "signature"}:
            raise ValueError("Invalid stored integrity receipt")
        result = receipt["result"]
        if (not isinstance(result, dict)
                or set(result) != {"schema", "station", "job", "status", "request_sha256"}
                or result["schema"] != RESULT or result["station"] != station or result["job"] != row["job"]
                or result["status"] != row["outcome"] or result["status"] not in ("pass", "review")
                or result["request_sha256"] != hashlib.sha256(canonical(envelope)).hexdigest()):
            raise ValueError("Stored integrity receipt does not match its assignment")
        key = keys[station].get(row["fingerprint"])
        if key is None:
            raise ValueError(f"Supply the recorded public key for workstation {station}")
        _check_signature(canonical(result), _decode(receipt["signature"], "receipt"), key,
                         row["fingerprint"], "integrity receipt", station)
        receipts += 1
    return len(jobs), receipts


def _historical_keys(events, original):
    """Index only replayed authority transitions. A recovery reserve cannot sign assignments."""
    admins = {public_id(original): original}
    enrolled = set()
    active = {}
    periods = {}
    for event in events:
        action, key, seq = event["action"], event["key"], event["sequence"]
        station = event["station"]
        if action == "reserve":
            continue
        if action in ("rotate-admin", "recover-admin"):
            admins[key] = event["public"].encode("ascii")
        if action in ("enroll", "rotate"):
            enrolled.add((station, key))
        # read_state has already verified transitions, unique keys and station names.
        # The administrator occupies the slot with station=None.
        if station in active:
            periods[active.pop(station)][1] = seq
        if action != "revoke":
            active[station] = key
            periods[key] = [seq, len(events) + 1]
    return admins, enrolled, periods


def _verify_workstations(records, station_keys, events, original):
    """Independently reverify workstation signatures recorded in an administrator-attested audit."""
    keys = _station_keys(station_keys)
    admins, enrolled, periods = _historical_keys(events, original)
    reported = {}
    for name, rows in records.items():
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("station"), str):
                raise ValueError(f"Invalid stored {name} record")
            station, fingerprint = row["station"].upper(), row["fingerprint"]
            if (station, fingerprint) not in enrolled:
                raise ValueError("Workstation key was never enrolled for this station in signed policy history")
            reported.setdefault(station, set()).add(fingerprint)
    missing = sorted(station for station in reported if station not in keys)
    if missing:
        raise ValueError("Supply an independently trusted public key for workstation(s): " + ", ".join(missing))
    if not records["lab_reports"]:
        raise ValueError("Audit contains no signed workstation reports")
    reports, packages = _verify_reports(records["lab_reports"], keys)
    dispatches, receipts = _verify_dispatch(records["lab_dispatch"], keys, admins, periods, packages)
    contacts = {}
    for row in records["lab_contacts"]:
        if row.get("fingerprint") not in keys.get(row["station"].upper(), {}):
            raise ValueError(f"Stored contact key is not among the supplied keys for {row['station']}")
        contacts[row["station"].upper()] = contacts.get(row["station"].upper(), 0) + 1
    detail = {}
    for station, fingerprints in sorted(reported.items()):
        detail[station] = {
            "reports": reports.get(station, 0),
            "contacts": contacts.get(station, 0),
            "supplied_keys": len(keys.get(station, {})),
            "recorded_keys": len([f for f in fingerprints if f]),
        }
    return {
        "reports_verified": sum(reports.values()),
        "assignments_verified": dispatches,
        "assignments_without_administrator_key": 0,
        "assignments_without_completion": dispatches - receipts,
        "receipts_verified": receipts,
        "stations": detail,
    }


def verify_snapshot(source, initial_public, current_public, expected_head, station_keys=None, *, snapshot_sha256=None):
    lab_roles.require("View")
    _identity(source)
    with source.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Snapshot exceeds 64 MiB")
    digest = hashlib.sha256(data).hexdigest()
    if snapshot_sha256 is not None and digest != snapshot_sha256.lower():
        raise ValueError("Snapshot digest mismatch")
    envelope = json.loads(data)
    if set(envelope) != {"body", "signature"} or canonical(envelope) != data:
        raise ValueError("Invalid snapshot")
    body = envelope["body"]
    signer = verify_bytes(canonical(body), base64.b64decode(envelope["signature"], validate=True), current_public)
    if body["schema"] != SCHEMA or not expected_head or body["head"] != expected_head:
        raise ValueError("Policy checkpoint mismatch")
    # Replay only data through a fresh local schema. Never run statements from a snapshot.
    original = initial_public.read_bytes()
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE lab_authority(pem BLOB,head TEXT)")
        db.execute("CREATE TABLE lab_changes(seq INTEGER PRIMARY KEY,event BLOB,signature BLOB)")
        db.execute("INSERT INTO lab_authority VALUES(?,?)", (original, expected_head))
        for i, event in enumerate(body["history"], 1):
            db.execute("INSERT INTO lab_changes VALUES(?,?,?)", (i, canonical(event["event"]),
                       base64.b64decode(event["signature"], validate=True)))
        state = read_state(db)
    finally:
        db.close()
    if signer != state["administrator"]:
        raise ValueError("Snapshot signer is not the active administrator")
    result = dict(status="verified", initial=public_id(original), administrator=signer,
                  policy_head=state["head"], stations=state["stations"], events=len(state["events"]),
                  generated=body["generated"], sha256=digest, digest_pinned=snapshot_sha256 is not None,
                  scope="Policy history only. No audit records are included.")
    if station_keys is not None and "audit" not in body:
        raise ValueError("Workstation verification requires an audit with signed reports")
    if "audit" in body:
        from lab_network import completion_state
        audit = body["audit"]
        if (not isinstance(audit, dict) or set(audit) != {"lab_reports", "lab_contacts", "lab_dispatch"}
                or any(not isinstance(rows, list) for rows in audit.values())):
            raise ValueError("Missing or invalid audit sections")
        for row in audit["lab_dispatch"]:
            if completion_state(row["outcome"], row["completed"], row["receipt"]) == "incomplete":
                raise ValueError("Inconsistent assignment outcome, completion time or signed receipt")
        result["administrator_attested_counts"] = {name: len(entries) for name, entries in body["audit"].items()}
        result["scope"] = "Administrator-attested records. Workstation statements were not independently reverified."
        if station_keys is not None:
            result["workstation_verification"] = _verify_workstations(audit, station_keys, state["events"], original)
            result["scope"] = ("Replayed administrator history and reverified every report, assignment and completed "
                               "receipt. Contact records and server times are administrator-attested only. "
                               "Signatures cannot establish completeness, trusted timing or present package integrity.")
    return result


def arguments(parser):
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--initial-public", type=Path, required=True, help="Independently trusted initial administrator PEM")
    parser.add_argument("--admin-public", type=Path, required=True, help="Independently trusted current administrator PEM")
    parser.add_argument("--expected-head", required=True, help="Independently retained policy checkpoint")
    parser.add_argument("--snapshot-sha256", help="Independently retained SHA-256 of this exact export")
    parser.add_argument("--station-keys", type=Path, action="append",
                        help="Independently trusted STATION.pem keys, folder or repeated file")


def check(args):
    return verify_snapshot(args.input, args.initial_public, args.admin_public, args.expected_head, args.station_keys,
                           snapshot_sha256=args.snapshot_sha256)
