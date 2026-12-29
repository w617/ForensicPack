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
from provenance import sign_bytes, verify_bytes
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
        pem = path.read_bytes()
        if len(pem) > KEY_LIMIT:
            raise ValueError(f"Workstation key too large: {path.name}")
        fingerprint = public_id(pem)
        keys.setdefault(station_name(path.stem), {})[fingerprint] = path
    return keys


def _decode(value, what):
    try:
        return base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid stored {what} signature") from exc


def _check_signature(raw, signature, key, fingerprint, what, station):
    """Require a valid detached signature from the exact recorded key."""
    try:
        signer = verify_bytes(raw, signature, key)
    except ValueError as exc:
        raise ValueError(f"Stored {what} signature mismatch for {station}") from exc
    if signer != fingerprint:
        raise ValueError(f"Stored {what} signature mismatch for {station}")


def _verify_reports(rows, keys):
    """Reverify stored workstation reports against independently supplied keys."""
    from lab_registry import SCHEMA as REPORT, station_name
    prior = {}
    counts = {}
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
        if not isinstance(body, dict) or set(body) != {"schema", "station", "sequence", "utc", "runs"}:
            raise ValueError("Invalid stored workstation report")
        sequence = body["sequence"]
        if (body["schema"] != REPORT or body["station"] != station or type(sequence) is not int
                or not 0 < sequence < 2**63 or sequence != row["seq"]
                or not isinstance(body["runs"], list) or not body["runs"]):
            raise ValueError("Stored workstation report does not match its registry row")
        if prior.get(station, 0) >= sequence:
            raise ValueError(f"Workstation report sequence is not increasing for {station}")
        prior[station] = sequence
        _check_signature(canonical(body), _decode(envelope["signature"], "report"), key,
                         row["fingerprint"], "workstation report", station)
        counts[station] = counts.get(station, 0) + 1
    return counts

def _verify_dispatch(rows, keys, admin_keys):
    """Reverify assignment requests and receipts. Unavailable administrator keys are reported."""
    from lab_assignment import SCHEMA as REQUEST
    from lab_network import RESULT
    from lab_registry import station_name
    verified = receipts = 0
    unverified = 0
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
                or not isinstance(request["run"], str) or not isinstance(request["job"], str)
                or type(request["issued"]) is not int or type(request["expires"]) is not int):
            raise ValueError("Stored assignment does not match its registry row")
        admin = admin_keys.get(row["admin"])
        if admin is None:
            unverified += 1
        else:
            _check_signature(canonical(request), _decode(envelope["signature"], "assignment"), admin,
                             row["admin"], "assignment", station)
            verified += 1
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
    return verified, receipts, unverified

def _verify_workstations(audit, station_keys, admin_keys):
    """Independently reverify workstation signatures recorded in an administrator-attested audit."""
    keys = _station_keys(station_keys)
    records = {name: audit.get(name, []) for name in ("lab_reports", "lab_contacts", "lab_dispatch")}
    reported = {}
    for name, rows in records.items():
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("station"), str):
                raise ValueError(f"Invalid stored {name} record")
            reported.setdefault(row["station"].upper(), set()).add(row.get("fingerprint"))
    missing = sorted(station for station in reported if station not in keys)
    if missing:
        raise ValueError("Supply an independently trusted public key for workstation(s): " + ", ".join(missing))
    reports = _verify_reports(records["lab_reports"], keys)
    dispatches, receipts, unverified = _verify_dispatch(records["lab_dispatch"], keys, admin_keys)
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
        "assignments_without_administrator_key": unverified,
        "receipts_verified": receipts,
        "stations": detail,
    }

def verify_snapshot(source, initial_public, current_public, expected_head, station_keys=None):
    lab_roles.require("View")
    _identity(source)
    with source.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Snapshot exceeds 64 MiB")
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
                  generated=body["generated"], sha256=hashlib.sha256(data).hexdigest())
    if "audit" in body:
        result["administrator_attested_counts"] = {name: len(entries) for name, entries in body["audit"].items()}
        result["scope"] = "Administrator-attested records. Workstation statements were not independently reverified."
        if station_keys:
            admin_keys = {public_id(initial_public.read_bytes()): initial_public,
                          public_id(current_public.read_bytes()): current_public}
            result["workstation_verification"] = _verify_workstations(body["audit"], station_keys, admin_keys)
            result["scope"] = ("Administrator-attested audit. Workstation report and receipt signatures were "
                               "reverified against separately supplied public keys. Assignment signatures were "
                               "reverified where the administrator key was supplied.")
    return result


def arguments(parser):
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--initial-public", type=Path, required=True, help="Independently trusted initial administrator PEM")
    parser.add_argument("--admin-public", type=Path, required=True, help="Independently trusted current administrator PEM")
    parser.add_argument("--expected-head", required=True, help="Independently retained policy checkpoint")
    parser.add_argument("--station-keys", type=Path, action="append",
                        help="Independently trusted STATION.pem keys, folder or repeated file")


def check(args):
    return verify_snapshot(args.input, args.initial_public, args.admin_public, args.expected_head, args.station_keys)