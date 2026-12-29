"""Portable policy history and optional administrator-attested fleet audit."""
import base64
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path

import lab_roles
from history import HistoryStore, utc_now
from lab_policy import public_id, read_state
from provenance import sign_bytes, verify_bytes
from signed_custody import canonical
from transfer import _identity, publish_new

LIMIT = 64 * 1024 * 1024
SCHEMA = "org.forensicpack.lab-snapshot/v1"


def _audit(db):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    records = {}
    for table, columns in (("lab_reports", "station,seq,fingerprint,received,envelope"),
                           ("lab_contacts", "station,fingerprint,seen,policy"),
                           ("lab_dispatch", "job,station,fingerprint,admin,expires,envelope,outcome,completed,receipt")):
        items = records[table] = []
        if table in tables:
            for row in db.execute(f"SELECT {columns} FROM {table} ORDER BY rowid"):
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


def verify_snapshot(source, initial_public, current_public, expected_head):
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
    return result


def arguments(parser):
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--initial-public", type=Path, required=True, help="Independently trusted initial administrator PEM")
    parser.add_argument("--admin-public", type=Path, required=True, help="Independently trusted current administrator PEM")
    parser.add_argument("--expected-head", required=True, help="Independently retained policy checkpoint")


def check(args):
    return verify_snapshot(args.input, args.initial_public, args.admin_public, args.expected_head)
