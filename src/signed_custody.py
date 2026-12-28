"""Additive, independently verifiable custody attestations.

One independently trusted RSA/ECDSA public key per chain; local unsigned notes
remain separate. A separately retained head digest is needed to detect truncation.
"""
import base64
import hashlib
import json
import os
from pathlib import Path

from history import HistoryStore, utc_now
from provenance import sign_bytes, verify_bytes

SCHEMA = "org.forensicpack.signed-custody/v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def fields(sender, recipient, purpose):
    values = [v.strip() for v in (sender, recipient, purpose)]
    if any(not v or len(v) > 250 or not v.isprintable() for v in values):
        raise ValueError("Enter 1–250 printable characters in each custody field")
    if values[0].casefold() == values[1].casefold():
        raise ValueError("Specify distinct custodians")
    return values


def verify_chain(entries, trusted_public_key, *, expected_head=None):
    if not isinstance(entries, list) or not entries:
        raise ValueError("No signed custody events")
    previous, binding, fingerprint = None, None, None
    for index, entry in enumerate(entries, 1):
        if set(entry) != {"event", "signature"}:
            raise ValueError("Invalid custody envelope")
        event = entry["event"]
        required = {"schema", "sequence", "previous", "run_id", "manifest_sha256", "recorded_utc",
                    "sender", "recipient", "purpose"}
        if set(event) != required or event["schema"] != SCHEMA or event["sequence"] != index:
            raise ValueError("Invalid custody event schema or sequence")
        if event["previous"] != previous:
            raise ValueError("Custody chain link mismatch")
        current = (event["run_id"], event["manifest_sha256"])
        if binding is not None and current != binding:
            raise ValueError("Custody run or manifest binding changed")
        binding = current
        fields(event["sender"], event["recipient"], event["purpose"])
        if not isinstance(event["manifest_sha256"], str) or len(event["manifest_sha256"]) != 64:
            raise ValueError("Invalid manifest binding")
        int(event["manifest_sha256"], 16)
        signer = verify_bytes(canonical(event), base64.b64decode(entry["signature"], validate=True),
                                   trusted_public_key)
        if fingerprint and signer != fingerprint:
            raise ValueError("Signer key changed within the chain")
        fingerprint = signer
        previous = digest(entry)
    if expected_head is not None and previous != expected_head.lower():
        raise ValueError("Custody head does not match separately retained checkpoint")
    return {"status": "signature_verified", "events": len(entries), "head_sha256": previous,
            "run_id": binding[0], "manifest_sha256": binding[1], "trusted_key_sha256": fingerprint,
            "completeness": "checkpoint_matched" if expected_head else "not_established",
            "scope": "Operator-key attestations; no recipient countersignature or certificate identity claim"}


def _table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS signed_custody (
        run_id TEXT NOT NULL, sequence INTEGER NOT NULL, envelope TEXT NOT NULL,
        PRIMARY KEY (run_id, sequence))""")


def _entries(db, run_id):
    return [json.loads(row[0]) for row in db.execute(
        "SELECT envelope FROM signed_custody WHERE run_id=? ORDER BY sequence", (run_id,))]


def record_signed(run_id, sender, recipient, purpose, signing_key, trusted_public_key, *, store=None, expected_head=None):
    store = store or HistoryStore()
    sender, recipient, purpose = fields(sender, recipient, purpose)
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _table(db)
        row = db.execute("SELECT finished_utc,manifest_sha256,manifest_path FROM runs WHERE run_id=?",
                         (run_id,)).fetchone()
        if not row or not row[0] or not row[1] or not row[2]:
            raise ValueError("Select a finished run with a retained manifest")
        manifest = hashlib.sha256(Path(row[2]).read_bytes()).hexdigest()
        if manifest != row[1].lower():
            raise ValueError("Retained manifest does not match the history digest")
        entries = _entries(db, run_id)
        previous = None
        if expected_head is not None and not entries:
            raise ValueError("No prior chain matches the supplied checkpoint")
        if entries:
            report = verify_chain(entries, trusted_public_key, expected_head=expected_head)
            if report["run_id"] != run_id or report["manifest_sha256"] != manifest:
                raise ValueError("Existing custody binding mismatch")
            previous = report["head_sha256"]
        event = {"schema": SCHEMA, "sequence": len(entries) + 1, "previous": previous,
                 "run_id": run_id, "manifest_sha256": manifest, "recorded_utc": utc_now(),
                 "sender": sender, "recipient": recipient, "purpose": purpose}
        raw = canonical(event)
        entry = {"event": event, "signature": base64.b64encode(sign_bytes(raw, signing_key)).decode("ascii")}
        report = verify_chain([*entries, entry], trusted_public_key)
        db.execute("INSERT INTO signed_custody VALUES (?, ?, ?)", (run_id, event["sequence"],
                                                                  canonical(entry).decode("utf-8")))
        return report


def check_local(run_id, trusted_public_key, *, store=None, expected_head=None):
    store = store or HistoryStore()
    with store.connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='signed_custody'").fetchone():
            raise ValueError("No signed custody events")
        entries = _entries(db, run_id)
    report = verify_chain(entries, trusted_public_key, expected_head=expected_head)
    row = store.get(run_id)
    if (not row["manifest_path"] or not row["manifest_sha256"]
            or report["manifest_sha256"] != row["manifest_sha256"].lower()
            or hashlib.sha256(Path(row["manifest_path"]).read_bytes()).hexdigest() != report["manifest_sha256"]):
        raise ValueError("Signed chain differs from the retained manifest")
    if report["run_id"] != run_id:
        raise ValueError("Custody run mismatch")
    return report, entries


def export_signed(run_id, output, trusted_public_key, *, store=None, expected_head=None):
    report, entries = check_local(run_id, trusted_public_key, store=store, expected_head=expected_head)
    # Exclusive output: never replace an original or previously exported receipt.
    with Path(output).open("xb") as stream:
        stream.write(canonical(entries))
        stream.flush()
        os.fsync(stream.fileno())
    return report


def verify_export(path, trusted_public_key, expected_head=None):
    return verify_chain(json.loads(Path(path).read_bytes()), trusted_public_key, expected_head=expected_head)
