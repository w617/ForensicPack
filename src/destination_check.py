"""Operator-initiated synthetic transfer checks. Never accept a case, source, or remote key."""
import hashlib
import json
import secrets
import sqlite3
import tempfile
from pathlib import Path

from history import HistoryStore, utc_now
from transfer_profiles import _connection, _resolve, confirm_protocol, load_profile

SIZE = 16 * 1024
# Explicit allowlist. A saved connection also contains credential references.
PUBLIC = ("name", "fingerprint", "backend", "remote", "destination", "tls_mode", "host", "port", "endpoint", "region")
PHASES = {
    "list": "Checking list access",
    "upload": "Uploading synthetic data",
    "download": "Downloading test object",
    "verify": "Checking length and SHA-256",
    "cleanup": "Removing verified test object",
}
ERRORS = {
    "list": "Could not list the destination. Check access, server trust and the saved connection.",
    "upload": "Upload was not confirmed. Check write access and inspect the test path.",
    "download": "Download failed. Check read access and inspect the test path.",
    "verify": "The downloaded length or SHA-256 did not match. No cleanup was attempted.",
    "cleanup": "Readback verified. Cleanup was not confirmed. Inspect the test path.",
}


def _save(store, record, *, new=False):
    """Commit the intended path before a remote write, even if the worker later stops."""
    with store.connect() as db:
        if new:
            db.execute("""CREATE TABLE IF NOT EXISTS destination_checks (
                sequence INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL COLLATE NOCASE, result TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS destination_by_name ON destination_checks(name, sequence)")
            db.execute("INSERT INTO destination_checks(id,name,result) VALUES(?,?,?)",
                       (record["id"], record["name"], json.dumps(record)))
        elif not db.execute("UPDATE destination_checks SET result=? WHERE id=?",
                            (json.dumps(record), record["id"])).rowcount:
            raise RuntimeError("Destination test record is unavailable.")


def check_history(name, expected_fingerprint=None, *, limit=50):
    """Return local diagnostics only. Never connect to a destination to display history."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Choose a history limit between 1 and 500.")
    with HistoryStore().connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='destination_checks'").fetchone():
            return []
        rows = db.execute("SELECT result FROM destination_checks WHERE name=? ORDER BY sequence DESC LIMIT ?",
                          (name, limit)).fetchall()
    if not rows:
        return []
    try:
        profile = _resolve(name, expected_fingerprint, local_only=True)[0]
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, sqlite3.Error):
        profile = None
    result = []
    for row in rows:
        item = json.loads(row[0])
        item["current"] = bool(profile and item["fingerprint"] == profile["fingerprint"]
                               and item["profile_updated"] == profile["updated"]
                               and expected_fingerprint in (None, profile["fingerprint"]))
        result.append(item)
    return result


def latest_check(name, expected_fingerprint):
    records = check_history(name, expected_fingerprint, limit=1)
    return records[0] if records else None


def _unchanged(profile):
    live = load_profile(profile["name"])
    return (live["fingerprint"], live["updated"]) == (profile["fingerprint"], profile["updated"])


def test_destination(name, expected_fingerprint, *, allow_plaintext=False, progress=None):
    """Test the approved profile only. No evidence history, scheduler or package filesystem access."""
    if not expected_fingerprint:
        raise ValueError("Review the saved connection before testing.")
    profile = load_profile(name)
    if expected_fingerprint != profile["fingerprint"]:
        raise ValueError("Connection changed. Review the destination before testing.")
    confirm_protocol(profile, allow_plaintext)
    check_id = secrets.token_hex(16)
    header = b"ForensicPack synthetic destination check\n" + check_id.encode("ascii") + b"\n"
    payload = header + secrets.token_bytes(SIZE - len(header))
    record = {key: profile[key] for key in PUBLIC if key in profile}
    record.update(id=check_id, profile_updated=profile["updated"], status="incomplete",
                  object=f"{profile['remote']}/forensicpack-test-{check_id}/probe.bin",
                  size=SIZE, sha256=hashlib.sha256(payload).hexdigest(), restored_sha256=None,
                  verified=False, cleanup="not_needed", started_utc=utc_now(), finished_utc=None,
                  stage="list", detail="Test incomplete. No upload attempted.")
    store = HistoryStore()
    _save(store, record, new=True)

    def phase(step):
        if progress:
            progress(PHASES[step], 0, 0)
        if not _unchanged(profile):
            raise ValueError("Connection changed during the test.")
        record["stage"] = step
        if step == "upload":
            record.update(cleanup="review", detail="Test incomplete. Inspect the recorded test path.")
        _save(store, record)

    try:
        with _connection(profile["name"], expected_fingerprint, None) as (_, _, connection), \
                tempfile.TemporaryDirectory(prefix="fp-destination-") as work:
            source, restored = Path(work) / "probe.bin", Path(work) / "restored.bin"
            with source.open("xb") as stream:
                stream.write(payload)
            phase("list")
            connection.probe()
            phase("upload")
            try:
                connection.test_upload(check_id, source)
            except FileExistsError:
                record.update(cleanup="not_needed")
                raise
            phase("download")
            connection.test_download(check_id, restored)
            phase("verify")
            if restored.is_symlink() or not restored.is_file():
                raise ValueError("Expected a regular test file.")
            with restored.open("rb") as stream:
                readback = stream.read(SIZE + 1)
            record["restored_sha256"] = hashlib.sha256(readback).hexdigest()
            if len(readback) != SIZE or record["restored_sha256"] != record["sha256"]:
                raise ValueError("Readback mismatch.")
            record.update(verified=True, detail="Readback verified. Confirm cleanup of the test path.")
            phase("cleanup")
            connection.test_cleanup(check_id)
            record["cleanup"] = "removed"
        record.update(status="verified", stage="complete", detail="Upload, download and SHA-256 verified. Test file removed.")
    except (OSError, ValueError, RuntimeError, sqlite3.Error, TypeError, KeyError) as exc:
        # Never persist tool output, connection strings, file paths or credential error text.
        detail = ERRORS[record["stage"]]
        if record["stage"] == "upload" and isinstance(exc, FileExistsError):
            detail = "The generated test path already exists. No overwrite or removal attempted."
        record.update(status="review", detail=detail)
    try:
        current = _unchanged(profile)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, sqlite3.Error):
        current = False
    if not current:
        record.update(status="review", detail="Connection or trust material changed. Review this result and retest.")
    record.update(finished_utc=utc_now())
    _save(store, record)
    return dict(record, current=current)
