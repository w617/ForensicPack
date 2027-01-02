"""Durable local exceptions. Never retain command lines, network responses or tracebacks."""
import csv
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import subprocess
import tempfile
import uuid
from contextlib import contextmanager

from history import HistoryStore, utc_now
from transfer import _identity, native_path, publish_new

_COLUMNS = ("id", "utc", "phase", "state", "severity", "code", "error_type", "os_code", "path",
            "run_id", "transfer_id", "bytes_done", "detail", "action", "acknowledged_utc")
_SEVERITIES = ("critical", "error", "warning", "info")
_SENSITIVE = re.compile(
    r"(?i)(?:FP1:|-----BEGIN |\b(?:[a-z]+://|bearer\s|authorization\s*:)|"
    r"(?:pass(?:word|phrase|wd)?|secret|token|signature|api[_-]?key|access[_-]?key|credential|invitation)"
    r"\s*(?:['\"]?\s*[:=]|\s+\S+)|(?:aws_secret_access_key|private key)|"
    r"(?:\b(?:rclone|ssh|7z)\b.*(?:--config| -p\S+)|\bAKIA[A-Z0-9]{16}\b))"
)


def _text(value):
    text = str(value or "")
    if _SENSITIVE.search(text):
        return "[redacted]"
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


def _identifier(value):
    return str(value) if value and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", str(value)) else ""


def _classify(error):
    number = getattr(error, "errno", None)
    message = str(error).lower()
    if isinstance(error, InterruptedError) or type(error).__name__ in ("JobCancelled", "JobSkipped"):
        return "CANCELLED", "Operation cancelled.", "Reconcile partial results before retrying."
    if isinstance(error, TimeoutError):
        return "TIMEOUT", "Operation timed out.", "Check connectivity and confirm the recipient's last result."
    if isinstance(error, PermissionError):
        return "ACCESS_DENIED", "Access denied.", "Check read access and write protection without changing the source."
    if isinstance(error, FileExistsError) or "collision" in message or "already exists" in message:
        return "COLLISION", "Destination already exists or names conflict.", "Choose a new, separate destination."
    if isinstance(error, FileNotFoundError):
        return "MISSING", "File or folder unavailable.", "Confirm the path, mount and device identity."
    if number in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)) or "insufficient free" in message:
        return "NO_SPACE", "Insufficient available space.", "Check destination and temporary storage capacity."
    if number == errno.ENAMETOOLONG:
        return "PATH_LIMIT", "Path exceeds a filesystem limit.", "Review path compatibility and choose a shorter destination."
    if isinstance(error, ConnectionError):
        return "DISCONNECTED", "The connection closed.", "Compare transfer records before starting another copy."
    if isinstance(error, sqlite3.Error):
        return "DATABASE", "Local records unavailable.", "Check the application data location and available space."
    if "declined" in message:
        return "DECLINED", "The package was declined or approval expired.", "Confirm recipient consent before a new attempt."
    if "unconfirmed" in message or "verified package saved" in message or "recipient confirmed" in message:
        return "UNCONFIRMED", "Delivery or receipt needs reconciliation.", "Compare receipt IDs before sending again."
    if "changed" in message or "unstable" in message:
        return "CHANGED", "A recorded file or setting changed.", "Verify source identity and saved connection settings."
    if any(word in message for word in ("mismatch", "sha-256", "sha256", "readback", "digest", "verification failed")):
        return "INTEGRITY", "Integrity check failed.", "Preserve both copies and review hashes before retrying."
    if "certificate" in message or "invitation" in message or "trust" in message:
        return "TRUST", "Identity or pairing check failed.", "Confirm the intended recipient and trust material."
    match = re.search(r"(?:rclone )?exit (\d{1,4})\b", message)
    if match:
        return "TRANSFER_EXIT", f"Transfer helper exited with code {match[1]}.", "Check network access and saved settings."
    if isinstance(error, OSError):
        return "IO_ERROR", "Operating system error.", "Check media health, access and storage availability."
    return "REVIEW", "Operation did not complete.", "Review the related job and its audit log."


def _init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS exception_events(
        id TEXT PRIMARY KEY, utc TEXT NOT NULL, phase TEXT NOT NULL, state TEXT NOT NULL,
        severity TEXT NOT NULL, code TEXT NOT NULL, error_type TEXT NOT NULL,
        os_code TEXT NOT NULL, path TEXT NOT NULL, run_id TEXT NOT NULL,
        transfer_id TEXT NOT NULL, bytes_done INTEGER NOT NULL,
        detail TEXT NOT NULL, action TEXT NOT NULL, acknowledged_utc TEXT NOT NULL,
        retry_path TEXT NOT NULL, retry_identity TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS exception_utc ON exception_events(utc DESC)")


def _fields(phase, error, *, path="", run_id="", severity="error", code="", action="", bytes_done=0,
            transfer_id="", state="failed", retry_identity="", private=False, os_code=None, error_type=""):
    classified, detail, remedy = _classify(error)
    if not private and not isinstance(error, (OSError, subprocess.SubprocessError)):
        detail = _text(error)[:2048] or detail
    if os_code is None:
        os_code = getattr(error, "winerror", None) or getattr(error, "errno", None)
    if os_code is None and isinstance(error, BaseException) and error.__cause__ is not None:
        cause = error.__cause__
        os_code = getattr(cause, "winerror", None) or getattr(cause, "errno", None)
    if state == "failed":
        state = {"CANCELLED": "cancelled", "DECLINED": "declined", "UNCONFIRMED": "unconfirmed"}.get(classified, state)
    if state in ("cancelled", "declined") and severity == "error":
        severity = "warning"
    if severity not in _SEVERITIES:
        severity = "error"
    if not error_type and isinstance(error, BaseException):
        error_type = type(error).__name__
    shown = _text(path)
    retry_path = str(path) if retry_identity and shown == str(path) and Path(path).is_absolute() else ""
    return dict(utc=utc_now(), phase=_text(phase)[:200], state=_identifier(state), severity=severity,
                code=_identifier(code) or classified, error_type=_identifier(error_type),
                os_code=str(os_code) if isinstance(os_code, int) else "", path=shown,
                run_id=_identifier(run_id), transfer_id=_identifier(transfer_id),
                bytes_done=max(0, min(int(bytes_done or 0), (1 << 63) - 1)), detail=detail, action=_text(action) or remedy,
                acknowledged_utc="", retry_path=retry_path, retry_identity=str(retry_identity) if retry_path else "")


def _insert(row):
    event_id = uuid.uuid4().hex
    with HistoryStore().connect() as db:
        _init(db)
        db.execute("""INSERT INTO exception_events VALUES
            (:id,:utc,:phase,:state,:severity,:code,:error_type,:os_code,:path,:run_id,
             :transfer_id,:bytes_done,:detail,:action,:acknowledged_utc,:retry_path,:retry_identity)""",
                   dict(row, id=event_id))
    return event_id


def record(phase, error, **fields):
    """Return the event ID or an empty string. A logging fault must not mask a job failure."""
    try:
        event_id = _insert(_fields(phase, error, **fields))
        if isinstance(error, BaseException):
            vars(error)["_fp_recorded"] = True
        return event_id
    except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError):
        if sys.stderr is not None:
            try:
                print("ForensicPack could not save the exception. Check local history storage.", file=sys.stderr)
            except (ValueError, OSError):
                pass
        return ""


def _filter(query, severity, status):
    severity, status = severity.lower(), status.lower()
    if severity not in (*_SEVERITIES, "all") or status not in ("all", "open", "acknowledged", "pending"):
        raise ValueError("Unsupported exception filter.")
    literal = query.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    where = r""" WHERE (:severity='all' OR severity=:severity)
        AND (:status='all' OR (:status='open' AND acknowledged_utc='')
             OR (:status='acknowledged' AND acknowledged_utc!='') OR (:status='pending' AND state='pending'))
        AND (:q='%%' OR (id||' '||phase||' '||state||' '||code||' '||error_type||' '||os_code||' '||
             path||' '||run_id||' '||transfer_id||' '||detail||' '||action) LIKE :q ESCAPE '\')"""
    return where, {"severity": severity, "status": status, "q": "%" + literal + "%"}


def _rows(db, where, args, *, page=False):
    cols = ",".join(_COLUMNS)
    if page:
        cols += ",(retry_path!='' AND retry_identity!='') AS retryable"
    sql = f"SELECT {cols} FROM exception_events" + where + " ORDER BY utc DESC, rowid DESC"  # nosec B608
    if page:
        sql += " LIMIT :lim OFFSET :off"
    return db.execute(sql, args)


def search(query="", severity="all", status="all", limit=200, offset=0):
    where, args = _filter(query, severity, status)
    args.update(lim=max(1, min(500, int(limit))), off=max(0, int(offset)))
    with HistoryStore().connect() as db:
        _init(db)
        db.execute("BEGIN")
        total = db.execute("SELECT COUNT(*) FROM exception_events" + where, args).fetchone()[0]  # nosec B608
        return [dict(r, retryable=bool(r["retryable"])) for r in _rows(db, where, args, page=True)], total


def get(event_id):
    with HistoryStore().connect() as db:
        _init(db)
        row = db.execute("SELECT * FROM exception_events WHERE id=?", (event_id,)).fetchone()
    if row is None:
        raise ValueError("Unknown exception record.")
    return dict(row, retryable=bool(row["retry_path"] and row["retry_identity"]))


def acknowledge(event_id):
    """Review annotation only. Never change package status or authorize a retry."""
    with HistoryStore().connect() as db:
        _init(db)
        if not db.execute("""UPDATE exception_events SET acknowledged_utc=? WHERE id=?
                             AND acknowledged_utc='' AND state!='pending'""", (utc_now(), event_id)).rowcount:
            raise ValueError("Record pending, unavailable or already acknowledged.")


def _cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "@", "-", "＝", "＋", "＠", "－")):
        return "'" + value
    return value


def export(path, query="", severity="all", status="all"):
    """Stream a filtered snapshot and publish it without replacing another file."""
    from vault import check_destinations
    where, args = _filter(query, severity, status)
    path = native_path(path)
    fmt = path.suffix.lower()
    if fmt not in (".csv", ".json") or ".." in path.parts or ":" in path.name:
        raise ValueError("Choose a new .csv or .json report path.")
    parents = {node: _identity(node)[:2] for node in reversed(path.parents)}
    if path.exists() or path.is_symlink():
        raise FileExistsError(path)
    store = HistoryStore()
    check_destinations(store, [path])
    count = 0
    with store.connect() as db, tempfile.TemporaryDirectory(dir=path.parent, prefix=".fp-report-") as tmp:
        _init(db)
        stage = Path(tmp) / "report"
        with stage.open("x", encoding="utf-8", newline="") as out:
            if fmt == ".csv":
                writer = csv.writer(out, quoting=csv.QUOTE_ALL)
                writer.writerow(_COLUMNS)
            else:
                out.write("[")
            for row in _rows(db, where, args):
                if fmt == ".csv":
                    writer.writerow([_cell(value) for value in row])
                else:
                    out.write((",\n" if count else "") + json.dumps(dict(row), ensure_ascii=True))
                count += 1
            if fmt == ".json":
                out.write("]\n")
            out.flush()
            os.fsync(out.fileno())
        if any(before != _identity(node)[:2] for node, before in parents.items()):
            raise ValueError("Report destination changed during export.")
        check_destinations(store, [path])
        publish_new(stage, path)
    return count


class _Attempt:
    """Commit a pending marker before I/O and replace it with a sanitized failure on error."""

    def __init__(self, phase, run_id, transfer_id, path):
        self.phase = phase
        self.step = ""
        self.run_id = run_id
        self.transfer_id = transfer_id
        self.path = path
        self.bytes_done = 0
        self.id = _insert(_fields(phase, "Transfer started. Completion has not been recorded.",
                                  run_id=run_id, transfer_id=transfer_id, path=path, code="PENDING",
                                  severity="warning", state="pending",
                                  action="Check active transfers and both receipts before retrying."))

    def checkpoint(self, step, *, transfer_id=None, run_id=None):
        if transfer_id:
            self.transfer_id = _identifier(transfer_id)
        if run_id:
            self.run_id = _identifier(run_id)
        self.step = step
        with HistoryStore().connect() as db:
            updated = db.execute("""UPDATE exception_events SET phase=?, run_id=?, transfer_id=?, bytes_done=?
                                    WHERE id=? AND state='pending'""",
                                 (self.label, self.run_id, self.transfer_id, self.bytes_done, self.id))
            if updated.rowcount != 1:
                raise RuntimeError("Transfer history marker missing.")

    @property
    def label(self):
        return f"{self.phase} / {self.step}" if self.step else self.phase

    def observe(self, progress):
        def update(phase, done, total):
            # Only application labels. A remote helper's arbitrary messages are never accepted.
            if phase in ("Connecting to receiver", "Waiting for recipient approval", "Sender checking package",
                         "Review incoming package", "Checking package", "Recipient verifying saved files",
                         "Verifying copy", "Sending package", "Receiving package", "Preparing volume",
                         "Verified volumes", "Uploading", "Reading back"):
                self.step = phase
            if phase in ("Sending package", "Receiving package", "Uploading", "Reading back"):
                self.bytes_done = max(self.bytes_done, done)
            if progress:
                progress(phase, done, total)
        return update

    def finish(self, error):
        with HistoryStore().connect() as db:
            if error is None:
                changed = db.execute("DELETE FROM exception_events WHERE id=? AND state='pending'", (self.id,))
            else:
                fields = _fields(self.label, error, run_id=self.run_id, transfer_id=self.transfer_id,
                                 path=self.path, bytes_done=self.bytes_done, private=True)
                changed = db.execute("""UPDATE exception_events SET utc=:utc, phase=:phase, state=:state,
                    severity=:severity, code=:code, error_type=:error_type, os_code=:os_code, run_id=:run_id,
                    transfer_id=:transfer_id, bytes_done=:bytes_done, detail=:detail, action=:action,
                    acknowledged_utc='' WHERE id=:id AND state='pending'""", dict(fields, id=self.id))
            if changed.rowcount != 1:
                raise RuntimeError("Transfer history marker missing.")


@contextmanager
def attempt(phase, *, run_id="", transfer_id="", path=""):
    """A hard exit leaves a pending record. Do not guess whether remote bytes arrived."""
    try:
        marker = _Attempt(phase, _identifier(run_id), _identifier(transfer_id), path)
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise RuntimeError("Transfer stopped. Cannot save the pending record in local history.") from exc
    try:
        yield marker
    except Exception as exc:
        try:
            marker.finish(exc)
        except (sqlite3.Error, OSError, ValueError, RuntimeError):
            raise RuntimeError("Transfer failed and the error record could not be saved. Review both endpoints.") from exc
        vars(exc)["_fp_recorded"] = True
        raise
    else:
        try:
            marker.finish(None)
        except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
            raise RuntimeError("Operation finished but the history update failed. Check receipts before retrying.") from exc
