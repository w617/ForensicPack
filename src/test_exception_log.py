"""Exception history, non-destructive exports and file-free network diagnostics."""
import csv
import errno
import json
import sqlite3
from threading import Event

import pytest

import direct_transfer as direct
import exception_log as log
from history import HistoryStore
from test_direct_transfer import receiver
from test_direct_package import make_run, quiet


def test_review_retains_details_and_private_retry_metadata(tmp_path):
    path = tmp_path / "α %.pdf"
    path.write_text("unchanged")
    event = log.record("Reading", PermissionError(errno.EACCES, "denied"), path=path, run_id="r1",
                       retry_identity="internal-file-identity", bytes_done=15)
    assert event
    rows, total = log.search("α %", "Error", "Open")
    row, = rows
    assert total == 1 and row["os_code"] == str(errno.EACCES)
    assert row["bytes_done"] == 15 and row["retryable"] and row["code"] == "ACCESS_DENIED"
    assert "retry_identity" not in row and log.get(event)["retry_identity"] == "internal-file-identity"
    assert log.get(event)["retry_path"] == str(path)
    log.acknowledge(event)
    assert log.search(status="open") == ([], 0)
    assert log.search(status="acknowledged")[0][0]["acknowledged_utc"]
    with pytest.raises(ValueError):
        log.acknowledge(event)
    with pytest.raises(ValueError):
        log.get("missing")
    assert path.read_text() == "unchanged"


def test_filtered_snapshot_exports_are_exclusive_and_formula_safe(tmp_path):
    path = tmp_path / "trial.json"
    csv_path = tmp_path / "trial.csv"
    log.record("Other", "skip this row", severity="info")
    log.record("=test()", ValueError("+1"), severity="warning", action=" @untrusted()",
               path=tmp_path / "example", retry_identity="private-retry-metadata")
    assert log.export(path, severity="warning") == log.export(csv_path, severity="warning") == 1
    event, = json.loads(path.read_text(encoding="utf-8"))
    assert event["phase"] == "=test()" and event["detail"] == "+1"
    assert "retry_identity" not in event and "retry_path" not in event
    with csv_path.open(encoding="utf-8", newline="") as source:
        row, = csv.DictReader(source)
        assert row["phase"] == "'=test()" and row["detail"] == "'+1" and row["action"] == "' @untrusted()"
    for name in (path, csv_path):
        saved = name.read_bytes()
        assert b"private-retry-metadata" not in saved
        with pytest.raises(FileExistsError):
            log.export(name)
        assert name.read_bytes() == saved
    with pytest.raises(ValueError):
        log.export(tmp_path / "bad.txt")
    with pytest.raises(ValueError):
        log.export(tmp_path / "case:report.json")
    with pytest.raises(ValueError):
        log.export(HistoryStore().path.parent / "hidden.json")
    with pytest.raises(ValueError):
        log.search(status="bogus")


def test_redacted_diagnostics_and_search_literals(tmp_path):
    secret = "synthetic-private-value"
    for source in ("password=", "Authorization: ", "ftp://user:", "FP1:", "api_key: ", "--token "):
        log.record("Copy", RuntimeError(source + secret), action=source + secret)
    log.record("read_file", ValueError("Path inaccessible"))
    assert log.search("_")[1] == 1
    assert log.search("%")[1] == 0
    assert log.search("x%' OR 1=1 --")[1] == 0
    rows, count = log.search(offset=1, limit=3)
    assert len(rows) == 3 and count == 7 and all(row["detail"] == "[redacted]" for row in rows)
    assert secret.encode() not in HistoryStore().path.read_bytes()


def test_transfer_marker_survives_hard_exit_and_success_leaves_no_error():
    with log.attempt("Remote send", run_id="run"):
        assert log.search(status="pending")[1] == 1
    assert log.search() == ([], 0)
    with pytest.raises(SystemExit):
        with log.attempt("Remote send", run_id="run") as marker:
            marker.checkpoint("Validating", transfer_id="a" * 32)
            raise SystemExit(1)
    event, = log.search(status="pending")[0]
    assert event["transfer_id"] == "a" * 32 and event["state"] == "pending"
    assert "Validating" in event["phase"] and event["run_id"] == "run"
    with pytest.raises(ValueError, match="pending"):
        log.acknowledge(event["id"])


def test_direct_decline_and_cancellation_are_retained_without_invitation(tmp_path):
    run = make_run(tmp_path)
    dest = tmp_path / "inbox"
    dest.mkdir()
    with receiver(dest, lambda *_: False) as (invite, task, _):
        with pytest.raises(ValueError, match="declined"):
            direct.send(run, invite, progress=quiet, cancel=Event())
        with pytest.raises(ValueError, match="declined"):
            task.result(5)
    events, total = log.search(run)
    assert total == 2 and events[0]["transfer_id"] == events[1]["transfer_id"]
    assert all(e["state"] == "declined" and e["severity"] == "warning" for e in events)
    assert invite.encode() not in HistoryStore().path.read_bytes()
    cancel = Event()
    cancel.set()
    with pytest.raises(InterruptedError):
        direct.send(run, invite, progress=quiet, cancel=cancel)
    assert log.search()[0][0]["state"] == "cancelled"
    assert not list(dest.iterdir()) and not direct.recent()


def test_direct_partial_byte_count_on_transport_fault(tmp_path):
    run = make_run(tmp_path)
    dest = tmp_path / "inbox"
    dest.mkdir()

    def interrupt(phase, done, total):
        if phase == "Sending package" and done:
            raise ConnectionError("untrusted-text-never-log-this")

    with receiver(dest) as (invite, task, _):
        with pytest.raises(ConnectionError):
            direct.send(run, invite, progress=interrupt, cancel=Event())
        with pytest.raises(OSError):
            task.result(5)
    row, = log.search("Direct send")[0]
    assert row["code"] == "DISCONNECTED" and row["bytes_done"] > 0
    assert "Sending package" in row["phase"] and row["run_id"] == run
    assert b"untrusted-text-never-log-this" not in HistoryStore().path.read_bytes()
    assert not list(dest.iterdir()) and not direct.recent()


def test_saved_profile_and_raw_remote_errors_without_credential_values(tmp_path):
    from transfer_profiles import run_profile
    from remote_storage import remote_copy

    run = make_run(tmp_path)
    with pytest.raises(ValueError):
        run_profile("no-such-profile", run, expected_fingerprint="unused")

    def fail(*args):
        raise RuntimeError("synthetic-secret-no-logging")

    fail.pins = ["test"]
    with pytest.raises(RuntimeError, match="synthetic"):
        remote_copy(run, None, "lab:test", connection=fail)
    rows, total = log.search("Remote send")
    assert total == 2 and all(r["run_id"] == run for r in rows)
    assert len(rows[0]["transfer_id"]) == 32
    assert b"synthetic-secret-no-logging" not in HistoryStore().path.read_bytes()


def test_logging_failures_stop_transfer_or_explain_reconciliation(monkeypatch, capsys):
    def fail(*_):
        raise sqlite3.OperationalError("test-error")

    with monkeypatch.context() as patch:
        patch.setattr(log, "_insert", fail)
        assert log.record("scan", ValueError("Synthetic")) == ""
        assert "could not save" in capsys.readouterr().err
        with pytest.raises(RuntimeError, match="pending record"):
            with log.attempt("Direct receive"):
                pytest.fail("Network I/O must not start after logging failed")
    monkeypatch.setattr(log._Attempt, "finish", fail)
    with pytest.raises(RuntimeError, match="error record") as caught:
        with log.attempt("Remote send"):
            raise PermissionError("saved as cause")
    assert isinstance(caught.value.__cause__, PermissionError)
    assert log.search(status="pending")[1] == 1
