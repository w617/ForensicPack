"""Enterprise health, profiler and installation validation regression checks."""
import datetime as dt
import json
import os
import time

import pytest

from enterprise import evidence_health
from history import HistoryStore
from test_hardening_core import config_for

NOW = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)


def test_recorded_health_full_count_and_latest_tie(tmp_path):
    store = HistoryStore(tmp_path / "history.db")
    config = config_for(tmp_path, tmp_path / "out")
    for run in ("old", "fresh", "broken", "unchecked", "incomplete", "future"):
        store.begin(run, tmp_path, tmp_path / "case", tmp_path / "archive.zip", config)
    with store.connect() as db:
        old = (NOW - dt.timedelta(days=91)).isoformat()
        fresh = (NOW - dt.timedelta(days=5)).isoformat()
        db.execute("UPDATE runs SET status='success',verification='PASS',content_verification='PASS',finished_utc=?", (old,))
        db.execute("UPDATE runs SET finished_utc=? WHERE run_id='fresh'", (fresh,))
        db.execute("UPDATE runs SET finished_utc=? WHERE run_id='future'", ((NOW+dt.timedelta(days=1)).isoformat(),))
        db.execute("UPDATE runs SET content_verification='' WHERE run_id='unchecked'")
        db.execute("UPDATE runs SET status='running/incomplete' WHERE run_id='incomplete'")
        for ident, outcome in (("first", "pass"), ("second", "failed")):
            db.execute("INSERT INTO verification_events VALUES(?,?,?,?,?)", (ident, "broken", fresh, outcome, ""))
    data = evidence_health(store, days=90, now=NOW, limit=2)
    assert data["counts"] == {"Failed": 1, "Review": 2, "Unchecked": 1, "Due": 1, "Current": 1}
    assert data["matches"] == 6 and len(data["rows"]) == 2
    assert {r["run_id"] for r in evidence_health(store, now=NOW, category="Review")["rows"]} == {"future", "incomplete"}
    assert evidence_health(store, now=NOW, category="Failed")["rows"][0]["run_id"] == "broken"
    assert len(evidence_health(store, now=NOW, limit=2, offset=4)["rows"]) == 2


def test_validation_isolated(tmp_path, monkeypatch):
    from validation_suite import validation_suite
    state = tmp_path / "user-state"
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(state))
    store = HistoryStore()
    with store.connect() as db:
        before = list(db.execute("SELECT * FROM runs"))
    report = validation_suite()
    assert os.environ["FORENSICPACK_APPDATA"] == str(state)
    assert report["status"] == "pass" and len(report["checks"]) == 8
    with store.connect() as db:
        assert list(db.execute("SELECT * FROM runs")) == before
    reports = list((state / "Validation").glob("*.json"))
    assert len(reports) == 1 and json.loads(reports[0].read_text())["status"] == "pass"


def test_validation_failure_is_reported(tmp_path, monkeypatch):
    import validation_suite
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    def fail(*args, **kwargs):
        raise ValueError("simulated engine failure")
    monkeypatch.setattr(validation_suite, "complete_case", fail)
    report = validation_suite.validation_suite()
    assert report["status"] == "review"
    assert report["checks"][0]["status"] == "failed"


def test_profile_breakdown(tmp_path):
    from adaptive_zip import profile
    (tmp_path / "data").write_bytes(b"SQLite format 3\0" + b"a" * 200000)
    (tmp_path / "empty").touch()
    result = profile(tmp_path)
    groups = result["signature_breakdown"]
    assert sum(group["source_bytes"] for group in groups.values()) == result["source_bytes"]
    assert sum(group["sampled_bytes"] for group in groups.values()) == result["sampled_bytes"]
    assert groups["SQLite"]["deflate_bytes"] > 0
    assert result["recommendation"] == "Adaptive ZIP"
    assert 0 < result["sample_coverage"] < 1


def test_native_operations_navigation(tmp_path, monkeypatch):
    import tkinter as tk
    from gui import ForensicPackApp
    from tkinter import ttk
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    app.report_callback_exception = lambda *exc: errors.append(exc)
    try:
        app.workspace.show("Operations center")
        book = app.workspace.enterprise
        end = time.monotonic()+3
        while time.monotonic() < end:
            app.update()
            if any(isinstance(w, ttk.Label) and "matching runs" in w.cget("text")
                   for w in book.nametowidget(book.tabs()[0]).winfo_children()):
                break
            time.sleep(.01)
        for tab in book.tabs():
            book.select(tab)
            app.update()
        app.workspace.show("Dashboard")
        app.update()
        app.workspace.show("Operations center")
        app.update()
        app.workspace.show("Packaging")
        app.update()
        assert not errors
    finally:
        app.destroy()


def test_measured_performance_preserves_missing_and_negative_savings(tmp_path):
    from enterprise import measured_performance
    store = HistoryStore(tmp_path / "history.db")
    store.begin("demo", tmp_path, tmp_path / "input", tmp_path / "out.zip",
                config_for(tmp_path, tmp_path / "out"))
    with store.connect() as db:
        data = {"Archive Creation Seconds": 4.5, "Verification Seconds": 8,
                "Archive Hash MiB/s": "unavailable", "Storage Saved Percent": -2}
        db.execute("UPDATE runs SET finished_utc=?,result_json=? WHERE run_id='demo'",
                   (NOW.isoformat(), json.dumps(data)))
    row, = measured_performance(store)["rows"]
    assert row["slowest"] == "Verification Seconds"
    assert row["metrics"]["Storage Saved Percent"] == -2
    assert "Archive Hash MiB/s" not in row["metrics"]
