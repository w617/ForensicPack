"""Regressions for overlapping event times and operator-visible storage failures."""
import json
import sqlite3
import time
import tkinter as tk
from tkinter import ttk

import pytest

from cli import run_cli
from history import HistoryStore, fulltext_search
from lifecycle import set_policy
from local_schedule import tick
from storage_console import health, snapshot
from test_retention_forecast import pack, seed


def test_latest_outcome_wins_ties(tmp_path):
    store = HistoryStore(tmp_path / "history.db")
    seed(store, "one", "CASE1", 12)
    stamp = "2026-12-31T14:00:00.001+00:00"
    record = dict(run="one", media="HOT", root=str(tmp_path / "hot"))
    with store.connect() as db:
        db.execute("CREATE TABLE media_checks(run TEXT, checked TEXT, receipt TEXT)")
        db.execute("CREATE TABLE placements(run TEXT, checked TEXT, receipt TEXT)")
        for index, status in enumerate(["pass", "failed"]):
            db.execute("INSERT INTO verification_events VALUES (?, 'one', ?, ?, '')", (index, stamp, status))
            db.execute("INSERT INTO media_checks VALUES ('one',?,?)", (stamp, json.dumps(
                dict(record, status="verified" if not index else "review"))))
        db.execute("INSERT INTO placements VALUES ('one',?,?)", (stamp, json.dumps(
            dict(record, status="verified", tier="hot"))))
    counts, (replica,) = snapshot(store)
    assert counts == {"failed": 1}
    assert replica["status"] == "review" and replica["tier"] == "hot"
    assert store.search()[0][0]["last_check"] == fulltext_search(store, "CASE1")[0][0]["last_check"] == "failed"
    assert [event["status"] for event in store.events("one")] == ["pass", "failed"]


def test_pause_replication_after_media_change(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "app"))
    store = HistoryStore()
    result = pack(tmp_path, "evidence")
    media = tmp_path / "media"
    media.mkdir()
    label = media / ".forensicpack-media"
    label.write_text("FOUR")
    assert run_cli(["schedule", "replicate", "--name", "copy", "--tier", "cold", "--root", str(media),
                    "--run", result.run_id, "--media", "FOUR"]) == 0
    label.write_text("OTHER")
    attempt = tick(store)
    assert attempt["status"] == "review"
    assert "Wrong storage medium" in attempt["jobs"][0]["results"][0]["error"]
    with store.connect() as db:
        assert db.execute("SELECT state FROM local_schedule").fetchone()[0] == "paused"
        db.execute("UPDATE local_schedule SET due=0")
    assert not tick(store)["jobs"] and list(media.iterdir()) == [label]


def test_report_cli_errors_return_review(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    def busy(**kwargs):
        raise sqlite3.OperationalError("synthetic database busy")
    monkeypatch.setattr("lifecycle.retention_report", busy)
    assert run_cli(["retention-report"]) == 1
    assert "synthetic database busy" in capsys.readouterr().out
    assert run_cli(["tier-forecast", "--case-id", "TEST", "--hot", "a", "A", "--warm", "b", "B",
                    "--cold", "c", "C", "--warm-after", "3", "--cold-after", "2"]) == 1
    assert "REVIEW REQUIRED" in capsys.readouterr().out


def test_review_without_a_replica(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "app"))
    store = HistoryStore()
    case = "EVIDENCE-WITH-A-LONG-CASE-ID-0001"
    seed(store, "one", case, 10)
    set_policy(case, True, "", "hold", store=store)
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        win = health(root)
        root.update()
        frame = win.winfo_children()[0]
        buttons = {b.cget("text"): b for w in frame.winfo_children() for b in w.winfo_children()
                   if isinstance(b, ttk.Button)}
        assert buttons["Verify replica"].instate(["disabled"])
        assert not buttons["Drive health"].instate(["disabled"])
        buttons["Retention review"].invoke()
        end = time.monotonic() + 5
        while not any(isinstance(w, tk.Toplevel) for w in win.winfo_children()) and time.monotonic() < end:
            root.update()
            time.sleep(.01)
        popup = next(w for w in win.winfo_children() if isinstance(w, tk.Toplevel))
        tree = next(w for p in popup.winfo_children() for w in p.winfo_children() if isinstance(w, ttk.Treeview))
        row, = tree.get_children()
        assert tree.set(row, "Case") == case and tree.set(row, "Status") == "held"
    finally:
        root.destroy()
