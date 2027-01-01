"""Scheduler desktop tests use a private profile and never install services or contact a remote."""
import json
import time
import tkinter as tk
from tkinter import ttk

import pytest

from cli import build_parser
from gui_components.scheduler_window import scheduler_workspace, summary, watch_arguments
from local_schedule import schedule
from schedule_calendar import frequency


def test_insecure_schedule_requires_separate_consent(monkeypatch):
    from gui_components.transfers_window import confirm_scheduled_ftp
    profile = dict(name="lab", remote="lab:test", fingerprint="3" * 64, backend="ftp", host="localhost", port=21)
    args = watch_arguments("lab", "watch", "out", "daily", "2030-01-05 01:10", "", profile)
    prompts = []

    def confirm(title, text, **kw):
        assert "every run" in text and "localhost:21" in text and kw["default"] == "no"
        prompts.append(title)
        return len(prompts) == 2

    monkeypatch.setattr("tkinter.messagebox.askyesno", confirm)
    assert not confirm_scheduled_ftp(None, profile, args)
    for backend in ("sftp", "s3", "ftps"):
        assert confirm_scheduled_ftp(None, dict(profile, backend=backend), args)
    assert len(prompts) == 1 and "--allow-plaintext-ftp" not in args
    assert confirm_scheduled_ftp(None, profile, args)
    assert "--allow-plaintext-ftp" in args and profile["fingerprint"] in args


@pytest.mark.parametrize("cadence", ["daily", "weekly", "monthly", "custom"])
def test_editor_pins_confirmed_destination(cadence):
    confirm = dict(name="lab", remote="lab:test", fingerprint="3" * 64)
    inputs = ("intake", "watch", "out", cadence, "2030-01-05 01:10", "120")
    parse = build_parser().parse_args
    args = parse(watch_arguments(*inputs, profile=confirm, chunked=True))
    assert args.cadence == cadence
    assert args.every == (120 if cadence == "custom" else 86400)
    assert args.upload_profile == "lab" and args.upload_fingerprint == confirm["fingerprint"]
    assert args.chunked
    local = parse(watch_arguments(*inputs))
    assert local.upload_profile is None and local.upload_fingerprint is None and not local.chunked
    with pytest.raises(ValueError):
        watch_arguments(*inputs, chunked=True)


def test_editor_rejects_invalid_intervals():
    for invalid in ("", "-200", "59", "31536001", "60.2"):
        with pytest.raises(ValueError):
            watch_arguments("Name", "input", "output", "custom", "2030-01-05 01:10", invalid)


def test_review_and_legacy_frequency():
    job = dict(settings=json.dumps(dict(watch=["drop", "out"], upload_profile="lab",
                                        upload_remote="lab:bucket", cadence="monthly")),
               result=json.dumps(dict(status="review", error="Mismatch", deliveries=[
                   {"status": "verified"}, {"status": "review"}])),
               due=1800000000, period=2419200, state="paused", name="evidence", updated="2026")
    values, alert, detail = summary(job)
    assert alert and values[1:3] == ("Package + upload", "Monthly")
    assert "1 of 2 verified" in detail and "lab:bucket" in detail and "Mismatch" in detail
    assert frequency(dict(settings="{}", period=3600)) == "Every 1 h"


def test_scheduler_workspace_compact(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    monkeypatch.setattr("gui_components.scheduler_window.messagebox.askyesno", lambda *a, **kw: True)
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    app.report_callback_exception = lambda *err: errors.append(err)

    def children(widget):
        for child in widget.winfo_children():
            yield child
            yield from children(child)

    def button(window, text):
        return next(w for w in children(window) if isinstance(w, ttk.Button) and w.cget("text") == text)

    def until(check):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            app.update()
            assert not errors
            if check():
                return
            time.sleep(.01)
        raise AssertionError("Scheduler did not refresh")

    try:
        app.geometry("780x520")
        app.update()
        view = scheduler_workspace(app, app)
        tree = next(w for w in children(view) if isinstance(w, ttk.Treeview))
        until(lambda: button(view, "Refresh").instate(["!disabled"]))
        assert not tree.get_children()
        button(view, "Schedule packaging").invoke()
        app.update()
        editor = next(w for w in app.winfo_children() if isinstance(w, tk.Toplevel))
        entries = [w for w in children(editor) if isinstance(w, ttk.Entry) and not isinstance(w, ttk.Combobox)]
        frequency, destination = [w for w in children(editor) if isinstance(w, ttk.Combobox)]
        assert entries[1].instate(["readonly"]) and entries[2].instate(["readonly"])
        assert entries[-1].instate(["disabled"]) and destination.instate(["disabled"])
        frequency.set("Custom")
        frequency.event_generate("<<ComboboxSelected>>")
        app.update()
        assert entries[-1].instate(["!disabled"])
        frequency.set("Daily")
        frequency.event_generate("<<ComboboxSelected>>")
        app.update()
        assert entries[-1].instate(["disabled"])
        edit_paths = next(w for w in children(editor)
                          if isinstance(w, ttk.Checkbutton) and "manually" in w.cget("text"))
        edit_paths.invoke()
        assert all(e.instate(["!readonly", "!disabled"]) for e in entries[1:3])
        for widget, value in zip(entries, ("evidence", str(tmp_path / "input"), str(tmp_path / "delivery"))):
            widget.insert(0, value)
        edit_paths.invoke()
        assert entries[1].instate(["readonly"]) and entries[1].get() == str(tmp_path / "input")
        button(editor, "Review and enable").invoke()
        until(lambda: not editor.winfo_exists() and tree.get_children())
        assert tree.item(tree.get_children()[0], "values")[2] == "Daily"
        assert all(button(view, label).winfo_ismapped() for label in ("Calendar", "Pause", "Reports", "Service setup"))
        for title, state in (("Pause", "Paused"), ("Resume", "Enabled")):
            button(view, title).invoke()
            until(lambda: tree.item(tree.get_children()[0], "values")[4] == state)
        assert len(schedule(build_parser().parse_args(["schedule", "list"]))["schedules"]) == 1
        button(view, "Reports").invoke()
        until(lambda: any(isinstance(w, ttk.Label) and "No recorded attempts" in w.cget("text") for w in children(app)))
        view.destroy()
        app.update()
        assert not errors
    finally:
        app.destroy()
