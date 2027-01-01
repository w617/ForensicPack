"""Scheduler desktop tests use a private profile and never install services or contact a remote."""
import json
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

import pytest

from cli import build_parser
from gui_components.scheduler_window import (
    _matched_attempt, _output_space, scheduler_workspace, summary, watch_arguments, watch_editor,
)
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


def test_protection_arguments_and_missing_paths():
    fields = ("Name", "watch", "out", "weekly", "2030-01-05 01:10", "")
    base = watch_arguments(*fields)
    assert all(flag not in base for flag in ("--archive-password-file", "--signing-key", "--trusted-public-key"))
    encrypted = watch_arguments(*fields, password_file="private/settings file")
    assert encrypted == base + ["--archive-password-file", "private/settings file"]
    signed = watch_arguments(*fields, signing_key="private.pem", trusted_public_key="trusted.pem")
    assert signed == base + ["--signing-key", "private.pem", "--trusted-public-key", "trusted.pem"]
    parsed = build_parser().parse_args(signed)
    assert parsed.signing_key.name == "private.pem" and parsed.trusted_public_key.name == "trusted.pem"
    assert parsed.archive_password_file is None
    for missing in ({"password_file": ""}, {"password_file": "--bad"}, {"signing_key": "key"},
                    {"trusted_public_key": "public"}, {"trusted_public_key": "", "signing_key": "key"}):
        with pytest.raises(ValueError):
            watch_arguments(*fields, **missing)
    assert _output_space("//lab/share") is None
    assert _output_space(r"\\lab\share") is None


def test_review_delivery_only_matches_pinned_upload():
    item = dict(status="review", transfer_id="1" * 32, manifest_sha256="a" * 64, run_id="run1",
                profile="Lab", fingerprint="b" * 64, remote="Lab:archive")
    profile = dict(remote=item["remote"], fingerprint=item["fingerprint"])
    record = dict(profile, id=item["transfer_id"], manifest=item["manifest_sha256"], run=item["run_id"],
                  operation="send")
    settings = dict(watch=["watch", "out"], protection=dict(password_file="secret-path", signing_key="key-path",
                                                           trusted_public_key="trusted-path"))
    job = dict(settings=json.dumps(settings), result=json.dumps({"status": "review", "deliveries": [item]}),
               due=1800000000, period=3600, state="paused", name="protected", updated="2026")
    _, alert, detail = summary(job)
    assert alert and item["transfer_id"] in detail and "will not retry" in detail
    assert "Encrypted 7z" in detail and "signing enabled" in detail and "-path" not in detail
    profiles = {"Lab": profile}
    assert _matched_attempt(item, profiles, {"id1": record}) == "id1"
    assert _matched_attempt(item, profiles, {"check": dict(record, operation="remote check"), "id1": record}) == "id1"
    for field in ("id", "run", "manifest", "remote", "fingerprint", "operation"):
        assert _matched_attempt(item, profiles, {"id1": dict(record, **{field: "other"})}) is None
    assert _matched_attempt(item, {"Lab": dict(profile, fingerprint="changed")}, {"id1": record}) is None
    assert _matched_attempt(item, {}, {"id1": record}) is None


def test_review_and_legacy_frequency():
    job = dict(settings=json.dumps(dict(watch=["drop", "out"], upload_profile="lab",
                                        upload_remote="lab:bucket", cadence="monthly")),
               result=json.dumps(dict(status="review", error="Mismatch", deliveries=[
                   {"status": "verified"}, {"status": "review"}])),
               due=1800000000, period=2419200, state="paused", name="evidence", updated="2026")
    values, alert, detail = summary(job)
    assert alert and values[1:3] == ("Package + upload", "Monthly")
    assert "1 of 2 verified" in detail and "lab:bucket" in detail and "Mismatch" in detail
    assert "Unencrypted ZIP" in detail and "Unsigned manifest" in detail
    assert frequency(dict(settings="{}", period=3600)) == "Every 1 h"


def test_protection_pickers_and_confirmation(monkeypatch, tmp_path):
    from gui_components import scheduler_window

    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    manager = dict(name="Secure", remote="Secure:training", fingerprint="f" * 64, backend="ftps",
                   tls_mode="explicit", host="localhost", port=21)
    monkeypatch.setattr("transfer_profiles.list_profiles", lambda: [manager])
    def local_result(name, pin):
        assert (name, pin) == (manager["name"], manager["fingerprint"])
        return dict(current=bool(prompts), status="verified", verified=True, cleanup="removed",
                    finished_utc="2026-12-31T12:30:45+00:00")
    monkeypatch.setattr("destination_check.latest_check", local_result)
    paths = [str(tmp_path / name) for name in ("archive.pass", "private.pem", "public.pem")]
    selected = iter(paths)
    monkeypatch.setattr("tkinter.filedialog.askopenfilename", lambda **kw: next(selected))
    prompts, jobs, errors = [], [], []
    app.report_callback_exception = lambda *error: errors.append(error)

    def confirm(_title, text, **kwargs):
        assert kwargs["default"] == "no"
        prompts.append(text)
        return len(prompts) == 2

    def run(_win, read, callback, **kwargs):
        callback(read(), None)

    monkeypatch.setattr(scheduler_window, "_run", run)
    monkeypatch.setattr(scheduler_window, "schedule", jobs.append)
    monkeypatch.setattr(scheduler_window.messagebox, "askyesno", confirm)
    try:
        editor = watch_editor(app, lambda: None)
        app.update()
        panel, = editor.winfo_children()

        def widget(row, col):
            return panel.grid_slaves(row=row, column=col)[0]

        widget(5, 1).invoke()
        for row, value in ((2, "protected"), (3, str(tmp_path / "input")), (4, str(tmp_path))):
            widget(row, 1).insert(0, value)
        widget(10, 1).current(1)
        widget(10, 1).event_generate("<<ComboboxSelected>>")
        app.update()
        assert all(widget(i, j).instate(["disabled"]) for i in (12, 13, 14) for j in (1, 2))
        for i in (12, 13):
            widget(i, 0).invoke()
        review = next(w for w in panel.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Review and enable")
        review.invoke()
        assert not prompts and not jobs
        for i in (12, 13, 14):
            assert widget(i, 1).instate(["readonly"])
            widget(i, 2).invoke()
            assert widget(i, 1).get() == paths[i-12]
        review.invoke()
        assert not jobs and "Encrypted 7z" in prompts[0] and "FTPS" in prompts[0]
        assert "Stale" in prompts[0] and "Review the test result" in prompts[0]
        assert "GiB" in prompts[0] and all(path in prompts[0] for path in paths)
        assert all(widget(i, 1).instate(["readonly"]) for i in (12, 13, 14))
        widget(13, 0).invoke()
        for i in (13, 14):
            assert not widget(i, 1).get() and widget(i, 2).instate(["disabled"])
        review.invoke()
        assert not errors and len(jobs) == 1
        assert "12:30:45 UTC" in prompts[1] and "SHA-256 matched" in prompts[1]
        assert "Unsigned manifest" in prompts[1] and paths[1] not in prompts[1]
        assert str(jobs[0].archive_password_file) == paths[0]
        assert jobs[0].signing_key is None and jobs[0].trusted_public_key is None
    finally:
        app.destroy()


def test_open_transfer_checks_saved_profile_before_highlighting(monkeypatch):
    from gui_components import scheduler_window

    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    events = []
    app.report_callback_exception = lambda *error: events.append(error)
    try:
        data = dict(status="review", transfer_id="a" * 32, run_id="run", remote="Lab:test",
                    profile="Lab", manifest_sha256="f" * 64, fingerprint="1" * 64)
        row = dict(name="daily", started_utc="now", finished_utc=None, status="review",
                   result={"deliveries": [data]})
        profile = dict(fingerprint=data["fingerprint"], remote=data["remote"])
        record = dict(profile, id=data["transfer_id"], run=data["run_id"],
                      manifest=data["manifest_sha256"], operation="send")
        tree = ttk.Treeview(app)
        tree.insert("", "end", iid="attempt")
        transfers = SimpleNamespace(name=tk.StringVar(app), history=tree, profiles={"Lab": profile},
                                    attempts={"attempt": record}, selected=lambda: events.append("selected"))
        app.workspace = SimpleNamespace(transfers=transfers, show=events.append)
        monkeypatch.setattr("local_schedule.reports", lambda **kw: [row])
        monkeypatch.setattr(scheduler_window, "_run", lambda win, read, done, **kw: done(read(), None))
        monkeypatch.setattr(scheduler_window.messagebox, "showwarning", lambda *a, **kw: events.append("warning"))
        monkeypatch.setattr("transfer_profiles.load_profile", lambda name: dict(profile, fingerprint="stale"))
        win = scheduler_window.report_window(app)
        app.update()
        panel, = win.winfo_children()
        link = next(w for group in panel.winfo_children() for w in group.winfo_children()
                    if isinstance(w, ttk.Button) and w.cget("text") == "Open transfer")
        link.invoke()
        assert events == ["warning"] and not tree.selection()
        monkeypatch.setattr("transfer_profiles.load_profile", lambda name: profile)
        link.invoke()
        assert events == ["warning", "Transfers", "selected"]
        assert tree.selection() == ("attempt",) and transfers.name.get() == "Lab"
    finally:
        app.destroy()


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
        assert entries[4].instate(["disabled"]) and destination.instate(["disabled"])
        frequency.set("Custom")
        frequency.event_generate("<<ComboboxSelected>>")
        app.update()
        assert entries[4].instate(["!disabled"])
        frequency.set("Daily")
        frequency.event_generate("<<ComboboxSelected>>")
        app.update()
        assert entries[4].instate(["disabled"])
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
