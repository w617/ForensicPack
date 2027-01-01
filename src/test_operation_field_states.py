"""Conditional options in the Operations dialog. No jobs or services are started."""
import tkinter as tk
from tkinter import ttk

import pytest

from operations import inactive_fields, operations


@pytest.mark.parametrize("command,values,locked", [
    ("schedule", {"action": "watch", "cadence": "daily", "at_utc": "2030-01-01 12:00"},
     {"every", "delay", "chunked"}),
    ("schedule", {"action": "watch", "upload_profile": "Lab", "cadence": "custom", "delay": "30"}, {"at_utc"}),
    ("schedule", {"action": "remote", "cadence": "monthly"}, {"every"}),
    ("scheduler-service", {"action": "plan"}, {"apply"}),
    ("scheduler-service", {"action": "register"}, set()),
    ("tape-library", {"action": "status"}, {"drive", "slot", "barcode", "exclusive_control"}),
    ("tape-library", {"action": "reconcile"}, {"drive", "slot", "barcode"}),
    ("tape-library", {"action": "load"}, set()),
    ("lab-policy", {"action": "status"}, {"admin_key", "admin_public", "station", "station_key", "reason"}),
    ("lab-policy", {"action": "revoke"}, {"station_key", "expected_head"}),
    ("lab-succession", {"action": "reserve"}, {"successor_key"}),
])
def test_inactive_fields(command, values, locked):
    assert inactive_fields(command, values) == locked


@pytest.fixture
def desktop(monkeypatch):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    calls, errors = [], []
    root.report_callback_exception = lambda *args: errors.append(args)
    monkeypatch.setattr("operations.messagebox.showerror", lambda *a, **k: errors.append(a))
    monkeypatch.setattr("operations.run_isolated", lambda *args: calls.append(args[1]))

    def dialog(command, **options):
        win = operations(root, command, **options)
        root.update()
        panel, = win.winfo_children()
        _, _, form, bar, _ = panel.winfo_children()
        fields = {w.cget("text").removesuffix(" *"): form.grid_slaves(row=w.grid_info()["row"], column=1)[0]
                  for w in form.winfo_children() if isinstance(w, ttk.Label)}
        return fields, next(w for w in bar.winfo_children() if isinstance(w, ttk.Button))
    try:
        yield dialog, calls
        assert not errors
    finally:
        root.destroy()


def choose(widget, value):
    widget.set(value)
    widget.event_generate("<<ComboboxSelected>>")
    widget.update()


def test_watch_dependencies(desktop, monkeypatch):
    dialog, calls = desktop
    monkeypatch.setattr("transfer_profiles.list_profiles", lambda: [{"name": "Training"}])
    fields, run = dialog("schedule", first_run="2030-01-01 12:00",
                         preset={"name": "Demo", "watch": "intake|delivery", "every": "3600"})
    first, delay = fields["First run UTC"], fields["Delay (seconds)"]
    interval = fields["Interval (seconds)"]
    chunks = fields["64 MiB chunks (keep history DB)"]
    assert delay.instate(["disabled"]) and chunks.instate(["disabled"])
    first.delete(0, "end")
    assert delay.instate(["!disabled"])
    delay.insert(0, "90")
    assert first.instate(["disabled"])
    choose(fields["Frequency"], "weekly")
    assert interval.instate(["disabled"])
    choose(fields["Upload after verification"], "Training")
    chunks.invoke()
    assert chunks.instate(["selected"])
    choose(fields["Upload after verification"], "")
    assert chunks.instate(["!selected", "disabled"])
    run.invoke()
    args, = calls
    assert "--delay" in args and not {"--at-utc", "--every", "--chunked", "--upload-profile"}.intersection(args)
    choose(fields["Frequency"], "custom")
    assert interval.instate(["!disabled"]) and interval.get() == "3600"
    delay.delete(0, "end")
    assert first.instate(["!disabled"])


def test_receipt_shortcut_locks_identifiers_only(desktop):
    dialog, calls = desktop
    receipt = {"run": "demo", "remote": "Lab:folder", "id": "a" * 32}
    fields, run = dialog("remote-check", receipt=receipt)
    manual, _ = dialog("remote-check")
    for key in ("Run ID", "Remote", "Transfer id"):
        assert fields[key].instate(["readonly"]) and manual[key].instate(["!readonly", "!disabled"])
    fields["Config"].insert(0, "server.conf")
    run.invoke()
    args, = calls
    assert all(v in args for v in [*receipt.values(), "server.conf"])


def test_registration_approval_cannot_survive_action_change(desktop):
    dialog, calls = desktop
    fields, run = dialog("scheduler-service", preset={"action": "plan"})
    action, approval = fields["Action"], fields["Apply"]
    assert approval.instate(["disabled"])
    choose(action, "register")
    approval.invoke()
    assert approval.instate(["selected"])
    choose(action, "status")
    assert approval.instate(["disabled", "!selected"])
    run.invoke()
    assert calls == [["scheduler-service", "status"]]
    choose(action, "register")
    assert approval.instate(["!selected", "!disabled"])


def test_key_path_and_browse_buttons_follow_policy_action(desktop):
    dialog, calls = desktop
    fields, run = dialog("lab-policy", preset={"action": "status", "station_key": "training.pem"})
    key, action = fields["Station key"], fields["Action"]
    pickers = [w for w in key.master.grid_slaves(row=key.grid_info()["row"]) if isinstance(w, ttk.Button)]
    assert pickers and all(w.instate(["disabled"]) for w in [key, *pickers])
    run.invoke()
    assert calls == [["lab-policy", "status"]]
    choose(action, "enroll")
    assert key.get() == "training.pem" and all(w.instate(["!disabled"]) for w in [key, *pickers])
    choose(action, "revoke")
    assert all(w.instate(["disabled"]) for w in [key, *pickers])
