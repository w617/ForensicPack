"""Drive Health Center uses synthetic telemetry only, even on a hardware-enabled runner."""
import json
import threading
import time
import tkinter as tk
from tkinter import ttk

import pytest

from drive_health_dialog import _display, _ordered, open_drive_health, summary


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    monkeypatch.setattr("gui_state.settings_path", lambda: tmp_path / "settings.json")


def report():
    return {
        "checked_at": "2027-01-01T14:56:00Z", "warnings": ["Review these paths."],
        "scope": "Read only. Health may be unknown.",
        "drives": [
            {"id": "linux:sda", "status": "healthy", "roles": ["destination"], "product": "Synthetic SSD",
             "size": 2**31, "temperature_c": 39, "wear_percent": 0, "predict_failure": False,
             "serial": "EXAMPLE-SERIAL", "reasons": ["No failures reported."]},
            {"id": "linux:sdb", "status": "warning", "roles": ["source"], "product": "Synthetic HDD",
             "size": 2**32, "temperature_c": 42, "pending_sectors": 2, "reasons": ["Pending sectors."],
             "changes": ["Pending count increased."], "history": [
                 {"checked_at": "2026-12-30T13:40:00Z", "pending_sectors": 0},
                 {"checked_at": "2026-12-31T12:09:00Z", "pending_sectors": 1}]},
        ],
    }


def test_numeric_order_and_unknown_fields():
    drives = [{"size": 10, "status": "healthy"}, {"size": 0}, {"size": 2, "status": "critical"},
              {"size": None}, {"size": 100, "status": "warning"}]
    assert _ordered(drives, "size", False) == [2, 0, 4, 1, 3]
    assert _ordered(drives, "size", True) == [4, 0, 2, 1, 3]
    assert _ordered(drives, "status", False) == [2, 4, 1, 3, 0]
    assert _display({"size": 0}, "size") == "Unknown"
    assert _display({"pending_sectors": 0}, "pending_sectors") == "0"
    assert _display({"temperature_c": 0}, "temperature_c") == "0 °C"
    assert _display({"critical_warning": 2}, "critical_warning") == "0x02"
    assert _display({"roles": ["source", "destination"]}, "roles") == "Source + Destination"


def test_portable_summary():
    text = summary(report())
    assert "2027-01-01 14:56:00" in text and "Review these paths" in text
    assert "Warning  •  Source  •  linux:sdb" in text and "Pending count increased." in text
    assert "Endurance used    0%" in text and "Endurance used    Unknown" in text
    assert "Failure predicted    No" in text and "EXAMPLE-SERIAL" not in text


@pytest.fixture
def root():
    try:
        window = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires a Tk display")
    window.withdraw()
    window._src_var = tk.StringVar(window, "src-path")
    window._dst_var = tk.StringVar(window, "dst-path")
    try:
        yield window
    finally:
        window.destroy()


def settle(window):
    end = time.monotonic() + 5
    while window.pending and time.monotonic() < end:
        window.update()
        time.sleep(.01)
    window.update()
    assert not window.pending


def test_drive_review_and_clipboard(root, monkeypatch, tmp_path):
    import drive_review
    calls = []
    source, output = tmp_path / "source", tmp_path / "new"
    root._src_var.set(str(source))
    root._dst_var.set(str(output))

    def paths(a, b):
        calls.append((a, b, threading.current_thread() is threading.main_thread()))
        return report()

    monkeypatch.setattr(drive_review, "snapshot", lambda: pytest.fail("Unexpected inventory query"))
    monkeypatch.setattr(drive_review, "preflight", paths)
    dialog = open_drive_health(root, packaging=True)
    settle(dialog)
    assert calls == [(source, output, False)] and not output.exists()
    assert dialog.tree.selection() == ("1",)
    assert dialog.cards["warning"].cget("text") == "1   Warning"
    assert "1 alert" in dialog.note.get()
    assert "Pending count increased." in dialog.details.get("1.0", "end")
    assert dialog.history.set(dialog.history.get_children()[0], "pending_sectors") == "1"
    dialog.sort("size")
    assert dialog.tree.get_children() == ("0", "1") and dialog.tree.selection() == ("1",)
    dialog.tree.selection_set("0")
    root.update()
    assert "No failures reported." in dialog.details.get("1.0", "end")
    assert dialog.history.set(dialog.history.get_children()[0], "checked_at") == "No prior readings"
    # Keep actual system clipboard and real case information out of tests.
    clip = []
    monkeypatch.setattr(dialog, "clipboard_append", clip.append)
    monkeypatch.setattr(dialog, "clipboard_clear", lambda: None)
    dialog.copy_json.invoke()
    dialog.copy_text.invoke()
    assert len(json.loads(clip[0])["drives"]) == 2 and "Pending sectors" in clip[1]
    assert all("EXAMPLE-SERIAL" not in item for item in clip)
    assert dialog.report["drives"][0]["serial"] == "EXAMPLE-SERIAL"
    root._dst_var.set("")
    assert dialog.copy_text.instate(["disabled"]) and dialog.copy_json.instate(["disabled"])
    assert not dialog.tree.get_children() and "changed" in dialog.note.get()
    dialog.check.invoke()
    assert len(calls) == 1 and not dialog.pending and "Set both" in dialog.note.get()
    dialog.destroy()
    assert not root._src_var.trace_info() and not root._dst_var.trace_info()


def test_no_data_and_failed_refresh(root, monkeypatch):
    import drive_review
    monkeypatch.setattr(drive_review, "snapshot", lambda: {"drives": [], "warnings": ["No access"]})
    dialog = open_drive_health(root)
    settle(dialog)
    assert not dialog.tree.get_children() and "No drive data" in dialog.note.get()
    assert "No access" in dialog.details.get("1.0", "end")

    def fail():
        raise OSError("Synthetic query timeout")
    monkeypatch.setattr(drive_review, "snapshot", fail)
    assert open_drive_health(root) is dialog
    settle(dialog)
    assert "Synthetic query timeout" in dialog.note.get()
    assert dialog.scan.instate(["!disabled"]) and dialog.copy_json.instate(["disabled"])
    assert dialog.report is None


def test_current_status_meters_and_reported_first(root, monkeypatch):
    import drive_review

    values = report()
    values["drives"].extend([
        {"id": "unknown:source", "status": "unknown", "roles": ["source"]},
        {"id": "linux:sdc", "status": "critical", "roles": [], "predict_failure": True},
    ])
    monkeypatch.setattr(drive_review, "snapshot", lambda: values)
    dialog = open_drive_health(root)
    dialog.geometry("820x540")
    settle(dialog)
    assert all(float(bar.place_info()["relwidth"]) == .25 for bar in dialog.meters.values())
    assert dialog.tree.item("3", "text").strip() == "Critical"
    assert "Preserve the source" in dialog.details.get("1.0", "end")
    dialog.tree.selection_set("2")
    dialog.tree.see("2")
    root.update()
    assert "independently" in dialog.details.get("1.0", "end")
    dialog.tree.selection_set("0")
    root.update()
    readings = [dialog.smart.set(item, "value") for item in dialog.smart.get_children()]
    assert readings[:3] == ["No", "39 °C", "0%"]
    assert readings[3:] and all(value == "Unknown" for value in readings[3:])
    values = {"drives": []}
    dialog.scan.invoke()
    settle(dialog)
    assert all(not bar.winfo_manager() for bar in dialog.meters.values())
    assert not dialog.smart.get_children() and not dialog.tree.get_children()


def test_ignore_stale_results_and_close_in_flight(root, monkeypatch):
    import drive_review
    gate, started = threading.Event(), threading.Event()

    def delayed(*_):
        started.set()
        gate.wait(5)
        return report()

    monkeypatch.setattr(drive_review, "preflight", delayed)
    try:
        dialog = open_drive_health(root, packaging=True)
        assert started.wait(2) and dialog.scan.instate(["disabled"])
        root._src_var.set("different")
        gate.set()
        settle(dialog)
        assert not dialog.tree.get_children() and dialog.report is None
        assert "changed" in dialog.note.get()
        gate.clear()
        started.clear()
        dialog.check.invoke()
        assert started.wait(2) and dialog.pending
        dialog.destroy()
        gate.set()
        root.update()
        assert root._drive_center is None
    finally:
        gate.set()


def test_packaging_shortcut(monkeypatch):
    import drive_review
    from gui import ForensicPackApp
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Requires a Tk display")
    try:
        monkeypatch.setattr(drive_review, "preflight", lambda *args: report())
        app.workspace.show("Packaging")
        app._src_var.set("synthetic-source")
        app._dst_var.set("synthetic-output")
        button = next(w for child in app.workspace.package.winfo_children() for w in child.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Drive Health Center")
        button.invoke()
        settle(app._drive_center)
        assert app._drive_center.tree.get_children() == ("1", "0")
    finally:
        app.destroy()


@pytest.mark.parametrize("failure", [True, False])
def test_pack_review_waits_and_checks_selected_paths(tmp_path, monkeypatch, failure):
    import drive_review
    from gui import ForensicPackApp
    from test_hardening_core import config_for

    source = tmp_path / "source"
    source.mkdir()
    selected = source / "selected"
    selected.write_text("evidence")
    (source / "other").write_text("other")
    output = tmp_path / "new" / "output"
    config = config_for(source, output, selected_item_names=["selected"])
    checks = []
    gate = threading.Event()
    states = []
    texts = []

    def probe(paths, destination):
        checks.append((paths, destination, threading.current_thread() is threading.main_thread()))
        gate.wait(5)
        return original(paths, destination)

    original = drive_review.preflight
    monkeypatch.setattr(drive_review, "preflight", probe)
    monkeypatch.setattr(drive_review.drive_mapping, "drive_id",
                        lambda p, **kwargs: "linux:sdb" if p == output else "linux:sda")
    monkeypatch.setattr(drive_review.drive_health, "drives", lambda ids: [
        {"id": "linux:sda", "predict_failure": failure}, {"id": "linux:sdb", "predict_failure": False}])
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Requires a Tk display")

    def inspect():
        window = next(w for w in app.winfo_children() if isinstance(w, tk.Toplevel) and w.title() == "Preflight Review")
        controls = [w for child in window.winfo_children() for w in child.winfo_children()]
        button = next(w for w in controls if isinstance(w, tk.Button) and w.cget("text") != "Cancel")
        states.append((str(button.cget("text")), str(button.cget("state"))))
        if states[-1][0] == "Checking…" and time.monotonic() < end:
            gate.set()
            app.after(25, inspect)
            return
        texts.append(next(w for w in controls if isinstance(w, tk.Text)).get("1.0", "end"))
        button.invoke()
        if window.winfo_exists():
            window.destroy()

    try:
        app.workspace.show("Packaging")
        app._selected_item_names = config.selected_item_names
        app.update()
        end = time.monotonic() + 5
        app.after(5, inspect)
        app.after(6000, lambda: [w.destroy() for w in app.winfo_children() if isinstance(w, tk.Toplevel)])
        assert app._confirm_preflight(config) is not failure
        assert states[0] == ("Checking…", "disabled")
        assert states[-1] == (("Blocked", "disabled") if failure else ("Start", "normal"))
        assert ("CRITICAL" if failure else "HEALTHY") in texts[0]
        assert "Destination (linux:sdb) HEALTHY" in texts[0]
        assert checks == [([selected], output, False)]
        assert not output.parent.exists() and selected.read_text() == "evidence"
    finally:
        gate.set()
        app.destroy()


def test_health_stop_after_confirmation_never_reports_completion(tmp_path, monkeypatch):
    from drive_review import DriveHealthStop
    from gui import ForensicPackApp
    from gui_components import app as gui

    def stop(*args):
        raise DriveHealthStop("Destination now reports a failure.")

    notices = []
    monkeypatch.setattr(gui, "run_session", stop)
    monkeypatch.setattr(gui.messagebox, "showwarning", lambda title, text, **kwargs: notices.append((title, text)))
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Requires a Tk display")
    try:
        app.workspace.show("Packaging")
        app._src_var.set(str(tmp_path))
        app._dst_var.set(str(tmp_path / "unused"))
        app._fmt_var.set("ZIP")
        monkeypatch.setattr(app, "_confirm_preflight", lambda _: True)
        monkeypatch.setattr(app, "_notify_completion", lambda: notices.append("completion"))
        monkeypatch.setattr(app, "_show_completion_summary_dialog", lambda: notices.append("summary"))
        app._start()
        end = time.monotonic() + 5
        while not notices and time.monotonic() < end:
            app.update()
            time.sleep(.01)
        assert notices == [("Packaging stopped", "Destination now reports a failure.")]
        assert app._current_phase == "stopped" and app._status_var.get().startswith("Stopped")
        assert not app._last_completion_summary and not app._last_pack_paths
        assert str(app._start_btn.cget("state")) == "normal"
    finally:
        app.destroy()
