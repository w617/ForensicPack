"""Desktop safety regressions. Display tests run with Xvfb on Linux."""
import json
import time
import tkinter as tk
from types import SimpleNamespace

import pytest

import exception_log
from gui import ForensicPackApp
from gui_components import app as gui, review_centers as review


@pytest.fixture
def desktop(monkeypatch, tmp_path):
    import gui_state
    monkeypatch.setattr(gui_state, "settings_path", lambda: tmp_path / "desktop-profile" / "gui_settings.json")
    try:
        app = ForensicPackApp()
    except tk.TclError as exc:
        pytest.skip(f"Requires Tk display: {exc}")
    errors = []
    app.report_callback_exception = lambda *args: errors.append(args)
    app.geometry("1040x640")
    app.workspace.show("Packaging")
    app.update()
    yield app
    app.destroy()
    assert not errors


def wait(app, until):
    end = time.monotonic() + 5
    while not until() and time.monotonic() < end:
        app.update()
        time.sleep(.01)
    app.update()
    assert until()


def test_exact_selection_stops_on_changed_or_duplicate_names(tmp_path):
    for name in ("notes", "Notes"):
        (tmp_path / name).touch()
    names = sorted(p.name for p in tmp_path.iterdir())
    selection = SimpleNamespace(_selected_item_names=names)
    resolve = ForensicPackApp._resolved_selected_items
    assert resolve(selection, tmp_path) == names
    for name in ("NOTES", names[0]):
        requested = names + [name]
        selection._selected_item_names = requested
        with pytest.raises(ValueError):
            resolve(selection, tmp_path)
        assert selection._selected_item_names == requested


@pytest.mark.parametrize(("states", "outcome"), [(["done", "error"], "failed"), (["cancelled"], "cancelled"),
                                               (["done"], "complete"), (["skipped", "done"], "needs review")])
def test_completion_reflects_queue(states, outcome):
    obj = SimpleNamespace(_queue_rows=[dict(state=s) for s in states])
    assert ForensicPackApp._session_outcome(obj) == f"Session {outcome}"


@pytest.mark.parametrize("recorded", [False, True])
def test_fatal_session_is_logged_once_and_never_announces_completion(desktop, monkeypatch, tmp_path, recorded):
    def fail(*args):
        error = ValueError("Name conflict")
        if recorded:
            exception_log.record("Preflight", error)
        raise error

    notices = []
    monkeypatch.setattr(gui, "run_session", fail)
    monkeypatch.setattr(gui.messagebox, "showerror", lambda title, *a, **kw: notices.append(title))
    monkeypatch.setattr(desktop, "_confirm_preflight", lambda _: True)
    monkeypatch.setattr(desktop, "_notify_completion", lambda: notices.append("completion"))
    monkeypatch.setattr(desktop, "_show_completion_summary_dialog", lambda: notices.append("summary"))
    desktop._src_var.set(str(tmp_path))
    desktop._dst_var.set(str(tmp_path / "unused"))
    desktop._fmt_var.set("ZIP")
    desktop._start()
    wait(desktop, lambda: bool(notices))
    assert notices == ["Session failed"]
    assert desktop._current_phase == "failed" and not desktop._last_pack_paths
    assert str(desktop._start_btn.cget("state")) == "normal"
    assert exception_log.search(query="Name conflict")[1] == 1


def test_filesystem_center_review_before_mapping(desktop, monkeypatch, tmp_path):
    import portable_export
    src = tmp_path / "source"
    src.mkdir()
    name = "a" * 96 + ".jpg"
    (src / name).write_bytes(b"original")
    desktop._src_var.set(str(src))
    desktop._dst_var.set(str(tmp_path / "output"))
    desktop.workspace.buttons["Filesystems"].invoke()
    win = desktop._review_center
    assert isinstance(win, review.Filesystems)
    assert desktop.workspace.rail.settings.winfo_ismapped()
    assert desktop.workspace.buttons["Operations center"].winfo_ismapped()
    assert win.source.get() == str(src)
    assert win.mapping.instate(["disabled"])
    win.scan.invoke()
    wait(desktop, lambda: not win.worker)
    assert win.report["complete"] and win.report["files"] == 1
    assert not (tmp_path / "output").exists()
    # Exercise an explicit change proposal on hosts without 8.3 names.
    win.report["proposed_mapping"] = {name: "mapped.jpg"}
    win.tabs["Name mapping"].invoke()
    assert win.selected() == {"original": name, "proposed": "mapped.jpg"}
    target = tmp_path / "mapping.json"
    monkeypatch.setattr(review.filedialog, "asksaveasfilename", lambda **kw: str(target))
    win.export.invoke()
    wait(desktop, lambda: not win.worker)
    assert json.loads(target.read_text())["applied"] is False
    calls = []
    monkeypatch.setattr(review.filedialog, "askdirectory", lambda **kw: str(tmp_path))
    monkeypatch.setattr(win, "_saved", lambda *args: None)
    monkeypatch.setattr(portable_export, "create", lambda **kw: calls.append(kw) or {})
    monkeypatch.setattr(review.messagebox, "showinfo", lambda *a, **kw: None)
    monkeypatch.setattr(review.messagebox, "askyesno", lambda *a, **kw: False)
    win.mapping.invoke()
    assert not calls and not win.worker
    monkeypatch.setattr(review.messagebox, "askyesno", lambda *a, **kw: True)
    win.mapping.invoke()
    wait(desktop, lambda: not win.worker)
    assert calls[0]["preview"] is win.report and calls[0]["mapping"] == {name: "mapped.jpg"}
    assert calls[0]["destination"].parent == tmp_path and not calls[0]["destination"].exists()
    assert (src / name).read_bytes() == b"original"
    win.destination.set(str(tmp_path / "other"))
    assert not win.report and win.mapping.instate(["disabled"])


def test_exception_center_search_review_export_and_retry(desktop, tmp_path, monkeypatch):
    import safe_retry
    source = tmp_path / "source"
    source.write_text("evidence")
    key = exception_log.record("Packaging", ValueError("Problem"), path=source, retry_identity="dummy")
    exception_log.record("Transfer", ValueError("Network"), severity="warning")
    desktop.workspace.buttons["Exceptions"].invoke()
    win = desktop._review_center
    wait(desktop, lambda: not win.worker)
    assert isinstance(win, review.Exceptions) and win.total == 2
    assert win.retry.instate(["disabled"])
    win.query.set("Packaging")
    assert win.ack.instate(["disabled"]) and win.export_button.instate(["disabled"])
    win.refresh.invoke()
    wait(desktop, lambda: not win.worker)
    assert win.selected()["id"] == key and win.total == 1
    out = tmp_path / "events.json"
    monkeypatch.setattr(review.filedialog, "asksaveasfilename", lambda **kw: str(out))
    win.export_button.invoke()
    wait(desktop, lambda: not win.worker)
    assert [e["id"] for e in json.loads(out.read_text())] == [key]
    monkeypatch.setattr(review.messagebox, "askyesno", lambda *a, **kw: True)
    win.ack.invoke()
    wait(desktop, lambda: not win.worker)
    assert win.ack.instate(["disabled"]) and exception_log.get(key)["acknowledged_utc"]
    calls = []
    monkeypatch.setattr(review.messagebox, "showinfo", lambda *a, **kw: None)
    monkeypatch.setattr(review.filedialog, "askdirectory", lambda **kw: str(tmp_path))
    monkeypatch.setattr(safe_retry, "retry_file", lambda **kw: calls.append(kw) or "fresh")
    win.retry.invoke()
    wait(desktop, lambda: not win.worker)
    assert calls[0]["event_id"] == key and calls[0]["destination"].parent == tmp_path
    assert not calls[0]["destination"].exists() and source.read_text() == "evidence"


def test_preflight_includes_output_like_names_and_flags_exclusions(desktop, tmp_path):
    src = tmp_path / "source"
    src.mkdir()
    for name in ("camera", "camera.zip", "camera.sha256"):
        (src / name).write_text("evidence")
    desktop._src_var.set(str(src))
    desktop._dst_var.set(str(tmp_path / "output"))
    desktop._fmt_var.set("ZIP")
    cfg = desktop._build_config(["SHA256"], None, None)
    assert cfg.scan_error_mode == "strict" and not cfg.exclude_generated_outputs
    fields, issues, blocked = desktop._build_preflight_report(cfg)
    assert not issues and not blocked
    assert all(repr(p.name) in dict(fields)["Included names"] for p in src.iterdir())
    desktop._dst_var.set(str(src))
    cfg = desktop._build_config(["SHA256"], None, None)
    fields, issues, blocked = desktop._build_preflight_report(cfg)
    assert issues and blocked
    assert "camera.zip" in dict(fields)["Excluded names"]


def test_preservation_controls_require_trusted_pin(desktop, monkeypatch, tmp_path):
    import metadata_bundle
    import portable_export
    desktop.workspace.buttons["Filesystems"].invoke()
    win = desktop._review_center
    assert win.menu.entrycget(0, "state") == "disabled"
    monkeypatch.setattr(review.filedialog, "askdirectory", lambda **kw: str(tmp_path))
    monkeypatch.setattr(review.messagebox, "askyesno", lambda *a, **kw: True)
    monkeypatch.setattr(review.messagebox, "showinfo", lambda *a, **kw: None)
    calls = []
    monkeypatch.setattr(metadata_bundle, "verify", lambda **kw: calls.append(kw) or {})
    monkeypatch.setattr(portable_export, "restore", lambda **kw: calls.append(kw) or {})
    monkeypatch.setattr(review.simpledialog, "askstring", lambda *a, **kw: "")
    win.verify(metadata=True)
    assert not calls and not win.worker
    monkeypatch.setattr(review.simpledialog, "askstring", lambda *a, **kw: "b" * 64)
    win.verify(metadata=True)
    wait(desktop, lambda: not win.worker)
    assert calls[0]["pin"] == "b" * 64 and calls[0]["directory"] == tmp_path
    win.verify(restore=True)
    wait(desktop, lambda: not win.worker)
    assert calls[1]["destination"].parent == tmp_path and not calls[1]["destination"].exists()


def test_unavailable_history_never_masks_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("Unavailable")

    monkeypatch.setattr(exception_log, "record", fail)
    assert review.failure_detail("Check", ValueError("Stopped")) == "Stopped\nException history unavailable."


def test_exception_export_cannot_write_to_active_source(desktop, tmp_path, monkeypatch):
    src = tmp_path / "source"
    src.mkdir()
    desktop._src_var.set(str(src))
    exception_log.record("Check", ValueError("Conflict"))
    win = review.open_center(desktop, review.Exceptions)
    wait(desktop, lambda: not win.worker)
    notices = []
    monkeypatch.setattr(review.filedialog, "asksaveasfilename", lambda **kw: str(src / "report.json"))
    monkeypatch.setattr(review.messagebox, "showwarning", lambda title, text, **kw: notices.append(text))
    win.export_button.invoke()
    wait(desktop, lambda: not win.worker)
    assert "outside the selected evidence" in notices[0]
    assert not list(src.iterdir())


def test_private_storage_in_source_blocks_before_settings_or_history(desktop, tmp_path, monkeypatch):
    src = tmp_path / "source"
    src.mkdir()
    (src / "image").write_bytes(b"evidence")
    desktop._src_var.set(str(src))
    desktop._dst_var.set(str(tmp_path / "delivery"))
    cfg = desktop._build_config(["SHA256"], None, None)
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(src / "private"))
    issues = []
    monkeypatch.setattr(gui.messagebox, "showerror", lambda title, text, **kw: issues.append(text))
    assert not desktop._confirm_preflight(cfg)
    assert "outside the evidence" in issues[0]
    assert not (src / "private").exists()
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "private"))
    monkeypatch.setattr(gui, "settings_path", lambda: src / "settings.json")
    assert not desktop._confirm_preflight(cfg)
    assert "GUI settings" in issues[-1] and not (src / "settings.json").exists()
