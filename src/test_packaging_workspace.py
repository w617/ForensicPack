"""Exercise the native run preview, session metrics and compact packaging controls."""
import tkinter as tk

import pytest

from gui import ForensicPackApp


@pytest.fixture
def packaging(tmp_path, monkeypatch):
    for key in ("HOME", "APPDATA", "FORENSICPACK_APPDATA"):
        monkeypatch.setenv(key, str(tmp_path))
    try:
        probe = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    probe.destroy()
    app = ForensicPackApp()
    try:
        app.geometry("1440x900")
        app.workspace.show("Packaging")
        app.update()
        yield app
    finally:
        app.destroy()


def test_preview_uses_form_values_and_tracks_mode_without_creating_paths(packaging, tmp_path):
    app = packaging
    route = app._route

    def captions():
        app.update()
        return [route.itemcget(element, "text") for element in route.find_all() if route.type(element) == "text"]

    app._src_var.set(str(tmp_path / "Case-A"))
    app._dst_var.set(str(tmp_path / "Delivery"))
    app._fmt_var.set("ZIP")
    assert captions() == ["Source", "Case-A", "Archive", "ZIP", "Destination", "Delivery"]
    app._run_mode_var.set("verify")
    app._apply_mode_state()
    assert captions() == ["Input", "Case-A", "Mode", "Verify", "Reports", "Delivery"]
    app._dst_var.set(str(tmp_path / ("abc" * 40)))
    assert captions()[-1].endswith("…")
    assert not (tmp_path / "Delivery").exists()


def test_compact_queue_and_log(packaging):
    app = packaging
    app.geometry("1040x640")
    app.update()
    assert app._start_btn.winfo_ismapped() and app._intake_btn.winfo_ismapped()
    assert not app._performance_panel.winfo_ismapped()
    app._performance_toggle.invoke()
    app.update()
    assert app._performance_panel.winfo_ismapped()
    app._performance_panel.mode.set("Quiet")
    assert "Quiet" in app._performance_toggle.cget("text")
    app._performance_toggle.invoke()
    app._build_queue_rows(["Case-A", "Case-B"])
    app._update_item_status(0, "done")
    app._update_runtime_stats()
    assert app._session_metrics[0].cget("text") == "1 / 2"
    app._set_queue_filter("Failed")
    app.update()
    assert app._show_all.winfo_ismapped() and not app._route.winfo_ismapped()
    app._show_all.invoke()
    app.update()
    assert app._queue_region.winfo_ismapped()
    app._log_write("Test")
    assert not app._log_hint.winfo_manager()
    app._clear_log()
    assert app._log_hint.winfo_manager() and not app._log.get("1.0", "end-1c")


def test_live_queue_legibility(packaging):
    from gui_components.themes import theme
    app = packaging
    app._set_mutable_controls_enabled(False)
    try:
        for entry in app._path_entries.values():
            assert entry.cget("disabledbackground") == theme.BG3
            assert entry.cget("disabledforeground") == theme.FG
        app._build_queue_rows(["Item"])
        row = app._queue_rows[0]
        assert not row["phase_lbl"].winfo_manager()
        app._update_item_status(0, "running")
        app._update_item_progress(0, .7, "verify")
        assert row["phase_lbl"].winfo_manager()
        app._update_item_progress(0, .7, "failed")
        assert row["phase_lbl"].cget("foreground") == theme.RED
        app._update_item_status(0, "error")
        assert not row["phase_lbl"].winfo_manager()
        assert row["status_lbl"].cget("foreground") == theme.RED
        assert row["why_visible"]
    finally:
        app._set_mutable_controls_enabled(True)


def test_contextual_help_and_mode_labels(packaging, monkeypatch):
    app = packaging
    opened = []
    monkeypatch.setattr(app, "_open_help", lambda title=None, selected=None: opened.append((title, selected)))
    source = app._path_entries["source"]
    source.focus_force()
    app.update()
    source.event_generate("<F1>")
    app.update()
    assert opened == [("Source Folder", None)]
    app._field_sections["Safety"].invoke("Delete Source")
    assert opened[-1] == ("Delete Source", None)
    app._mode_combo.current(1)
    app._mode_combo.event_generate("<<ComboboxSelected>>")
    app.update()
    assert app._current_run_mode() == "verify"
    assert app._start_btn.cget("text") == "Start Verification"
    app._run_mode_var.set("pack")
    app._apply_mode_state()
    assert app._mode_combo.get() == "Pack"


def test_preview_safety_and_when_to_show_estimates(packaging):
    app = packaging
    assert not app._session_stats.winfo_ismapped()
    assert not app._clear_selection_btn.winfo_ismapped()
    app._delete_src_var.set(True)
    assert "DELETE" in app._run_hint_lbl.cget("text")
    app._dry_run_var.set(True)
    app._refresh_pack_fields()
    assert not app._delete_src_var.get()
    assert app._queue_message.cget("text") == "Dry run"
    app._build_queue_rows(["A", "B", "C", "D"])
    app._last_elapsed_seconds = 90
    for index in range(4):
        app._update_item_status(index, "done")
        app._update_runtime_stats()
        app.update()
        assert app._session_stats.winfo_ismapped()
        assert not app._queue_rows[index]["skip_btn"].winfo_ismapped()
        assert app._session_metrics[2].winfo_ismapped() == (index == 2)
        assert app._session_metrics[3].winfo_ismapped() == (index == 2)


def test_resume_path_and_verify_preview_are_read_only(packaging, tmp_path):
    from test_hardening_core import config_for
    from utils import resolve_state_db_path
    source, output = tmp_path / "source", tmp_path / "delivery"
    source.mkdir()
    (source / "sample.tar.zst").touch()
    for override in (None, tmp_path / "custom.db"):
        config = config_for(source, output, state_db_path=override, resume_enabled=True)
        fields, issues, blocked = packaging._build_preflight_report(config)
        assert not issues and not blocked
        path = resolve_state_db_path(config)
        assert dict(fields)["Resume database"] == f"{path} (new)"
        assert not path.exists()
    packaging._run_mode_var.set("verify")
    packaging._apply_mode_state()
    fields, issues, blocked = packaging._build_preflight_report(config)
    assert not issues and not blocked and dict(fields)["Archives"].startswith("1 ")
    assert not output.exists()


def test_late_progress_does_not_reenable_skip(packaging, monkeypatch):
    from types import SimpleNamespace
    from engine import CancellationToken
    monkeypatch.setattr(packaging, "_thread", SimpleNamespace(is_alive=lambda: True))
    packaging._token = CancellationToken()
    packaging._build_queue_rows(["A", "B"])
    first, second = (r["skip_btn"] for r in packaging._queue_rows)
    assert first.winfo_manager() and second.winfo_manager()
    first.invoke()
    packaging._update_item_status(0, "running")
    assert not first.winfo_manager() and second.winfo_manager()
    packaging._cancel()
    packaging._update_item_status(1, "running")
    assert not second.winfo_manager()
