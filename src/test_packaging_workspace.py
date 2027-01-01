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
