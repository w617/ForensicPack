"""Packaging controls and submitted options must agree, even after a mode switch."""
import tkinter as tk

import pytest

from gui import ForensicPackApp
from gui_state import GUI_SETTINGS_DEFAULTS, apply_gui_preset
from utils import is_split_job


@pytest.fixture
def form():
    """Run the config builder against Tcl variables without creating any windows."""
    app = ForensicPackApp.__new__(ForensicPackApp)
    tk.Tk.__init__(app, useTk=False)
    for name, value in {
        "_run_mode_var": "pack", "_fmt_var": "7z", "_level_var": "Normal (5)",
        "_src_var": "source", "_dst_var": "output", "_split_size_var": "4",
        "_state_db_var": "state.db", "_verify_temp_var": "temp", "_pw_var": "example",
    }.items():
        setattr(app, name, tk.StringVar(app, value))
    for name in (
        "_dry_run_var", "_resume_var", "_skip_existing_var", "_skip_archive_hash_var",
        "_use_metadata_var", "_fast_scan_var", "_auto_threads_var", "_report_json_var",
        "_split_enabled", "_delete_src_var", "_embed_manifest_in_archive_var",
    ):
        setattr(app, name, tk.BooleanVar(app, False))
    app._threads_var = tk.IntVar(app, 2)
    app._hash_threads_var = tk.IntVar(app, 3)
    app._progress_interval_var = tk.IntVar(app, 200)
    return app


@pytest.mark.parametrize("fmt", ["ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST"])
def test_inapplicable_7z_values_never_reach_other_formats(form, fmt):
    form._fmt_var.set(fmt)
    form._split_enabled.set(True)
    config = form._build_config(["SHA256"], {"Examiner": "old case"}, None)
    assert not config.split_enabled
    assert config.password is config.verify_temp_dir is config.case_metadata is None
    assert config.state_db_path.name == "state.db"


def test_disabled_fields_cannot_request_deletion_or_override_resume(form):
    form._delete_src_var.set(True)
    form._resume_var.set(True)
    form._skip_existing_var.set(True)
    form._auto_threads_var.set(True)
    config = form._build_config(["SHA256"], None, None)
    assert config.resume_enabled and not config.skip_existing
    assert config.delete_source and config.verify_temp_dir.name == "temp"
    assert config.thread_strategy == "auto" and config.threads == 2
    form._skip_archive_hash_var.set(True)
    assert not form._build_config(["SHA256"], None, None).delete_source
    form._skip_archive_hash_var.set(False)
    form._hash_threads_var.set("")
    without_hashes = form._build_config([], None, None)
    assert not without_hashes.delete_source and without_hashes.verify_temp_dir is None


def test_dry_run_can_still_check_existing_encrypted_volumes(form):
    form._dry_run_var.set(True)
    form._delete_src_var.set(True)
    form._split_enabled.set(True)
    form._skip_existing_var.set(True)
    config = form._build_config(["SHA256"], None, None)
    assert is_split_job(config) and config.password == "example"
    assert not config.delete_source and config.verify_temp_dir is None
    form._skip_existing_var.set(False)
    config = form._build_config(["SHA256"], None, None)
    assert not config.split_enabled and config.password is None


def test_verify_ignores_unfinished_pack_fields(form):
    form._run_mode_var.set("verify")
    form._report_json_var.set(True)
    form._threads_var.set("")
    form._progress_interval_var.set("")
    form._hash_threads_var.set("")
    config = form._build_config(["SHA512"], None, None)
    assert config.report_json and config.hash_algorithms == ["SHA512"]
    assert config.state_db_path is config.verify_temp_dir is config.password is None


def test_widget_states_follow_presets_controls_and_job_lock(tmp_path, monkeypatch):
    try:
        probe = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    probe.destroy()
    for variable in ("HOME", "APPDATA", "FORENSICPACK_APPDATA"):
        monkeypatch.setenv(variable, str(tmp_path))
    app = ForensicPackApp()
    app.withdraw()

    def state(widget):
        return str(widget.cget("state"))

    def flag(label):
        return next(w for w, _ in app._verify_disabled_widgets
                    if isinstance(w, tk.Checkbutton) and w.cget("text") == label)

    try:
        app._apply_settings_to_controls(apply_gui_preset(GUI_SETTINGS_DEFAULTS, "Transfer 7z Split"))
        live = app._performance_panel
        assert live.idle_spin.instate(["disabled"])
        live.auto_button.invoke()
        assert live.idle_spin.instate(["!disabled"])
        live.manual_change()
        assert not live.auto_idle.get() and live.idle_spin.instate(["disabled"])
        live.auto_button.invoke()
        assert state(app._split_entry) == state(app._pw_entry) == "normal"
        assert state(app._skip_existing_cb) == "disabled"
        flag("Resume").invoke()
        assert state(app._skip_existing_cb) == "normal"
        app._split_cb.invoke()
        assert state(app._split_entry) == "disabled"
        app._pw_var.set("example")
        app._show_pw_cb.invoke()
        app._fmt_var.set("ZIP")
        app._on_format_changed()
        assert not app._pw_var.get() and app._pw_entry.cget("show") == "*"
        assert all(state(widget) == "disabled" for widget in (
            app._pw_entry, app._show_pw_cb, app._split_cb, app._split_entry, *app._verify_temp_controls,
        ))
        assert state(app._level_cb) == "readonly"
        app._delete_cb.invoke()
        assert app._delete_src_var.get()
        flag("Dry Run").invoke()
        assert not app._delete_src_var.get()
        assert state(app._delete_cb) == state(app._level_cb) == state(app._embed_manifest_cb) == "disabled"
        flag("Dry Run").invoke()
        for variable in app._hash_vars.values():
            variable.set(False)
        app._on_hash_selection_changed()
        assert state(app._hash_threads_spin) == state(app._delete_cb) == "disabled"
        app._metadata_cb.invoke()
        entries = [child for row in app._meta_fields_frame.winfo_children()
                   for child in row.winfo_children() if isinstance(child, tk.Entry)]
        assert entries and all(state(entry) == "normal" for entry in entries)
        app._set_mutable_controls_enabled(False)
        app._apply_mode_state()
        assert live.idle_spin.instate(["!disabled"])
        assert all(state(widget) == "disabled" for widget in (*entries, app._format_cb, app._threads_spin))
        app._set_mutable_controls_enabled(True)
        assert state(app._format_cb) == "readonly"
        assert state(app._pw_entry) == state(app._hash_threads_spin) == "disabled"
        app._apply_settings_to_controls(apply_gui_preset(GUI_SETTINGS_DEFAULTS, "Verify Existing Archives"))
        assert all(widget.instate(["disabled"]) for widget in (
            live.selector, live.auto_button, live.awake_button, live.idle_spin,
        ))
        assert all(state(widget) == "disabled" for widget in (
            *entries, app._metadata_cb, app._progress_interval_spin, app._skip_archive_hash_cb,
            app._state_db_entry, app._format_cb, app._level_cb, *app._verify_temp_controls,
        ))
        assert all(state(entry) == "normal" for entry in app._path_entries.values())
        app._apply_settings_to_controls(GUI_SETTINGS_DEFAULTS)
        assert live.selector.instate(["readonly"]) and live.idle_spin.instate(["!disabled"])
        live.auto_button.invoke()
        assert live.idle_spin.instate(["disabled"])
        assert all(state(entry) == "disabled" for entry in entries)
        assert all(state(widget) == "normal" for widget in app._verify_temp_controls)
    finally:
        app.destroy()
