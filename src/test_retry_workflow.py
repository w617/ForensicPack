from pathlib import Path

import engine
from gui_state import retry_item_names
from test_hardening_core import callbacks, config_for
from utils import metadata_output_dir


def test_retry_selection_excludes_completed_jobs():
    rows = [{"name": name, "state": state} for name, state in [
        ("good", "done"), ("bad", "error"), ("warn", "warning"),
        ("cancel", "cancelled"), ("skip", "skipped"), ("pending", "queued"),
        ("bad", "error"),
    ]]
    assert retry_item_names(rows) == ["bad", "cancel"]


def test_retry_selected_items_preserve_successful_archive(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "metadata"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "success.bin").write_bytes(b"first")
    (source / "retry.bin").write_bytes(b"second")
    output = tmp_path / "output"
    first = engine.run_session(config_for(source, output, selected_item_names=["success.bin"]), callbacks())
    assert first[0].status == "success"
    archive = Path(first[0].archive_path)
    before = archive.stat().st_mtime_ns, archive.read_bytes()
    second = engine.run_session(config_for(source, output, selected_item_names=["retry.bin"]), callbacks())
    assert [result.case_name for result in second] == ["retry.bin"]
    assert second[0].status == "success"
    assert (archive.stat().st_mtime_ns, archive.read_bytes()) == before


def test_report_callback_points_to_current_metadata_report(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "metadata"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "evidence.bin").write_bytes(b"evidence")
    output = tmp_path / "output"
    paths = []
    cb = callbacks()
    cb.report_path_cb = paths.append
    engine.run_session(config_for(source, output), cb)
    assert len(paths) == 1
    assert paths[0].parent == metadata_output_dir(output)
    assert paths[0].is_file()
