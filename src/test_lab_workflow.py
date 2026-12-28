from pathlib import Path
from types import SimpleNamespace

import pytest

from gui_state import GUI_SETTINGS_DEFAULTS, apply_gui_preset, phase_eta_seconds, friendly_phase_label
from test_hardening_core import config_for
from utils import select_worker_count


def test_store_preset_retains_source():
    settings = apply_gui_preset(dict(GUI_SETTINGS_DEFAULTS), "Large Evidence ZIP (Store)")
    assert settings["archive_fmt"] == "ZIP"
    assert settings["compress_level_label"] == "Store (0)"
    assert settings["hash_algorithms"] == ["SHA256"]
    assert not settings["delete_source"]
    assert settings["auto_threads"]
    assert settings["hash_threads"] == 1


def test_phase_eta_uses_observed_progress():
    assert phase_eta_seconds(20, 0.2, 0.4) == pytest.approx(60)
    assert phase_eta_seconds(1, 0, 0.5) is None
    assert phase_eta_seconds(20, 0.4, 0.3) is None
    assert phase_eta_seconds(20, 0, 1) is None
    assert friendly_phase_label("archive_hash", "pack") == "Hashing final archive"


def test_auto_worker_count_shared_volume(tmp_path):
    source = tmp_path / "source"
    output = tmp_path / "output"
    source.mkdir()
    output.mkdir()
    items = [source / name for name in ("a", "b", "c")]
    for item in items:
        item.mkdir()
    config = config_for(source, output, threads=3, thread_strategy="auto")
    assert select_worker_count(config, items) == 1
    config.thread_strategy = "fixed"
    assert select_worker_count(config, items) == 3


def test_auto_worker_count_distinct_volumes(tmp_path, monkeypatch):
    source = tmp_path / "source"
    output = tmp_path / "output"
    source.mkdir()
    output.mkdir()
    items = [source / name for name in ("a", "b", "c")]
    original = Path.stat

    def stat(path, *args, **kwargs):
        if path in items:
            return SimpleNamespace(st_dev=42)
        if path == output:
            value = original(path, *args, **kwargs)
            return SimpleNamespace(st_dev=43, st_mode=value.st_mode)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr("utils.os.cpu_count", lambda: 8)
    monkeypatch.setattr("storage_topology.disk_id", lambda path, device: str(device))
    config = config_for(source, output, threads=3, thread_strategy="auto")
    assert select_worker_count(config, items) == 2
    config.threads = 1
    assert select_worker_count(config, items) == 1
