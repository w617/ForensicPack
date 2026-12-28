import json
import os
import struct
import sys
from types import SimpleNamespace

import pytest

import storage_topology as storage
from cli import run_cli
from utils import select_worker_count


@pytest.mark.skipif(sys.platform != "linux", reason="Linux device numbers")
def test_partition_parent_and_stacked_disk(tmp_path):
    parent = tmp_path / "sda"
    for name in ("sda1", "device", "slaves"):
        (parent / name).mkdir(parents=True)
    (parent / "sda1" / "partition").write_text("1")
    (parent / "dev").write_text("8:0\n")
    (tmp_path / "8:1").symlink_to(parent / "sda1")
    assert storage._linux_disk(os.makedev(8, 1), tmp_path) == "linux:8:0"
    (parent / "slaves" / "other").touch()
    assert storage._linux_disk(os.makedev(8, 1), tmp_path) is None


def test_volume_extents():
    data = struct.pack("<I4xI4xqq", 1, 3, 4096, 8192)
    assert storage._parse_extents(data) == "windows:3"
    assert storage._parse_extents(data[:-1]) is None
    assert storage._parse_extents(bytes([2]) + data[1:]) is None
    assert storage._parse_extents(data[:24] + bytes(8)) is None


@pytest.mark.parametrize("disk,hint,cap", [
    ("a", "shared-disk", 1), ("b", "distinct-os-disks", 2),
    (None, "unknown", 1), ("denied", "unknown", 1),
])
def test_disk_limit(tmp_path, monkeypatch, disk, hint, cap):
    device = tmp_path.stat().st_dev
    item = SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=device + 1))

    def lookup(path, volume):
        if volume == device:
            return "a"
        if disk == "denied":
            raise PermissionError
        return disk

    monkeypatch.setattr(storage, "disk_id", lookup)
    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    config = SimpleNamespace(threads=4, thread_strategy="auto", output_dir=tmp_path)
    items = [item] * 4
    assert storage.assess(items, tmp_path) == hint
    assert select_worker_count(config, items) == cap
    config.thread_strategy = "fixed"
    assert select_worker_count(config, items) == 4


def test_preview_does_not_create_destination(tmp_path, capsys):
    dest = tmp_path / "missing"
    assert run_cli(["storage-plan", "--source", str(tmp_path), "--output", str(dest)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["topology"] == "shared-volume"
    assert result["storage_job_cap"] == 1
    assert not dest.exists()
