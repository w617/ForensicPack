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


@pytest.mark.parametrize("hint,workers", [
    ("shared-disk", 1), ("unknown", 1), ("distinct-os-disks", 2),
])
@pytest.mark.parametrize("embed", [False, True])
def test_auto_matches_serial_member_digests(tmp_path, monkeypatch, hint, workers, embed):
    from pathlib import Path
    import hashlib
    import threading
    import zipfile

    import core_v2
    from test_hardening_core import callbacks, config_for
    from utils import ADAPTIVE_ZIP_LABEL

    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    monkeypatch.setattr(os, "cpu_count", lambda: 4)
    source = tmp_path / "input"
    expected = {}
    for case in ("A", "B"):
        (source / case).mkdir(parents=True)
        for name, data in [("same.bin", case.encode() * 120000), ("empty", b"")]:
            (source / case / name).write_bytes(data)
            expected[f"{case}/{name}"] = hashlib.sha256(data).digest()

    def package(strategy, count):
        config = config_for(source, tmp_path / strategy, thread_strategy=strategy,
                            threads=4 if strategy == "auto" else count, embed_manifest_in_archive=embed,
                            compress_level_label=ADAPTIVE_ZIP_LABEL)
        log = []
        cb = callbacks()
        cb.log_cb = lambda message, *_: log.append(message)
        results = core_v2.run_session(config, cb)
        assert len(results) == 2
        assert any(f"Parallel Threads: {count} ({strategy})" in line for line in log)
        observed = {}
        for result in results:
            assert result.content_verify == "PASS"
            with zipfile.ZipFile(result.archive_path) as archive:
                manifest = json.loads(Path(result.external_manifest_json).read_bytes())
                files = manifest["files"]
                assert len(files) == 2
                declared = {row["archive_path"]: bytes.fromhex(row["hashes"]["SHA256"])
                            for row in files}
                assert len(declared) == 2
                assert len({name.split("/")[0] for name in declared}) == 1
                embedded = manifest["embedded_manifest"]
                names = [m.filename for m in archive.infolist() if not m.is_dir()]
                assert len(names) == len(set(names))
                if embed:
                    name, digest = embedded
                    assert name not in declared
                    assert set(names) == set(declared) | {name}
                    data = archive.read(name)
                    assert data == Path(result.manifest_path).read_bytes()
                    assert hashlib.sha256(data).digest() == bytes.fromhex(digest)
                    lines = data.decode("utf-8-sig").splitlines()
                    assert [line for line in lines if line.startswith("Archive Path: ")] == [
                        f"Archive Path: {row['archive_path']}" for row in files]
                    assert [line for line in lines if line.startswith("SHA256: ")] == [
                        f"SHA256: {row['hashes']['SHA256']}" for row in files]
                else:
                    assert embedded is None
                    assert set(names) == set(declared)
                for path, expected_digest in declared.items():
                    assert path not in observed
                    observed[path] = hashlib.sha256(archive.read(path)).digest()
                    assert observed[path] == expected_digest
        return observed

    assert package("fixed", 1) == expected
    monkeypatch.setattr(storage, "assess", lambda *_: hint)
    if workers == 2:
        original = core_v2._process_single_item
        barrier = threading.Barrier(2, timeout=10)

        def concurrent(*args, **kwargs):
            barrier.wait()
            return original(*args, **kwargs)

        monkeypatch.setattr(core_v2, "_process_single_item", concurrent)
    assert package("auto", workers) == expected
    assert {p.relative_to(source).as_posix(): hashlib.sha256(p.read_bytes()).digest()
            for p in source.rglob("*") if p.is_file()} == expected
