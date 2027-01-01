"""Synthetic OS routing and failure cases. No real disk probes."""
import os
import plistlib
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import drive_health
import drive_mapping as mapping


def test_missing_output_under_existing_folder(tmp_path, monkeypatch):
    intended = tmp_path / "new" / "output"
    calls = []

    def lookup(value):
        calls.append(value)
        return "detected"

    for name in ("_linux_drive", "_windows_drive", "_darwin_drive"):
        monkeypatch.setattr(mapping, name, lookup)
    assert mapping.drive_id(str(intended), allow_missing=False) is None
    assert mapping.drive_id(str(intended)) == "detected"
    assert calls == [tmp_path.resolve() if os.name == "nt" else tmp_path.stat().st_dev]
    assert not intended.parent.exists()


def test_unknown_path_never_falls_back_to_another_drive(monkeypatch, tmp_path):
    def denied(*_):
        raise PermissionError

    monkeypatch.setattr(mapping, "_existing_path", denied)
    assert mapping.drive_id(tmp_path) is None
    monkeypatch.setattr(mapping, "_existing_path", lambda path: pytest.fail("Unexpected filesystem access"))
    for value in ("", None, r"\\host\share\case", "//host/share", r"\\.\PhysicalDrive0"):
        assert mapping.drive_id(value) is None


@pytest.mark.skipif(os.name == "nt", reason="Unix symlink fixture")
def test_missing_child_of_dangling_link(tmp_path, monkeypatch):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "missing", target_is_directory=True)
    monkeypatch.setattr(mapping, "_linux_drive", lambda *_: pytest.fail("Dangling link"))
    monkeypatch.setattr(mapping, "_darwin_drive", lambda *_: pytest.fail("Dangling link"))
    assert mapping.drive_id(link / "future") is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux device numbers")
@pytest.mark.parametrize("name,partition", [("sdb", "sdb1"), ("nvme0n1", "nvme0n1p2"), ("mmcblk0", "mmcblk0p1")])
def test_linux_partition_and_whole_disk(tmp_path, name, partition):
    node = tmp_path / "devices" / name
    for child in ("device", "slaves", partition):
        (node / child).mkdir(parents=True)
    (node / "dev").write_text("8:0\n")
    (node / partition / "partition").write_text("1\n")
    (tmp_path / "8:0").symlink_to(node)
    (tmp_path / "8:1").symlink_to(node / partition)
    assert mapping._linux_drive(os.makedev(8, 1), tmp_path) == f"linux:{name}"
    assert mapping._linux_drive(os.makedev(8, 0), tmp_path) == f"linux:{name}"
    (node / "slaves" / "other").touch()
    assert mapping._linux_drive(os.makedev(8, 1), tmp_path) is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux device numbers")
@pytest.mark.parametrize("subdir", ["virtual/sda", "virtio2/sda", "session1/sda", "rport-1/sda", "md0", "dm-0"])
def test_linux_unsupported_backing_devices(tmp_path, subdir):
    node = tmp_path / subdir
    (node / "device").mkdir(parents=True)
    (node / "slaves").mkdir()
    (node / "dev").write_text("8:0\n")
    (tmp_path / "8:0").symlink_to(node)
    assert mapping._linux_drive(os.makedev(8, 0), tmp_path) is None
    assert mapping._linux_drive(os.makedev(0, 2), tmp_path) is None


@pytest.mark.parametrize("bus,expected", [("nvme", "windows:7"), ("usb", "windows:7"),
                                          ("virtual", None), ("raid", None), ("iscsi", None),
                                          ("storage-space", None), ("unknown", None)])
def test_windows_only_query_single_extent(monkeypatch, bus, expected):
    def descriptors(*, ids, descriptor_only):
        assert ids == {"windows:7"} and descriptor_only
        return [{"id": "windows:7", "bus": bus}]

    monkeypatch.setattr(drive_health, "_windows_drives", descriptors)
    monkeypatch.setattr(mapping.storage_topology, "_windows_disk", lambda path: "windows:7")
    assert mapping._windows_drive(Path("source")) == expected
    monkeypatch.setattr(mapping.storage_topology, "_windows_disk", lambda path: None)
    assert mapping._windows_drive(Path("target")) is None


def mock_darwin(monkeypatch, rows):
    calls = []

    def command(args, **options):
        assert args[:3] == ["/usr/sbin/diskutil", "info", "-plist"]
        assert options["stdin"] == subprocess.DEVNULL and 0 < options["timeout"] <= 5
        assert not options.get("shell")
        name = args[3]
        calls.append(name)
        return SimpleNamespace(returncode=0, stdout=plistlib.dumps(rows[name]))

    monkeypatch.setattr(mapping.subprocess, "run", command)
    monkeypatch.setattr(mapping, "_darwin_device", lambda device: "disk3s1")
    return calls


def test_darwin_apfs_identifies_physical_store_not_container(monkeypatch):
    volume = {"DeviceIdentifier": "disk3s1", "VirtualOrPhysical": "Virtual", "ParentWholeDisk": "disk3",
              "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]}
    store = {"DeviceIdentifier": "disk0s2", "ParentWholeDisk": "disk0", "VirtualOrPhysical": "Physical"}
    calls = mock_darwin(monkeypatch, {"disk3s1": volume, "disk0s2": store})
    assert mapping._darwin_drive(123) == "darwin:disk0"
    assert calls == ["disk3s1", "disk0s2"]
    store["VirtualOrPhysical"] = "Virtual"
    assert mapping._darwin_drive(123) is None


@pytest.mark.parametrize("stores", [[], [{"APFSPhysicalStore": "disk0s1"}, {"APFSPhysicalStore": "disk9s2"}],
                                    [{"APFSPhysicalStore": "-all"}], ["disk0s1"], {}])
def test_darwin_refuses_multiple_or_invalid_stores(monkeypatch, stores):
    volume = {"DeviceIdentifier": "disk3s1", "APFSPhysicalStores": stores}
    calls = mock_darwin(monkeypatch, {"disk3s1": volume})
    assert mapping._darwin_drive(123) is None
    assert calls == ["disk3s1"]


def test_darwin_direct_partition_and_unsupported_media(monkeypatch):
    volume = {"DeviceIdentifier": "disk3s1", "ParentWholeDisk": "disk3", "VirtualOrPhysical": "Physical"}
    mock_darwin(monkeypatch, {"disk3s1": volume})
    assert mapping._darwin_drive(123) == "darwin:disk3"
    for change in ({"Fusion": True}, {"RAIDMaster": True}, {"DeviceIdentifier": "disk4s1"},
                   {"ParentWholeDisk": "disk1"}, {"VirtualOrPhysical": "Virtual"}, {"FilesystemType": "apfs"}):
        mock_darwin(monkeypatch, {"disk3s1": {**volume, **change}})
        assert mapping._darwin_drive(123) is None


@pytest.mark.skipif(os.name == "nt", reason="Simulating a POSIX platform")
def test_diskutil_timeout_and_invalid_output_return_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(mapping, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(mapping, "_darwin_device", lambda device: "disk3s1")

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("diskutil", 4)

    monkeypatch.setattr(mapping.subprocess, "run", timeout)
    assert mapping.drive_id(tmp_path) is None
    monkeypatch.setattr(mapping.subprocess, "run", lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=b"bad"))
    assert mapping.drive_id(tmp_path) is None


def test_windows_drive_id_rejects_disagreement(tmp_path, monkeypatch):
    import ctypes

    monkeypatch.setattr(mapping, "os", SimpleNamespace(name="nt", fspath=os.fspath))
    kernel = SimpleNamespace(GetDriveTypeW=lambda root: 3)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name: kernel, raising=False)
    monkeypatch.setattr(mapping.storage_topology, "_windows_disk", lambda path: "windows:7")
    rows = [{"id": "windows:7", "bus": "sata"}]
    monkeypatch.setattr(drive_health, "_windows_drives", lambda **kwargs: rows)
    assert mapping.drive_id(tmp_path) == "windows:7"
    rows[0]["id"] = "windows:6"
    assert mapping.drive_id(tmp_path) is None
    rows.append({"id": "windows:7", "bus": "sata"})
    assert mapping.drive_id(tmp_path) is None
    rows.clear()
    assert mapping.drive_id(tmp_path) is None
    kernel.GetDriveTypeW = lambda root: 4
    monkeypatch.setattr(mapping.storage_topology, "_windows_disk", lambda _: pytest.fail("Network drive"))
    assert mapping.drive_id(tmp_path) is None


@pytest.mark.skipif(os.name == "nt", reason="Simulating a POSIX platform")
def test_darwin_path_to_store_with_bsd_block_device(tmp_path, monkeypatch):
    import ctypes
    import stat

    forms = {
        "disk3s1": {"DeviceIdentifier": "disk3s1", "ParentWholeDisk": "disk3",
                    "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]},
        "disk0s2": {"DeviceIdentifier": "disk0s2", "ParentWholeDisk": "disk0", "VirtualOrPhysical": "Physical"},
    }
    native_lookup = mapping._darwin_device
    calls = mock_darwin(monkeypatch, forms)
    monkeypatch.setattr(mapping, "_darwin_device", native_lookup)
    monkeypatch.setattr(mapping, "sys", SimpleNamespace(platform="darwin"))

    def devname(device, kind, buf, size):
        assert device == tmp_path.stat().st_dev and kind == stat.S_IFBLK and len(buf) == size
        return b"disk3s1"

    monkeypatch.setattr(ctypes, "CDLL", lambda name: SimpleNamespace(devname_r=devname))
    assert mapping.drive_id(tmp_path / "future") == "darwin:disk0"
    assert calls == ["disk3s1", "disk0s2"]
