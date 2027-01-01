"""Drive health hint tests: read-only shapes, unknown handling and CLI wiring."""
import json
import os
import subprocess

import pytest

import drive_health


def test_health_summary_shape(monkeypatch):
    monkeypatch.setattr(drive_health, "drives", lambda: [
        {"id": "windows:0", "name": "\\\\.\\PhysicalDrive0", "bus": "nvme", "vendor": "", "product": "SSD",
         "size": 1024, "removable": False, "predict_failure": None, "health": "Healthy",
         "operational": "OK", "media_type": "SSD"}])
    report = drive_health.health()
    assert report["count"] == 1 and report["drives"][0]["health"] == "Healthy"
    assert "unknown" in report["scope"]


def test_merge_health_keeps_unknowns():
    entries = [{"id": "windows:0", "bus": "unknown", "health": None, "operational": None, "media_type": None},
               {"id": "windows:1", "bus": "sata", "health": None, "operational": None, "media_type": None}]
    rows = {"0": {"HealthStatus": "Healthy", "OperationalStatus": "OK", "BusType": "NVMe", "MediaType": "SSD"},
            "1": {"HealthStatus": "Retired", "OperationalStatus": "Degraded", "BusType": "SATA", "MediaType": "HDD"}}
    drive_health._merge_health(entries, rows)
    assert entries[0]["health"] == "Healthy" and entries[0]["media_type"] == "SSD" and entries[0]["bus"] == "nvme"
    assert entries[1]["health"] is None and entries[1]["operational"] == "Degraded"
    assert entries[1]["bus"] == "sata"


def test_linux_sysfs_parse(tmp_path):
    for name, size, model, removable, rotational in (("sda", 2048, "Test Disk", "0", "1"),
                                                     ("sdb", 1024, "", "1", "0")):
        node = tmp_path / name
        (node / "device").mkdir(parents=True)
        (node / "queue").mkdir()
        (node / "size").write_text(f"{size}\n", encoding="ascii")
        (node / "removable").write_text(f"{removable}\n", encoding="ascii")
        (node / "queue" / "rotational").write_text(f"{rotational}\n", encoding="ascii")
        if model:
            (node / "device" / "model").write_text(f"{model}   \n", encoding="ascii")
    rows = drive_health._linux_drives(tmp_path)
    assert [r["id"] for r in rows] == ["linux:sda", "linux:sdb"]
    assert rows[0]["size"] == 2048 * 512 and rows[0]["product"] == "Test Disk" and rows[0]["rotational"] is True
    assert rows[1]["removable"] is True and rows[1]["product"] == ""


def test_smartctl_parse(monkeypatch):
    class Result:
        stdout = json.dumps({"smart_status": {"passed": False}, "temperature": {"current": 41}}).encode()

    monkeypatch.setattr(drive_health, "_smart_executable", lambda: "/usr/sbin/smartctl")
    monkeypatch.setattr(drive_health.subprocess, "run", lambda *a, **k: Result())
    assert drive_health._smartctl("/dev/sda") == {"predict_failure": True, "temperature_c": 41}
    monkeypatch.setattr(drive_health, "_smart_executable", lambda: None)
    assert drive_health._smartctl("/dev/sda") == {}


@pytest.mark.skipif(os.name != "nt", reason="Windows drive enumeration")
def test_windows_probe_unelevated():
    rows = drive_health.drives()
    assert isinstance(rows, list)
    for entry in rows:
        assert entry["id"].startswith("windows:") and entry["name"].startswith("\\\\.\\PhysicalDrive")
        assert entry["health"] in (None, "Healthy", "Warning", "Unhealthy")
        assert isinstance(entry["size"], int) and entry["size"] >= 0
        assert entry["predict_failure"] in (None, True, False)


def test_cli_drive_health(monkeypatch, capsys):
    from cli import run_cli
    monkeypatch.setattr(drive_health, "drives", lambda: [])
    assert run_cli(["drive-health"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 0 and payload["drives"] == []


def test_smartctl_read_only_ata_query_and_counters(monkeypatch):
    def query(args, **kwargs):
        assert args == ["/usr/sbin/smartctl", "-j", "-n", "standby,3,5", "-i", "-H", "-A", "/dev/sdb"]
        assert kwargs["stdin"] == subprocess.DEVNULL and kwargs["timeout"] == 5
        assert not kwargs.get("shell")
        payload = {
            "device": {"protocol": "ATA"}, "model_name": "Demo", "serial_number": "SN1\n",
            "firmware_version": "A2", "smart_status": {"passed": False},
            "power_on_time": {"hours": 8381},
            "ata_smart_attributes": {"table": [
                {"id": i, "name": name, "raw": {"value": value}} for i, name, value in (
                    (5, "Reallocated_Sector_Ct", 5), (12, "Power_Cycle_Count", 7),
                    (197, "Current_Pending_Sector", 1), (198, "Offline_Uncorrectable", 0),
                    (199, "UDMA_CRC_Error_Count", 3), (241, "Total_LBAs_Written", 200),
                )
            ]}
        }
        return subprocess.CompletedProcess(args, 24, stdout=json.dumps(payload).encode())

    monkeypatch.setattr(drive_health, "_smart_executable", lambda: "/usr/sbin/smartctl")
    monkeypatch.setattr(subprocess, "run", query)
    assert drive_health._smartctl("/dev/sdb") == {
        "protocol": "ATA", "product": "Demo", "serial": "SN1", "firmware": "A2",
        "predict_failure": True, "ata_threshold_failed": True, "power_on_hours": 8381, "power_cycles": 7,
        "reallocated_sectors": 5, "pending_sectors": 1, "uncorrectable_sectors": 0, "crc_errors": 3,
    }
    assert drive_health._smartctl("--test=long") == {}
    assert drive_health._smartctl("/dev/disk0s1") == {}
    assert drive_health._smartctl("/dev/../sdb") == {}


def test_smartctl_nvme_keeps_native_units_and_wear_above_100():
    numbers = {
        "critical_warning": 8, "temperature": 58, "available_spare": 80, "available_spare_threshold": 10,
        "percentage_used": 103, "media_errors": 4, "unsafe_shutdowns": 31, "power_cycles": 450,
        "power_on_hours": 9090, "num_err_log_entries": 12, "data_units_read": 100, "data_units_written": 9,
    }
    info = drive_health._smart_fields({"nvme_smart_health_information_log": numbers}, 8)
    assert info == {
        "predict_failure": True, "critical_warning": 8, "temperature_c": 58, "available_spare_percent": 80,
        "spare_threshold_percent": 10, "wear_percent": 103, "media_errors": 4, "unsafe_shutdowns": 31,
        "power_cycles": 450, "power_on_hours": 9090, "error_log_entries": 12, "total_bytes_read": 51_200_000,
        "total_bytes_written": 4_608_000,
    }


def test_incomplete_and_malformed_telemetry_stays_unknown():
    partial = {
        "smart_status": {"passed": True}, "temperature": {"current": False}, "power_cycle_count": -1,
        "power_on_time": [], "ata_smart_attributes": {"table": [
            None, {"id": 5, "name": "Vendor_Specific", "raw": {"value": 42}},
            {"id": 9, "name": "Power_On_Hours", "raw": {"value": 37283920, "string": "1h+00m"}},
            {"id": 197, "name": "Current_Pending_Sector", "raw": {"value": "17"}},
        ]},
        "nvme_smart_health_information_log": {"available_spare": 200, "critical_warning": -4},
    }
    assert list(drive_health._smart_fields(partial, 4)) == ["smart_note"]
    assert drive_health._smart_fields(partial, 3) == {}
    assert drive_health._smart_fields({**partial, "smartctl": {"exit_status": 2}}, 0) == {}
    assert drive_health._smart_fields([], 0) == {}
    assert drive_health._smart_fields({"smart_status": {"passed": "true"}}, 0) == {}
    assert drive_health._smart_fields({"smart_status": {"passed": False}}, 4)["predict_failure"] is True


@pytest.mark.parametrize("failure", [PermissionError(), subprocess.TimeoutExpired("smartctl", 5), b"x", b"[]"])
def test_smartctl_tool_errors_are_nonfatal(monkeypatch, failure):
    def query(*args, **kwargs):
        if isinstance(failure, Exception):
            raise failure
        return subprocess.CompletedProcess(args, 0, stdout=failure)

    monkeypatch.setattr(drive_health, "_smart_executable", lambda: "/usr/sbin/smartctl")
    monkeypatch.setattr(subprocess, "run", query)
    assert drive_health._smartctl("/dev/sda") == {}


def test_linux_selected_drives_query_only_requested_physical_disks(tmp_path, monkeypatch):
    for name in ("sda", "sdb", "loop0", "sdc"):
        node = tmp_path / name
        node.mkdir()
        (node / "size").write_text("0" if name == "sdc" else "100")
        if name != "loop0":
            (node / "device").mkdir()
            (node / "device/serial").write_text("A-" + name)
    assert [row["id"] for row in drive_health._linux_drives(tmp_path)] == ["linux:sda", "linux:sdb"]
    calls = []
    probe = drive_health._linux_drives
    from types import SimpleNamespace

    monkeypatch.setattr(drive_health, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(drive_health, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(drive_health, "_linux_drives", lambda ids: probe(tmp_path, ids=ids))
    monkeypatch.setattr(drive_health, "_smartctl", lambda device, timeout: calls.append(device) or {})
    assert drive_health.drives(set()) == []
    rows = drive_health.drives({"linux:sdb", "linux:loop0", "linux:missing"})
    assert calls == ["/dev/sdb"]
    assert rows[0]["predict_failure"] is None and rows[0]["serial"] == "A-sdb" and rows[0]["smart_note"]


def test_windows_reliability_is_bound_to_disk_number(monkeypatch):
    def query(args, timeout):
        assert args[:4] == ["system-powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
        script = args[-1]
        assert "Get-Disk -Number @(12)" in script and "Get-StorageReliabilityCounter -Disk $disk" in script
        assert "Get-PhysicalDisk -UniqueId" in script and "Set-" not in script and "Start-" not in script
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps([
            {"DeviceId": 12, "Temperature": 54, "PowerOnHours": 23, "Wear": 5, "ReadErrorsUncorrected": 7,
             "WriteErrorsUncorrected": 0}, {"DeviceId": 9, "Temperature": 45}
        ]).encode())

    monkeypatch.setattr(drive_health, "_installed", lambda *args: "system-powershell.exe")
    monkeypatch.setattr(drive_health, "_run", query)
    metrics = drive_health._windows_health([12, True, "4;other", -1])
    assert list(metrics) == ["12"]
    rows = [{"id": "windows:12"}, {"id": "windows:9"}]
    drive_health._merge_health(rows, metrics)
    assert rows[0]["temperature_c"] == 54 and rows[0]["wear_percent"] == 5
    assert rows[0]["power_on_hours"] == 23 and rows[0]["read_errors_uncorrected"] == 7
    assert rows[0]["write_errors_uncorrected"] == 0 and rows[0]["smart_source"] == "Windows Storage"
    assert rows[1] == {"id": "windows:9"}


def test_windows_targeted_queries_do_not_clear_os_failure(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(drive_health, "os", SimpleNamespace(name="nt"))
    calls = []
    monkeypatch.setattr(drive_health, "_windows_drives", lambda ids: [
        {"id": "windows:6", "name": r"\\.\PhysicalDrive6", "bus": "sata", "predict_failure": True}])
    monkeypatch.setattr(drive_health, "_windows_health", lambda indices: calls.append(indices) or {})
    monkeypatch.setattr(drive_health, "_smartctl", lambda device, timeout: calls.append(device) or {
        "predict_failure": False, "power_on_hours": 23})
    row, = drive_health.drives({"windows:6"})
    assert calls == [[6], "/dev/pd6"]
    assert row["predict_failure"] is True and row["power_on_hours"] == 23


def test_windows_descriptor_only_and_prediction_control_codes(monkeypatch):
    import ctypes
    import struct
    from types import SimpleNamespace
    from unittest.mock import Mock

    def query(handle, code, payload, payload_size, data, size, count, _):
        assert handle == 42
        if code == 0x002D1400:
            assert payload == bytes(12)
            struct.pack_into("<I", data, 4, 64)
            struct.pack_into("<I", data, 24, 36)
            struct.pack_into("<I", data, 28, 17)
            data[36:39] = b"SN2"
        if code == 0x002D1100:
            struct.pack_into("<I", data, 0, 1)
        count._obj.value = size
        return True

    kernel = SimpleNamespace(CreateFileW=Mock(return_value=42), DeviceIoControl=Mock(side_effect=query), CloseHandle=Mock())
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: kernel, raising=False)
    ids = {"windows:42", "windows:ignore"}
    row, = drive_health._windows_drives(ids, descriptor_only=True)
    assert row["bus"] == "nvme" and row["serial"] == "SN2"
    kernel.CreateFileW.assert_called_once_with(r"\\.\PhysicalDrive42", 0, 3, None, 3, 0, None)
    assert kernel.DeviceIoControl.call_count == 1
    kernel.CloseHandle.assert_called_once_with(42)
    kernel.DeviceIoControl.reset_mock()
    row, = drive_health._windows_drives(ids)
    assert row["predict_failure"] is True
    assert [call.args[1] for call in kernel.DeviceIoControl.call_args_list] == [0x002D1400, 0x000700A0, 0x002D1100]
    assert kernel.CloseHandle.call_count == 2


def test_darwin_queries_skip_virtual_and_avoid_unrelated_drives(monkeypatch):
    import plistlib
    calls = []

    def query(args, timeout):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=plistlib.dumps({
            "DeviceIdentifier": args[-1], "VirtualOrPhysical": "Virtual" if args[-1] == "disk2" else "Physical",
            "Whole": True, "SMARTStatus": "Verified", "TotalSize": 100, "BusProtocol": "USB",
        }))

    monkeypatch.setattr(drive_health, "_run", query)
    rows = drive_health._darwin_drives(ids={"darwin:disk2", "darwin:disk3", "darwin:disk0s1", "darwin:-bad"})
    assert [call[-1] for call in calls] == ["disk2", "disk3"]
    assert all(call[:-1] == ["/usr/sbin/diskutil", "info", "-plist"] for call in calls)
    assert [row["id"] for row in rows] == ["darwin:disk3"]
    assert rows[0]["predict_failure"] is False and rows[0]["bus"] == "usb"
