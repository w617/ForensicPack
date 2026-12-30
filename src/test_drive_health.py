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

    monkeypatch.setattr(drive_health.shutil, "which", lambda name: "/usr/sbin/smartctl" if name == "smartctl" else None)
    monkeypatch.setattr(drive_health.subprocess, "run", lambda *a, **k: Result())
    assert drive_health._smartctl("/dev/sda") == {"predict_failure": True, "temperature_c": 41}
    monkeypatch.setattr(drive_health.shutil, "which", lambda name: None)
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