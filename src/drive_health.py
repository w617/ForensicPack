"""Read-only drive health hints for the local machine.

Collects OS metadata and optional SMART attributes for selected physical disks.
No elevation, writes, media scans, self-tests or device configuration changes.
Read requests may wake hardware. Missing measurements remain unknown.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

MAX_DRIVES = 32
BUS_TYPES = {0: "unknown", 1: "scsi", 2: "atapi", 3: "ata", 4: "1394", 5: "ssa", 6: "fibre", 7: "usb",
             8: "raid", 9: "iscsi", 10: "sas", 11: "sata", 12: "sd", 13: "mmc", 14: "virtual",
             15: "file-backed-virtual", 16: "storage-space", 17: "nvme", 18: "scm", 19: "ufs"}


def _windows_drives(ids=None, *, descriptor_only=False):
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = w.HANDLE
    kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    kernel.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.c_void_p, w.DWORD,
                                       c.POINTER(w.DWORD), c.c_void_p]
    kernel.DeviceIoControl.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]

    def query(handle, code, data, payload=None):
        count = w.DWORD()
        if payload is None:
            ok = kernel.DeviceIoControl(handle, code, None, 0, data, len(data), c.byref(count), None)
        else:
            ok = kernel.DeviceIoControl(handle, code, payload, len(payload), data, len(data),
                                        c.byref(count), None)
        return data.raw[:count.value] if ok else None

    descriptor_query = struct.pack("<III", 0, 0, 0)

    def text(buffer, offset, limit):
        if not offset:
            return ""
        end = buffer.find(b"\0", offset, min(offset + limit, len(buffer)))
        raw = buffer[offset:end if end != -1 else offset + limit]
        return _text(raw.decode("ascii", "replace"))

    drives = []
    indices = range(MAX_DRIVES) if ids is None else sorted(
        int(key[8:]) for key in ids if re.fullmatch("windows:(0|[1-9][0-9]{0,8})", key)
    )
    for index in indices:
        path = f"\\\\.\\PhysicalDrive{index}"
        handle = kernel.CreateFileW(path, 0, 3, None, 3, 0, None)
        if handle in (None, w.HANDLE(-1).value):
            continue
        try:
            entry = {"id": f"windows:{index}", "name": path, "bus": "unknown", "vendor": "", "product": "",
                     "size": 0, "removable": None, "predict_failure": None, "health": None,
                     "operational": None, "media_type": None}
            descriptor = query(handle, 0x002D1400, c.create_string_buffer(1024), descriptor_query)
            if descriptor and len(descriptor) >= 36:
                size = struct.unpack_from("<I", descriptor, 4)[0]
                if 36 <= size <= len(descriptor):
                    entry["removable"] = bool(descriptor[10])
                    bus = struct.unpack_from("<I", descriptor, 28)[0]
                    entry["bus"] = BUS_TYPES.get(bus, f"bus-{bus}")
                    entry["vendor"] = text(descriptor, struct.unpack_from("<I", descriptor, 12)[0], 64)
                    entry["product"] = text(descriptor, struct.unpack_from("<I", descriptor, 16)[0], 64)
                    entry["firmware"] = text(descriptor, struct.unpack_from("<I", descriptor, 20)[0], 32)
                    entry["serial"] = text(descriptor, struct.unpack_from("<I", descriptor, 24)[0], 128)
            if descriptor_only:
                drives.append(entry)
                continue
            geometry = query(handle, 0x000700A0, c.create_string_buffer(1024))
            if geometry and len(geometry) >= 32:
                entry["size"] = struct.unpack_from("<q", geometry, 24)[0]
            # IOCTL_STORAGE_PREDICT_FAILURE, 4-byte flag and 512 vendor bytes.
            failure = query(handle, 0x002D1100, c.create_string_buffer(516))
            if failure and len(failure) >= 516:
                entry["predict_failure"] = bool(struct.unpack_from("<I", failure, 0)[0])
            drives.append(entry)
        finally:
            kernel.CloseHandle(handle)
    return drives


def _read_text(node):
    try:
        return _text(node.read_text(encoding="ascii", errors="replace"))
    except OSError:
        return ""


def _linux_drives(root=None, ids=None):
    root = Path(root) if root is not None else Path("/sys/block")
    rows = []
    try:
        nodes = sorted(root.iterdir())
    except OSError:
        return []
    for node in nodes:
        key = "linux:" + node.name
        if ids is not None and key not in ids:
            continue
        try:
            path = node.resolve(strict=True)
            if any(p == "virtual" or p.startswith(("virtio", "session", "rport-")) for p in path.parts):
                continue
            if not (node / "device").is_dir():
                continue
            sectors = int(_read_text(node / "size"))
            if sectors <= 0:
                continue
        except (OSError, ValueError, RuntimeError):
            continue
        bus = "unknown"
        for part in path.parts:
            if re.fullmatch(r"(ata|usb|nvme)[0-9]+", part):
                bus = part.rstrip("0123456789")
                break
        flags = {"0": False, "1": True}
        rotational = flags.get(_read_text(node / "queue/rotational"))
        rows.append({"id": key, "name": "/dev/" + node.name, "bus": bus, "size": sectors * 512,
                     "vendor": _read_text(node / "device/vendor"), "product": _read_text(node / "device/model"),
                     "serial": _read_text(node / "device/serial"),
                     "firmware": _read_text(node / "device/firmware_rev") or _read_text(node / "device/rev"),
                     "removable": flags.get(_read_text(node / "removable")), "rotational": rotational,
                     "predict_failure": None, "health": None, "operational": None, "media_type": None,
                     "temperature_c": None})
    return rows


def _text(value):
    if not isinstance(value, str):
        return ""
    return "".join(char for char in value[:160] if char.isprintable()).strip()


def _number(value, low=0, high=2**128 - 1):
    # JSON booleans, strings and unavailable values are not measurements.
    return value if type(value) is int and low <= value <= high else None


def _obj(value):
    return value if isinstance(value, dict) else {}


def _run(args, timeout):
    # In particular, never run an executable from a case directory on Windows.
    return subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          cwd=os.path.dirname(args[0]), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _installed(folder, relative):
    root = Path(os.environ.get(folder, ""))
    candidate = root / relative
    return str(candidate) if root.is_absolute() and candidate.is_file() else None


def _smart_executable():
    if os.name == "nt":
        for folder in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
            exe = _installed(folder, "smartmontools/bin/smartctl.exe")
            if exe:
                return exe
        return None
    # Do not search user-controlled PATH or the process working directory.
    locations = "/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/opt/homebrew/sbin:/opt/homebrew/bin"
    return shutil.which("smartctl", path=locations)


# Names matter. SMART IDs and raw formats can be repurposed by drive vendors.
_ATA_FIELDS = {
    5: ("reallocated_sectors", ("Reallocated_Sector_Ct", "Reallocated_Sector_Count")),
    9: ("power_on_hours", ("Power_On_Hours",)),
    12: ("power_cycles", ("Power_Cycle_Count",)),
    197: ("pending_sectors", ("Current_Pending_Sector", "Current_Pending_Sector_Count")),
    198: ("uncorrectable_sectors", ("Offline_Uncorrectable", "Offline_Uncorrectable_Sector_Ct")),
    199: ("crc_errors", ("UDMA_CRC_Error_Count", "CRC_Error_Count")),
}
_NVME_FIELDS = {
    "power_cycles": "power_cycles", "power_on_hours": "power_on_hours",
    "unsafe_shutdowns": "unsafe_shutdowns", "media_errors": "media_errors",
    "num_err_log_entries": "error_log_entries",
}


def _smart_fields(payload, code):
    if not isinstance(payload, dict) or _number(code, high=255) is None:
        return {}
    code |= _number(_obj(payload.get("smartctl")).get("exit_status"), high=255) or 0
    if code & 3:
        # Bad command, device open failure or standby. Never infer a health verdict.
        return {}
    status = _obj(payload.get("smart_status"))
    passed = status.get("passed")
    nvme = _obj(payload.get("nvme_smart_health_information_log"))
    fields = {
        "serial": _text(payload.get("serial_number")),
        "firmware": _text(payload.get("firmware_version")),
        "product": _text(payload.get("model_name")),
        "protocol": _text(_obj(payload.get("device")).get("protocol")),
        "temperature_c": _number(_obj(payload.get("temperature")).get("current", nvme.get("temperature")), -80, 200),
        "power_on_hours": _number(_obj(payload.get("power_on_time")).get("hours")),
        "power_cycles": _number(payload.get("power_cycle_count")),
        "wear_percent": _number(nvme.get("percentage_used"), high=255),
        "available_spare_percent": _number(nvme.get("available_spare"), high=100),
        "spare_threshold_percent": _number(nvme.get("available_spare_threshold"), high=100),
        "critical_warning": _number(nvme.get("critical_warning", _obj(status.get("nvme")).get("value")), high=255),
    }
    if passed is False or code & 8:
        fields["predict_failure"] = True
    elif passed is True and not code & (4 | 16):
        fields["predict_failure"] = False
    if code & 16:
        fields["ata_threshold_failed"] = True
    if code & 32:
        fields["ata_threshold_history"] = True
    if code & 64:
        fields["device_error_log"] = True
    if code & 128:
        fields["self_test_errors"] = True
    if code & 4:
        fields["smart_note"] = "Some SMART queries failed. Coverage is incomplete."
    for key, target in _NVME_FIELDS.items():
        if (value := _number(nvme.get(key))) is not None:
            fields[target] = value
    # NVMe reports thousands of 512-byte units, rounded up. ATA 241/242
    # vendor units are ambiguous and cannot safely be converted to bytes.
    for direction in ("read", "written"):
        units = _number(nvme.get("data_units_" + direction))
        if units is not None:
            fields["total_bytes_" + direction] = units * 512000
    table = _obj(payload.get("ata_smart_attributes")).get("table")
    for row in table if isinstance(table, list) else ():
        attr = _obj(row)
        spec = _ATA_FIELDS.get(_number(attr.get("id")))
        if spec and attr.get("name") in spec[1] and fields.get(spec[0]) is None:
            raw = _obj(attr.get("raw"))
            value = _number(raw.get("value"), high=2**48 - 1)
            if "string" not in raw or raw["string"] == str(value):
                fields[spec[0]] = value
    return {k: v for k, v in fields.items() if v is not None and v != ""}


def _smartctl(device, timeout=5):
    """No command to change settings, force access, start a test or scan the media."""
    if not re.fullmatch(r"/dev/(?:[sh]d[a-z]+|nvme[0-9]+n[0-9]+|disk[0-9]+|pd[0-9]+)", device):
        return {}
    executable = _smart_executable()
    if not executable:
        return {}
    try:
        # Request a standby guard where supported. A bridge or the driver's
        # autodetection can still wake hardware even for read-only queries.
        result = _run([executable, "-j", "-n", "standby,3,5", "-i", "-H", "-A", device], timeout)
        payload = json.loads(result.stdout)
        code = getattr(result, "returncode", 0)
        return _smart_fields(payload, code)
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        return {}


# Get-Disk Number is the PhysicalDrive index. Get-PhysicalDisk DeviceId
# alone need not refer to the same disk, especially with Storage Spaces.
_STORAGE_QUERY = r"""
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Get-Disk -Number @({numbers}) | ForEach-Object {
    $disk = $_
    $physical = $null
    if ($disk.UniqueId) {
        $matchesById = @(Get-PhysicalDisk -UniqueId $disk.UniqueId | Where-Object { $_.UniqueId -eq $disk.UniqueId })
        if ($matchesById.Count -eq 1) { $physical = $matchesById[0] }
    }
    $counter = Get-StorageReliabilityCounter -Disk $disk
    if ($counter.DeviceId -ne [string]$disk.Number) { $counter = $null }
    $device = if ($physical) { $physical } else { $disk }
    [PSCustomObject]@{
        DeviceId = $disk.Number
        MediaType = [string]$device.MediaType
        HealthStatus = [string]$device.HealthStatus
        OperationalStatus = ($device.OperationalStatus -join ', ')
        BusType = [string]$disk.BusType
        Temperature = $counter.Temperature
        PowerOnHours = $counter.PowerOnHours
        Wear = $counter.Wear
        ReadErrorsUncorrected = $counter.ReadErrorsUncorrected
        WriteErrorsUncorrected = $counter.WriteErrorsUncorrected
    }
} | ConvertTo-Json -Compress
"""


def _windows_health(numbers):
    executable = _installed("SystemRoot", "System32/WindowsPowerShell/v1.0/powershell.exe")
    indices = [str(i) for i in numbers if _number(i, high=0xfffffffe) is not None]
    if not executable or not indices:
        return {}
    command = _STORAGE_QUERY.replace("{numbers}", ",".join(indices))
    try:
        result = _run([executable, "-NoProfile", "-NonInteractive", "-Command", command], 7)
        rows = json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        return {}
    if isinstance(rows, dict):
        rows = [rows]
    return {str(row["DeviceId"]): row for row in rows if isinstance(row, dict)
            and str(row.get("DeviceId")) in indices} if isinstance(rows, list) else {}


def _merge_health(entries, health):
    for entry in entries:
        index = entry["id"].split(":", 1)[-1]
        row = health.get(index)
        if not row:
            continue
        entry["health"] = row.get("HealthStatus") if row.get("HealthStatus") in ("Healthy", "Warning", "Unhealthy") else None
        entry["operational"] = _text(row.get("OperationalStatus")) or None
        entry["media_type"] = row.get("MediaType") if row.get("MediaType") in ("HDD", "SSD", "SCM") else None
        if entry.get("bus") in (None, "unknown") and _text(row.get("BusType")):
            entry["bus"] = _text(row["BusType"]).lower()
        reliability = {
            "temperature_c": _number(row.get("Temperature"), 1, 200),
            "wear_percent": _number(row.get("Wear"), high=100),
            "power_on_hours": _number(row.get("PowerOnHours")),
            "read_errors_uncorrected": _number(row.get("ReadErrorsUncorrected")),
            "write_errors_uncorrected": _number(row.get("WriteErrorsUncorrected")),
        }
        for key, value in reliability.items():
            if value is not None:
                entry[key] = value
                entry["smart_source"] = "Windows Storage"


def _diskutil(*args, timeout):
    import plistlib
    try:
        result = _run(["/usr/sbin/diskutil", *args], timeout)
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode:
        return {}
    try:
        return _obj(plistlib.loads(result.stdout))
    except Exception:
        # Incomplete XML and binary plists can raise different parser exceptions.
        return {}


def _darwin_drives(ids=None, deadline=None):
    if ids is None:
        disks = _diskutil("list", "-plist", "physical", timeout=5).get("AllDisksAndPartitions")
        if not isinstance(disks, list):
            return []
        identifiers = [_obj(disk).get("DeviceIdentifier") for disk in disks]
    else:
        identifiers = sorted(key.removeprefix("darwin:") for key in ids if key.startswith("darwin:"))
    rows = []
    for identifier in identifiers:
        if not isinstance(identifier, str) or not re.fullmatch("disk[0-9]+", identifier):
            continue
        remaining = deadline - time.monotonic() if deadline is not None else 5
        if remaining <= 0:
            break
        meta = _diskutil("info", "-plist", identifier, timeout=min(5, remaining))
        if (meta.get("DeviceIdentifier") != identifier or meta.get("VirtualOrPhysical") != "Physical"
                or not meta.get("Whole")):
            continue
        status = meta.get("SMARTStatus")
        rows.append({"id": "darwin:" + identifier, "name": "/dev/" + identifier,
                     "bus": _text(meta.get("BusProtocol")).lower() or "unknown",
                     "vendor": "", "product": _text(meta.get("MediaName")),
                     "size": _number(meta.get("TotalSize")) or 0, "removable": meta.get("Removable"),
                     "predict_failure": {"Verified": False, "Failing": True}.get(_text(status)),
                     "solid_state": meta.get("SolidState"), "health": None,
                     "operational": None, "media_type": None, "temperature_c": None})
    return rows


def drives(ids=None):
    """Read native and optional SMART hints for all local disks or just the requested OS IDs."""
    if ids is not None and not ids:
        return []
    deadline = time.monotonic() + (12 if ids is not None else 30)
    if os.name == "nt":
        entries = _windows_drives(ids)
        entries = [d for d in entries if d["bus"] not in {"raid", "virtual", "file-backed-virtual", "storage-space", "iscsi"}]
        if entries:
            _merge_health(entries, _windows_health([int(d["id"].split(":")[1]) for d in entries]))
    elif sys.platform.startswith("linux"):
        entries = _linux_drives(ids=ids)
    elif sys.platform == "darwin":
        entries = _darwin_drives(ids=ids, deadline=deadline)
    else:
        return []
    for entry in entries:
        if entry.get("predict_failure") is not None and "smart_source" not in entry:
            entry["smart_source"] = "OS SMART status"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            entry["smart_note"] = "SMART query time budget exhausted."
            continue
        device = entry["name"]
        if os.name == "nt":
            index = int(entry["id"].split(":")[1])
            if index > 255:
                entry["smart_note"] = "Physical drive number outside the smartctl device range."
                continue
            device = f"/dev/pd{index}"
        details = _smartctl(device, timeout=min(5, remaining))
        os_failure = entry.get("predict_failure") is True
        if details:
            if details.get("serial"):
                entry["smart_serial"] = True
            entry.update(details)
            if os_failure:
                # Never replace an OS failure indication with a SMART pass.
                entry["predict_failure"] = True
            sources = [entry.get("smart_source"), "smartctl"]
            entry["smart_source"] = " + ".join(source for source in sources if source)
        if "predict_failure" not in details:
            entry.setdefault("smart_note", "SMART status unavailable or incomplete. Check access, support and standby state.")
    return entries


def health():
    """Compatibility API for the read-only inventory, with serials redacted."""
    from drive_review import export_report, snapshot
    return export_report(snapshot())
