"""Read-only drive health hints for the local machine.

Enumerates physical drives and reports bus type, size, removable state and the
SMART predict-failure flag where the operating system exposes it. Never changes
disk, partition, mount or power state and never requires elevation. A missing
or unsupported value is reported as unknown rather than inferred.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

MAX_DRIVES = 32
BUS_TYPES = {0: "unknown", 1: "scsi", 2: "atapi", 3: "ata", 4: "1394", 5: "ssa", 6: "fibre", 7: "usb",
             8: "raid", 9: "iscsi", 10: "sas", 11: "sata", 12: "sd", 13: "mmc", 14: "virtual",
             15: "file-backed-virtual", 16: "storage-space", 17: "nvme", 18: "scm", 19: "ufs"}


def _windows_drives():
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
        raw = buffer[offset:end if end != -1 else len(buffer)]
        return raw.decode("ascii", "replace").strip()

    drives = []
    for index in range(MAX_DRIVES):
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
            geometry = query(handle, 0x000700A0, c.create_string_buffer(1024))
            if geometry and len(geometry) >= 32:
                entry["size"] = struct.unpack_from("<q", geometry, 24)[0]
            # Predict failure may require read access and elevation; unknown is acceptable.
            failure = query(handle, 0x074400, c.create_string_buffer(528))
            if failure and len(failure) >= 4:
                entry["predict_failure"] = bool(struct.unpack_from("<I", failure, 0)[0])
            drives.append(entry)
        finally:
            kernel.CloseHandle(handle)
    return drives


def _linux_drives(root=None):
    drives = []
    root = Path(root) if root is not None else Path("/sys/block")
    if not root.is_dir():
        return drives
    for node in sorted(root.iterdir()):
        if not (node / "size").is_file():
            continue
        try:
            sectors = int((node / "size").read_text(encoding="ascii").strip())
            model = (node / "device/model").read_text(encoding="ascii").strip() if (node / "device/model").is_file() else ""
            removable = (node / "removable").read_text(encoding="ascii").strip() == "1" if (node / "removable").is_file() else None
            rotational = (node / "queue/rotational").read_text(encoding="ascii").strip() == "1" if (node / "queue/rotational").is_file() else None
        except (OSError, ValueError):
            continue
        drives.append({"id": "linux:" + node.name, "name": "/dev/" + node.name, "bus": "unknown", "vendor": "",
                       "product": model, "size": sectors * 512, "removable": removable, "predict_failure": None,
                       "rotational": rotational, "health": None, "operational": None, "media_type": None,
                       "temperature_c": None})
    return drives


def _smartctl(device):
    """Optional smartmontools read-only health query. Absent tool means unknown."""
    executable = shutil.which("smartctl")
    if not executable:
        return {}
    try:
        result = subprocess.run([executable, "-j", "-H", device], capture_output=True, timeout=20,
                                stdin=subprocess.DEVNULL)
        payload = json.loads(result.stdout.decode("utf-8", "replace"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    status = payload.get("smart_status", {}).get("passed") if isinstance(payload.get("smart_status"), dict) else None
    temperature = payload.get("temperature", {}).get("current") if isinstance(payload.get("temperature"), dict) else None
    return {"predict_failure": (not status) if isinstance(status, bool) else None,
            "temperature_c": temperature if isinstance(temperature, int) else None}


def _windows_health():
    """Optional Storage module query. HealthStatus is an OS hint, not a SMART report."""
    executable = shutil.which("powershell") or shutil.which("pwsh")
    if not executable:
        return {}
    command = ("Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,MediaType,HealthStatus,"
               "OperationalStatus,BusType | ConvertTo-Json -Compress")
    try:
        result = subprocess.run([executable, "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, timeout=25, stdin=subprocess.DEVNULL)
        rows = json.loads(result.stdout.decode("utf-8", "replace") or "[]")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    if isinstance(rows, dict):
        rows = [rows]
    merged = {}
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get("DeviceId") is not None:
            merged[str(row["DeviceId"])] = row
    return merged


def _merge_health(entries, health):
    for entry in entries:
        index = entry["id"].split(":", 1)[-1]
        row = health.get(index)
        if not row:
            continue
        entry["health"] = row.get("HealthStatus") if row.get("HealthStatus") in ("Healthy", "Warning", "Unhealthy") else None
        entry["operational"] = row.get("OperationalStatus") if isinstance(row.get("OperationalStatus"), str) else None
        entry["media_type"] = row.get("MediaType") if row.get("MediaType") in ("HDD", "SSD", "SCM") else None
        if entry.get("bus") in (None, "unknown") and isinstance(row.get("BusType"), str):
            entry["bus"] = row["BusType"].lower()


def _darwin_drives():
    executable = shutil.which("diskutil")
    if not executable:
        return []
    try:
        result = subprocess.run([executable, "list", "-plist"], capture_output=True, timeout=20,
                                stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return []
    import plistlib
    try:
        payload = plistlib.loads(result.stdout)
    except Exception:
        return []
    drives = []
    for disk in payload.get("AllDisksAndPartitions", []):
        identifier = disk.get("DeviceIdentifier")
        if not identifier or not disk.get("Partitions"):
            continue
        info = subprocess.run([executable, "info", "-plist", identifier], capture_output=True, timeout=20,
                              stdin=subprocess.DEVNULL)
        try:
            meta = plistlib.loads(info.stdout)
        except Exception:
            meta = {}
        drives.append({"id": "darwin:" + identifier, "name": "/dev/" + identifier, "bus": "unknown",
                       "vendor": "", "product": meta.get("MediaName", ""),
                       "size": meta.get("TotalSize", 0), "removable": meta.get("Removable"),
                       "predict_failure": None, "solid_state": meta.get("SolidState"), "health": None,
                       "operational": None, "media_type": None, "temperature_c": None})
    return drives


def drives():
    if os.name == "nt":
        entries = _windows_drives()
        _merge_health(entries, _windows_health())
        return entries
    if sys.platform.startswith("linux"):
        entries = _linux_drives()
        for entry in entries:
            entry.update({k: v for k, v in _smartctl(entry["name"]).items() if v is not None})
        return entries
    if sys.platform == "darwin":
        entries = _darwin_drives()
        for entry in entries:
            entry.update({k: v for k, v in _smartctl(entry["name"]).items() if v is not None})
        return entries
    return []


def health():
    """Summarize local drive health hints. No writes, no elevation."""
    entries = drives()
    return {"drives": entries, "count": len(entries),
            "scope": "Read-only local drive hints from OS APIs. SMART predict-failure is not a full SMART attribute "
                     "report; unavailable fields are unknown, not inferred."}