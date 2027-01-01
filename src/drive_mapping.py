"""Map a filesystem path to one OS-reported local disk without opening evidence.

These are transient inventory IDs, not permanent identities. A controller can
hide physical media. Never pick the first disk of a stack or infer a disk
from a drive letter, path prefix, model name or capacity.
"""
import os
import plistlib
import re
import stat
import subprocess
import sys
from pathlib import Path

import storage_topology


def _existing_path(path, allow_missing):
    """Use the nearest existing ancestor only when components are absent."""
    target = Path(path).absolute()
    if os.name == "nt":
        import ctypes

        # Reject mapped network drives before requesting file metadata.
        if ctypes.WinDLL("kernel32").GetDriveTypeW(target.anchor) not in (2, 3):
            return None
    while True:
        try:
            target.lstat()
            break
        except FileNotFoundError:
            if not allow_missing or target == target.parent or target.name == "..":
                return None
            target = target.parent
    # Keep this outside the loop. A broken link is not a missing directory.
    return target.resolve(strict=True)


def _windows_drive(path):
    from drive_health import _windows_drives

    # The topology query requires an ordinary local volume with a single extent.
    disk = storage_topology._windows_disk(path)
    if not disk:
        return None
    rows = _windows_drives(ids={disk}, descriptor_only=True)
    if len(rows) != 1 or rows[0].get("id") != disk:
        return None
    # Reject software disks, Storage Spaces, RAID, remote and unknown buses.
    if rows[0].get("bus") in {"ata", "atapi", "1394", "usb", "sas", "sata", "sd", "mmc", "nvme", "ufs"}:
        return disk
    return None


def _linux_drive(device, root=Path("/sys/dev/block")):
    """Convert topology's whole-disk major:minor to the matching sysfs name."""
    if os.major(device) == 0:
        return None
    disk = storage_topology._linux_disk(device, root)
    if not disk or not re.fullmatch(r"linux:[0-9]+:[0-9]+", disk):
        return None
    node = (root / disk.removeprefix("linux:")).resolve(strict=True)
    source = (root / f"{os.major(device)}:{os.minor(device)}").resolve(strict=True)
    if source != node and source.parent != node:
        return None
    if any(part.startswith(("virtio", "session", "rport-")) for part in node.parts):
        return None
    if re.fullmatch(r"(?:[hs]d[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)", node.name):
        return "linux:" + node.name
    return None


def _darwin_device(device):
    """Resolve st_dev using the thread-safe BSD block-device name API."""
    import ctypes as c

    devname = c.CDLL("/usr/lib/libSystem.B.dylib").devname_r
    devname.argtypes = [c.c_int32, c.c_uint16, c.c_char_p, c.c_int]
    devname.restype = c.c_char_p
    buf = c.create_string_buffer(128)
    return (devname(device, stat.S_IFBLK, buf, len(buf)) or b"").decode("ascii")


def _darwin_info(name):
    if not isinstance(name, str) or not re.fullmatch(r"disk[0-9]+(?:s[0-9]+)*", name):
        return {}
    proc = subprocess.run(["/usr/sbin/diskutil", "info", "-plist", name], timeout=4,
                          stdin=subprocess.DEVNULL, capture_output=True)
    if proc.returncode:
        return {}
    try:
        info = plistlib.loads(proc.stdout)
    except Exception:
        # Both XML and binary plists can be incomplete or malformed.
        return {}
    if not isinstance(info, dict) or info.get("DeviceIdentifier") != name:
        return {}
    if any(info.get(key) for key in ("RAIDMaster", "RAIDSlice", "Fusion", "SystemImage")):
        return {}
    return info


def _darwin_drive(device):
    info = _darwin_info(_darwin_device(device))
    if "APFSPhysicalStores" in info:
        # ParentWholeDisk on an APFS volume is the synthesized container.
        stores = info["APFSPhysicalStores"]
        if not isinstance(stores, list) or len(stores) != 1 or not isinstance(stores[0], dict):
            return None
        info = _darwin_info(stores[0].get("APFSPhysicalStore"))
    elif "APFSContainerReference" in info or info.get("FilesystemType") == "apfs":
        return None
    if info.get("VirtualOrPhysical") != "Physical":
        return None
    whole = info.get("ParentWholeDisk")
    if isinstance(whole, str) and re.fullmatch(r"disk[0-9]+", whole):
        if re.fullmatch(whole + r"(?:s[0-9]+)?", info["DeviceIdentifier"]):
            return "darwin:" + whole
    return None


def drive_id(path: str | os.PathLike, *, allow_missing=True) -> str | None:
    """Return a matching drive_health ID, or None on an unsupported or ambiguous path."""
    try:
        raw = os.fspath(path)
        if not raw or raw.startswith(("\\\\", "//")):
            return None
        target = _existing_path(path, allow_missing)
        if target is None:
            return None
        if os.name == "nt":
            return _windows_drive(target)
        device = target.stat().st_dev
        if sys.platform.startswith("linux"):
            return _linux_drive(device)
        if sys.platform == "darwin":
            return _darwin_drive(device)
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError, AttributeError, subprocess.SubprocessError):
        return None
    return None
