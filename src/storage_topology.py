"""Read-only OS storage hints. Never infer independent disks from drive letters."""
import os
import struct
import sys
from pathlib import Path


def _linux_disk(device, root=Path("/sys/dev/block")):
    node = (root / f"{os.major(device)}:{os.minor(device)}").resolve(strict=True)
    if (node / "partition").exists():
        node = node.parent
    if "virtual" in node.parts or not (node / "device").exists():
        return None
    if any((node / "slaves").iterdir()):
        return None
    return "linux:" + (node / "dev").read_text(encoding="ascii").strip()


def _parse_extents(data):
    # VOLUME_DISK_EXTENTS contains an aligned array of DISK_EXTENT records.
    if len(data) < 32 or struct.unpack_from("<I", data)[0] != 1:
        return None
    disk, start, size = struct.unpack_from("<I4xqq", data, 8)
    if disk == 0xffffffff or start < 0 or size <= 0:
        return None
    return f"windows:{disk}"


def _windows_disk(path):
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL("kernel32", use_last_error=True)
    mount = c.create_unicode_buffer(32768)
    volume = c.create_unicode_buffer(128)
    if not kernel.GetVolumePathNameW(str(path.resolve(strict=True)), mount, len(mount)):
        return None
    if kernel.GetDriveTypeW(mount) not in (2, 3):
        return None
    if not kernel.GetVolumeNameForVolumeMountPointW(mount, volume, len(volume)):
        return None
    open_volume = kernel.CreateFileW
    open_volume.restype = w.HANDLE
    open_volume.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    handle = open_volume(volume.value.rstrip(chr(92)), 0, 3, None, 3, 0, None)
    if handle in (None, w.HANDLE(-1).value):
        return None
    try:
        data = c.create_string_buffer(32)
        count = w.DWORD()
        if not kernel.DeviceIoControl(w.HANDLE(handle), 0x00560000, None, 0, data,
                                      len(data), c.byref(count), None):
            return None
        return _parse_extents(data.raw[:count.value])
    finally:
        kernel.CloseHandle(w.HANDLE(handle))


def disk_id(path, device):
    if os.name == "nt":
        return _windows_disk(path)
    if sys.platform.startswith("linux"):
        return _linux_disk(device)
    return None


def assess(items, destination):
    """Return a per-session hint for top-level input paths and output."""
    try:
        target = Path(destination).absolute()
        while not target.exists() and target.parent != target:
            target = target.parent
        device = target.stat().st_dev
        sources = {}
        for item in items:
            volume = item.stat().st_dev
            if volume == device:
                return "shared-volume"
            sources.setdefault(volume, item)
        if not sources or not device or 0 in sources:
            return "unknown"
        output_disk = disk_id(target, device)
        if not output_disk:
            return "unknown"
        for volume, path in sources.items():
            source_disk = disk_id(path, volume)
            if not source_disk:
                return "unknown"
            if source_disk == output_disk:
                return "shared-disk"
        return "distinct-os-disks"
    except (OSError, ValueError, RuntimeError, OverflowError):
        return "unknown"
