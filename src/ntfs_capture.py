"""Read-only NTFS companion acquisition. No restoration of access rights in place."""
import base64
import ctypes
import hashlib
import json
import os
import stat
import struct
import tempfile
from pathlib import Path

from transfer import _identity, _inventory, publish_new
from preservation import check, read_file, write_index

SCHEMA = "org.forensicpack.ntfs-companion/v1"


class WindowsReader:
    def __init__(self, root):
        if os.name != "nt":
            raise RuntimeError("Capture requires Windows and NTFS")
        from ctypes import wintypes as w

        class Stream(ctypes.Structure):
            _fields_ = [("size", ctypes.c_longlong), ("name", w.WCHAR * 296)]

        self.stream = Stream
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.security = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
        self.security.argtypes = [w.LPCWSTR, w.DWORD, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD)]
        self.security.restype = w.BOOL
        self.kernel.FindFirstStreamW.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(Stream), w.DWORD]
        self.kernel.FindFirstStreamW.restype = w.HANDLE
        self.kernel.FindNextStreamW.argtypes = [w.HANDLE, ctypes.POINTER(Stream)]
        self.kernel.FindNextStreamW.restype = w.BOOL
        self.kernel.FindClose.argtypes = [w.HANDLE]
        mount = ctypes.create_unicode_buffer(32768)
        fs = ctypes.create_unicode_buffer(256)
        if not self.kernel.GetVolumePathNameW(str(root), mount, len(mount)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not self.kernel.GetVolumeInformationW(mount.value, None, 0, None, None, None, fs, len(fs)):
            raise ctypes.WinError(ctypes.get_last_error())
        if fs.value.upper() != "NTFS":
            raise ValueError("Expected NTFS")

    def timestamps(self, path):
        # Exact 100 ns FILETIME ticks. Do not promise metadata change times.
        # Python 3.12+ exposes st_birthtime_ns; older Windows builds use st_ctime_ns (creation time).
        info = path.stat(follow_symlinks=False)
        created = getattr(info, "st_birthtime_ns", info.st_ctime_ns)
        return [value // 100 + 116444736000000000 for value in (created, info.st_mtime_ns)]

    def access_time(self, path):
        # Last access time in 100 ns FILETIME ticks from the same stat record.
        info = path.stat(follow_symlinks=False)
        return info.st_atime_ns // 100 + 116444736000000000

    def allocation(self, path):
        """Return logical and allocated bytes from Windows FILE_STANDARD_INFO."""
        from ctypes import wintypes as w
        if not hasattr(self, "info"):
            self.kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
            self.kernel.CreateFileW.restype = w.HANDLE
            self.kernel.GetFileInformationByHandleEx.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
            self.kernel.GetFileInformationByHandleEx.restype = w.BOOL
            self.kernel.CloseHandle.argtypes = [w.HANDLE]
            self.info = True
        handle = self.kernel.CreateFileW(str(path), 0x80, 7, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value:
            return None
        try:
            buf = ctypes.create_string_buffer(24)
            if not self.kernel.GetFileInformationByHandleEx(handle, 1, buf, 24):
                return None
            allocated, eof = struct.unpack_from("<qq", buf.raw, 0)
            if eof < 0 or allocated < 0:
                return None
            return eof, allocated
        finally:
            self.kernel.CloseHandle(handle)

    def storage_attributes(self, path):
        return path.stat(follow_symlinks=False).st_file_attributes

    def descriptor(self, path):
        size = ctypes.c_ulong()
        # OWNER | GROUP | DACL, deliberately no audit privilege request.
        self.security(str(path), 7, None, 0, ctypes.byref(size))
        if ctypes.get_last_error() != 122 or not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(size.value)
        if not self.security(str(path), 7, buf, len(buf), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buf.raw[:size.value]

    def streams(self, path):
        info = self.stream()
        handle = self.kernel.FindFirstStreamW(str(path), 0, ctypes.byref(info), 0)
        if handle == ctypes.c_void_p(-1).value:
            if ctypes.get_last_error() == 38:
                return []
            raise ctypes.WinError(ctypes.get_last_error())
        result = []
        try:
            while True:
                if info.name != "::$DATA":
                    result.append((info.name, info.size))
                if not self.kernel.FindNextStreamW(handle, ctypes.byref(info)):
                    if ctypes.get_last_error() != 38:
                        raise ctypes.WinError(ctypes.get_last_error())
                    return sorted(result)
        finally:
            self.kernel.FindClose(handle)

    def open_stream(self, path, name):
        return open(str(path) + name, "rb")


def validate_name(name):
    if not name.startswith(":") or not name.endswith(":$DATA") or len(name) <= 7 or any(
            c in name[1:-6] for c in ("/", "\\", ":", "\0")):
        raise ValueError("Unexpected stream syntax")


def read_stream(reader, path, name, size, out=None, *, cancel=None):
    check(cancel)
    validate_name(name)
    h = hashlib.sha256()
    count = 0
    with reader.open_stream(path, name) as src:
        for block in iter(lambda: src.read(1024 * 1024), b""):
            check(cancel)
            count += len(block)
            h.update(block)
            if out is not None:
                out.write(block)
    if count != size:
        raise ValueError("Stream size changed")
    return h.hexdigest()


def capture(source, output, reader_factory=WindowsReader, *, cancel=None, progress=None):
    check(cancel)
    source, output = source.absolute(), output.absolute()
    for path in (source, output.parent):
        for node in (path, *path.parents):
            _identity(node)
    if output.resolve().is_relative_to(source.resolve()) or output.exists() or output.is_symlink():
        raise ValueError("Choose a new destination outside the source")
    reader = reader_factory(source)
    before = _inventory(source, cancel=cancel)
    records = []
    linked = {}
    count = 0
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "companion"
        stage.mkdir()
        for path, ident in sorted(before.items()):
            check(cancel)
            acl = reader.descriptor(path)
            streams = reader.streams(path)
            record = {"path": path.relative_to(source).as_posix(), "owner_group_dacl": base64.b64encode(acl).decode(),
                      "file_sha256": read_file(path, cancel, expected=ident) if stat.S_ISREG(ident[2]) else None,
                      "streams": []}
            if hasattr(reader, "timestamps"):
                record["filetime"] = reader.timestamps(path)
            if hasattr(reader, "allocation") and stat.S_ISREG(ident[2]):
                sizes = reader.allocation(path)
                if sizes is not None:
                    eof, allocated = sizes
                    if eof != ident[3]:
                        raise ValueError("Logical file size changed during NTFS capture")
                    record["allocation_bytes"] = allocated
            if hasattr(reader, "storage_attributes") and stat.S_ISREG(ident[2]):
                flags = reader.storage_attributes(path)
                record["storage_attributes"] = flags
                record["sparse"] = bool(flags & stat.FILE_ATTRIBUTE_SPARSE_FILE)
                record["compressed"] = bool(flags & stat.FILE_ATTRIBUTE_COMPRESSED)
            if record["file_sha256"] and ident[1] and path.lstat().st_nlink > 1:
                prior = linked.setdefault(ident[:2], record["path"])
                if prior != record["path"]:
                    record["link_to"] = prior
            for name, size in streams:
                target = stage / f"{count:08d}.bin"
                with target.open("xb") as out:
                    sha = read_stream(reader, path, name, size, out, cancel=cancel)
                    out.flush()
                    os.fsync(out.fileno())
                if read_file(target, cancel) != sha or read_stream(reader, path, name, size, cancel=cancel) != sha:
                    raise ValueError("Alternate stream verification failed")
                record["streams"].append({"name": name, "size": size, "sha256": sha})
                count += 1
            # Access time is recorded after the reads above because reading updates it on Windows.
            if hasattr(reader, "access_time"):
                record["access_time"] = reader.access_time(path)
            if reader.descriptor(path) != acl or reader.streams(path) != streams:
                raise ValueError("Security or stream metadata changed")
            if "filetime" in record and record["filetime"] != reader.timestamps(path):
                raise ValueError("File times changed during capture")
            if "access_time" in record and record["access_time"] != reader.access_time(path):
                raise ValueError("File access time changed during capture")
            if "storage_attributes" in record and record["storage_attributes"] != reader.storage_attributes(path):
                raise ValueError("File attributes changed during capture")
            records.append(record)
            if progress:
                progress("Capturing NTFS metadata", len(records), len(before))
        if _inventory(source, cancel=cancel) != before:
            raise ValueError("Source inventory changed")
        pin = write_index(stage, {"schema": SCHEMA, "root": source.name, "entries": records})
        verify(stage, pin, cancel=cancel)
        check(cancel)
        publish_new(stage, output)
    return {"entries": len(records), "streams": count, "index_sha256": pin}


def verified_index(folder, pin, *, cancel=None, progress=None):
    check(cancel)
    _identity(folder)
    index = folder / "index.json"
    _identity(index)
    data = index.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError("Index does not match trusted digest")
    payload = json.loads(data)
    if (not isinstance(payload, dict) or payload.get("schema") != SCHEMA
            or not isinstance(payload.get("entries"), list) or not payload["entries"]):
        raise ValueError("Invalid companion index")
    count = 0
    seen = set()
    originals = {}
    for position, record in enumerate(payload["entries"], start=1):
        check(cancel)
        if not isinstance(record, dict) or not isinstance(record.get("streams"), list):
            raise ValueError("Invalid companion record")
        name = record["path"]
        if (not isinstance(name, str) or not name or name in seen or ":" in name or "\\" in name
                or (name != "." and any(p in ("", ".", "..") for p in name.split("/")))):
            raise ValueError("Unsafe or duplicate companion path")
        seen.add(name)
        sha = record["file_sha256"]
        if sha is not None and (not isinstance(sha, str) or len(sha) != 64
                                or any(c not in "0123456789abcdef" for c in sha)):
            raise ValueError("Invalid ordinary file digest")
        if "filetime" in record:
            times = record["filetime"]
            if (not isinstance(times, list) or len(times) != 2
                    or any(type(t) is not int or not 0 < t < 2**63 for t in times)):
                raise ValueError("Invalid capture timestamps")
        if "access_time" in record and (type(record["access_time"]) is not int
                                        or not 0 < record["access_time"] < 2**63):
            raise ValueError("Invalid capture access time")
        if "allocation_bytes" in record and (type(record["allocation_bytes"]) is not int
                                             or record["allocation_bytes"] < 0):
            raise ValueError("Invalid capture allocation size")
        if "sparse" in record and type(record["sparse"]) is not bool:
            raise ValueError("Invalid capture sparse flag")
        if "storage_attributes" in record or "compressed" in record:
            flags = record.get("storage_attributes")
            if (type(flags) is not int or not 0 <= flags < 2**32 or not sha
                    or record.get("sparse") is not bool(flags & stat.FILE_ATTRIBUTE_SPARSE_FILE)
                    or record.get("compressed") is not bool(flags & stat.FILE_ATTRIBUTE_COMPRESSED)):
                raise ValueError("Inconsistent NTFS storage attributes")
        comparable = {k: v for k, v in record.items() if k not in ("path", "link_to")}
        if "link_to" in record:
            if not sha or originals.get(record["link_to"]) != comparable:
                raise ValueError("Invalid or inconsistent hard link")
        else:
            originals[name] = comparable
        streams = set()
        if not base64.b64decode(record["owner_group_dacl"], validate=True):
            raise ValueError("Missing security descriptor")
        for stream in record["streams"]:
            if (not isinstance(stream, dict) or not isinstance(stream.get("name"), str)
                    or stream["name"].casefold() in streams or type(stream.get("size")) is not int
                    or stream["size"] < 0):
                raise ValueError("Invalid or duplicate stream")
            validate_name(stream["name"])
            streams.add(stream["name"].casefold())
            path = folder / f"{count:08d}.bin"
            if read_file(path, cancel) != stream["sha256"] or path.stat().st_size != stream["size"]:
                raise ValueError("Companion stream mismatch")
            count += 1
        if progress:
            progress("Verifying NTFS metadata", position, len(payload["entries"]))
    check(cancel)
    if "." not in seen or sum(1 for _ in folder.iterdir()) != count + 1:
        raise ValueError("Unexpected companion file")
    return payload, count


def verify(folder, pin, *, cancel=None, progress=None):
    _, count = verified_index(folder, pin, cancel=cancel, progress=progress)
    return {"streams": count, "status": "companion hashes verified"}
