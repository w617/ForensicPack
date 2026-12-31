"""Restore only to fresh copies. Index paths never become filesystem operands."""
import base64
import ctypes
import os
import shutil
import stat
import tempfile
from pathlib import Path

from ntfs_capture import WindowsReader, read_stream, verified_index
from transfer import _identity, _inventory, publish_new
from vault import copy, digest


class WindowsWriter(WindowsReader):
    def create_stream(self, path, name):
        return open(str(path) + name, "xb")

    def set_times(self, path, ticks, access=None):
        from ctypes import wintypes as w
        open_file = self.kernel.CreateFileW
        open_file.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
        open_file.restype = w.HANDLE
        set_time = self.kernel.SetFileTime
        ptr = ctypes.POINTER(w.FILETIME)
        set_time.argtypes = [w.HANDLE, ptr, ptr, ptr]
        set_time.restype = w.BOOL
        self.kernel.CloseHandle.argtypes = [w.HANDLE]
        # FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, backup semantics for directories, open reparse point.
        handle = open_file(str(path), 0x100, 7, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            created, written = (w.FILETIME(t & 0xffffffff, t >> 32) for t in ticks)
            last = w.FILETIME(access & 0xffffffff, access >> 32) if access is not None else None
            if not set_time(handle, ctypes.byref(created),
                            ctypes.byref(last) if last is not None else None, ctypes.byref(written)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self.kernel.CloseHandle(handle)

    def apply(self, path, live):
        from ctypes import wintypes as w
        setter = ctypes.WinDLL("advapi32", use_last_error=True).SetFileSecurityW
        setter.argtypes = [w.LPCWSTR, w.DWORD, w.LPVOID]
        setter.restype = w.BOOL
        # Never feed a descriptor decoded from an imported document to Windows.
        if self.descriptor(path) != live and not setter(str(path), 7, ctypes.create_string_buffer(live)):
            raise ctypes.WinError(ctypes.get_last_error())


def restore(source, folder, pin, output, reference=None, factory=WindowsWriter):
    source, folder, output = source.absolute(), folder.absolute(), output.absolute()
    if reference:
        reference = reference.absolute()
    for root in (source, folder, reference, output.parent):
        if root is None:
            continue
        for path in (root, *root.parents):
            _identity(path)
        if root in (source, folder, reference) and output.resolve().is_relative_to(root.resolve()):
            raise ValueError("Destination overlaps input")
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    payload, count = verified_index(folder, pin)
    inventory = _inventory(source)
    paths = {p.relative_to(source).as_posix(): p for p in inventory}
    entries = payload["entries"]
    if len(entries) != len(paths) or {r["path"] for r in entries} != paths.keys():
        raise ValueError("Ordinary source inventory differs from companion")
    writer = factory(output.parent)
    security = {}
    if reference:
        refs = {p.relative_to(reference).as_posix(): p for p in _inventory(reference)}
        if refs.keys() != paths.keys():
            raise ValueError("Security reference inventory differs")
        for record in entries:
            key = record["path"]
            live = writer.descriptor(refs[key])
            if live != base64.b64decode(record["owner_group_dacl"], validate=True):
                raise ValueError("Live security descriptor differs from capture")
            security[key] = live
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "restored"
        targets = {}
        for key, path in sorted(paths.items(), key=lambda item: len(item[1].parts)):
            target = stage / path.relative_to(source)
            targets[key] = target
            if stat.S_ISDIR(inventory[path][2]):
                target.mkdir()
        index = 0
        links = 0
        timed = 0
        access_timed = 0
        for record in entries:
            key = record["path"]
            target = targets[key]
            expected = record["file_sha256"]
            if (expected is None) != stat.S_ISDIR(inventory[paths[key]][2]):
                raise ValueError("Source type differs from companion")
            if "link_to" in record:
                if digest(paths[key]) != expected:
                    raise ValueError("Hard link ordinary file mismatch")
                os.link(targets[record["link_to"]], target)
                index += len(record["streams"])
                links += 1
                continue
            if expected is not None:
                if not isinstance(expected, str) or len(expected) != 64:
                    raise ValueError("Missing ordinary file digest")
                copy(paths[key], target, expected)
            for stream in record["streams"]:
                blob = folder / f"{index:08d}.bin"
                _identity(blob)
                with blob.open("rb") as src, writer.create_stream(target, stream["name"]) as out:
                    shutil.copyfileobj(src, out, 1024 * 1024)
                    out.flush()
                    os.fsync(out.fileno())
                index += 1
        for key in sorted(security, key=lambda k: len(targets[k].parts), reverse=True):
            writer.apply(targets[key], security[key])
        for record in entries:
            key = record["path"]
            target = targets[key]
            if "link_to" in record and not target.samefile(targets[record["link_to"]]):
                raise ValueError("Restored hard link failed readback")
            if security and writer.descriptor(target) != security[key]:
                raise ValueError("Restored permissions failed readback")
            if record["file_sha256"] and digest(target) != record["file_sha256"]:
                raise ValueError("Restored ordinary file mismatch")
            if writer.streams(target) != sorted((s["name"], s["size"]) for s in record["streams"]):
                raise ValueError("Restored stream inventory mismatch")
            for s in record["streams"]:
                if read_stream(writer, target, s["name"], s["size"]) != s["sha256"]:
                    raise ValueError("Restored stream mismatch")
        # Apply times after content readback so reads cannot move the restored access time.
        for record in entries:
            if "filetime" in record and "link_to" not in record:
                if record.get("access_time") is not None:
                    writer.set_times(targets[record["path"]], record["filetime"], record["access_time"])
                    access_timed += 1
                else:
                    writer.set_times(targets[record["path"]], record["filetime"])
                timed += 1
        for record in entries:
            target = targets[record["path"]]
            if "filetime" in record and writer.timestamps(target) != record["filetime"]:
                raise ValueError("Restored timestamps failed readback")
            if "access_time" in record and writer.access_time(target) != record["access_time"]:
                raise ValueError("Restored access time failed readback")
        if _inventory(source) != inventory:
            raise ValueError("Source changed during restore")
        publish_new(stage, output)
    # Earlier v1 captures inferred sparsity from allocation. Keep them readable
    # without presenting inferred flags as observed file attributes.
    observed = [record for record in entries if "storage_attributes" in record]
    return {"output": str(output), "streams": count, "security_applied": bool(security),
            "hard_links": links, "timestamps_applied": timed, "access_times_applied": access_timed,
            "sparse_entries": sum(r["sparse"] for r in observed),
            "compressed_entries": sum(r["compressed"] for r in observed),
            "unconfirmed_storage_entries": sum(bool(r["file_sha256"]) for r in entries) - len(observed),
            "not_restored": ["SACL audit entries", "Sparse or compressed extent layout",
                             "Metadata change time", "Reparse point targets",
                             "Owner, group and DACL unless a matching live reference is supplied"],
            "scope": "Restored ordinary data, alternate streams, available timestamps and in-tree hard links. "
                     "Storage flags describe the captured source. Not a filesystem image."}
