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
        for record in entries:
            key = record["path"]
            target = targets[key]
            expected = record["file_sha256"]
            if (expected is None) != stat.S_ISDIR(inventory[paths[key]][2]):
                raise ValueError("Source type differs from companion")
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
            if security and writer.descriptor(target) != security[key]:
                raise ValueError("Restored permissions failed readback")
            if record["file_sha256"] and digest(target) != record["file_sha256"]:
                raise ValueError("Restored ordinary file mismatch")
            if writer.streams(target) != sorted((s["name"], s["size"]) for s in record["streams"]):
                raise ValueError("Restored stream inventory mismatch")
            for s in record["streams"]:
                if read_stream(writer, target, s["name"], s["size"]) != s["sha256"]:
                    raise ValueError("Restored stream mismatch")
        if _inventory(source) != inventory:
            raise ValueError("Source changed during restore")
        publish_new(stage, output)
    return {"output": str(output), "streams": count, "security_applied": bool(security)}
