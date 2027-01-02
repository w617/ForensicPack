"""Read-only, independently verifiable metadata companions. No restore operations."""
import ctypes
import hashlib
import os
import re
import stat
import sys
from pathlib import Path

import fs_compat
import ntfs_capture
from preservation import check, checked_path, load_index, new_folder, read_file, write_index
from transfer import _identity, _inventory, native_path

SCHEMA = "org.forensicpack.metadata-companion/v1"
_WINDOWS = os.name == "nt"
_DARWIN = sys.platform == "darwin"
_RESOURCE_FORK = "com.apple.ResourceFork"


def _darwin_xattr(path, name=None, offset=0, length=0):
    """Darwin has different listxattr/getxattr signatures than Linux."""
    lib = ctypes.CDLL(None, use_errno=True)
    fn = lib.listxattr if name is None else lib.getxattr
    fn.restype = ctypes.c_ssize_t
    buf = ctypes.create_string_buffer(length) if length else None
    args = [os.fsencode(path)]
    if name is not None:
        args.append(os.fsencode(name))
    args.extend([buf, ctypes.c_size_t(length)])
    if name is not None:
        if offset >= 2**32:
            raise ValueError("Resource fork exceeds Darwin's xattr offset limit.")
        args.append(ctypes.c_uint32(offset))
    result = fn(*args, 1)  # XATTR_NOFOLLOW
    if result < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(path))
    if not length:
        return result
    if result != length:
        raise ValueError(f"Extended attribute changed while reading: {path}")
    return buf.raw


def _names(path):
    if _DARWIN:
        size = _darwin_xattr(path)
        raw = _darwin_xattr(path, length=size) if size else b""
        if raw and not raw.endswith(b"\x00"):
            raise ValueError("Incomplete Darwin attribute listing.")
        names = [os.fsdecode(name) for name in raw.split(b"\x00")[:-1]]
    elif hasattr(os, "listxattr") and hasattr(os, "getxattr"):
        names = os.listxattr(path, follow_symlinks=False)
    else:
        raise OSError("Extended attribute enumeration is unavailable on this host.")
    if any(not name for name in names) or len(names) != len(set(names)):
        raise ValueError(f"Invalid or duplicate extended attributes: {path}")
    return sorted(names)


def _blocks(path, name, cancel):
    check(cancel)
    if _DARWIN:
        size = _darwin_xattr(path, name)
        # Only the resource fork supports positional reads.
        step = (1 << 20) if name == _RESOURCE_FORK else max(size, 1)
        for offset in range(0, size, step):
            check(cancel)
            yield _darwin_xattr(path, name, offset, min(size - offset, step))
    else:
        yield os.getxattr(path, name, follow_symlinks=False)


def _attribute(path, name, cancel, output=None):
    digest = hashlib.sha256()
    size = 0
    for block in _blocks(path, name, cancel):
        digest.update(block)
        size += len(block)
        if output is not None:
            output.write(block)
    return {"name": name, "size": size, "sha256": digest.hexdigest()}


def _attributes(path, stage, cancel, start):
    records = []
    names = _names(path)
    for number, name in enumerate(names, start=start):
        target = stage / f"{number:08d}.bin"
        with target.open("xb") as output:
            record = _attribute(path, name, cancel, output)
            output.flush()
            os.fsync(output.fileno())
        if _attribute(path, name, cancel) != record:
            raise ValueError(f"Extended attribute changed during capture: {path}")
        records.append(record)
    if _names(path) != names:
        raise ValueError(f"Extended attribute list changed during capture: {path}")
    return records


def _entry(path, source, expected):
    checked_path(path)
    info = path.lstat()
    names = fs_compat.aliases(path)
    if names["status"] == "error" or names["long_name"] != path.name:
        raise ValueError(f"Cannot confirm the exact directory entry: {path}")
    if _identity(path) != expected:
        raise ValueError(f"Source changed during metadata capture: {path}")
    record = dict(path=path.relative_to(source).as_posix(),
                  kind="file" if stat.S_ISREG(info.st_mode) else "directory",
                  dev=info.st_dev, ino=info.st_ino, mode=info.st_mode, nlink=info.st_nlink,
                  size=info.st_size, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns,
                  atime_ns=info.st_atime_ns, long_name=names["long_name"],
                  short_name=names["short_name"], alias_status=names["status"])
    if not _WINDOWS:
        record.update(uid=info.st_uid, gid=info.st_gid)
    if hasattr(info, "st_birthtime_ns"):
        record["birthtime_ns"] = info.st_birthtime_ns
    elif hasattr(info, "st_birthtime"):
        record["birthtime"] = info.st_birthtime
    return record


def capture(source: Path, destination: Path, *, cancel=None, progress=None):
    """Hash primary data and preserve host-visible metadata in a fresh folder."""
    source = native_path(source)
    with new_folder(source, destination, cancel) as stage:
        before = _inventory(source, cancel=cancel)
        records = []
        scope = ("NTFS owner, group, DACL and named data streams." if _WINDOWS else
                 "Host-visible xattrs including exposed ACLs and resource forks.")
        index = {"schema": SCHEMA, "root": source.name, "entries": records,
                 "platform": "ntfs" if _WINDOWS else "posix",
                 "scope": "Primary file hashes only. Access times observed during enumeration. " + scope}
        count = 0
        for path, identity in before.items():
            check(cancel)
            record = _entry(path, source, identity)
            record.update(file_sha256=None, xattrs=[])
            if not _WINDOWS:
                attrs = _attributes(path, stage, cancel, count)
                count += len(attrs)
                record["xattrs"] = attrs
                if record["kind"] == "file":
                    record["file_sha256"] = read_file(path, cancel, expected=identity)
            records.append(record)
            if progress:
                progress("Capturing metadata", len(records), len(before))
        if _WINDOWS:
            result = ntfs_capture.capture(source, stage / "ntfs", cancel=cancel, progress=progress)
            index["ntfs_sha256"] = result["index_sha256"]
            companion = load_index(stage / "ntfs", index["ntfs_sha256"], ntfs_capture.SCHEMA)
            hashes = {item["path"]: item["file_sha256"] for item in companion["entries"]}
            for record in records:
                record["file_sha256"] = hashes[record["path"]]
        pin = write_index(stage, index)
        result = verify(stage, pin, cancel=cancel, progress=progress)
        for (path, identity), record in zip(before.items(), records):
            check(cancel)
            current = _entry(path, source, identity)
            # Reading a mounted volume may advance its access times.
            if any(current[key] != record[key] for key in current if key != "atime_ns"):
                raise ValueError(f"Metadata changed during capture: {path}")
        if _inventory(source, cancel=cancel) != before:
            raise ValueError("Source inventory changed during metadata capture.")
    return result


def _validate(record, root, windows, seen):
    if not isinstance(record, dict):
        raise ValueError("Invalid metadata entry.")
    name = record.get("path")
    if (not isinstance(name, str) or name in seen or "\x00" in name
            or (name != "." and any(c in ("", ".", "..") for c in name.split("/")))):
        raise ValueError("Invalid or duplicate metadata path.")
    parent, _, leaf = name.rpartition("/")
    if name != "." and seen.get(parent or ".") != "directory":
        raise ValueError("Missing parent directory in metadata.")
    kind = record.get("kind")
    keys = ["size", "mode", "dev", "ino", "nlink", "atime_ns", "mtime_ns", "ctime_ns"]
    if not windows:
        keys.extend(["uid", "gid"])
    if (any(type(record.get(key)) is not int for key in keys) or record["size"] < 0
            or kind not in ("directory", "file") or not isinstance(record.get("xattrs"), list)
            or record.get("long_name") != (root if name == "." else leaf)):
        raise ValueError("Incomplete metadata entry.")
    short = record.get("short_name")
    expected = ("present" if short else "absent") if windows else "unsupported"
    if (record.get("alias_status") != expected or "short_name" not in record
            or short is not None and (not windows or not isinstance(short, str) or not short)):
        raise ValueError("Invalid name metadata.")
    digest = record.get("file_sha256")
    if kind == "file":
        if (not stat.S_ISREG(record["mode"]) or not isinstance(digest, str)
                or not re.fullmatch("[a-f0-9]{64}", digest)):
            raise ValueError("Missing or invalid primary digest.")
    elif not stat.S_ISDIR(record["mode"]) or digest is not None:
        raise ValueError("Invalid directory metadata.")
    seen[name] = kind


def verify(directory: Path, pin: str, *, cancel=None, progress=None):
    """Verify the companion against a separately retained pin without accessing source data."""
    check(cancel)
    directory = checked_path(directory)
    before = _inventory(directory, cancel=cancel)
    index = load_index(directory, pin, SCHEMA)
    records = index.get("entries")
    root = index.get("root")
    if (not isinstance(records, list) or not records or not isinstance(root, str)
            or not root or "/" in root or "\x00" in root or root in (".", "..")
            or index.get("platform") not in ("ntfs", "posix")):
        raise ValueError("Invalid metadata index.")
    windows = index["platform"] == "ntfs"
    count = streams = 0
    seen = {}
    for position, record in enumerate(records, start=1):
        check(cancel)
        _validate(record, root, windows, seen)
        names = set()
        for attr in record["xattrs"]:
            if (windows or not isinstance(attr, dict) or not isinstance(attr.get("name"), str)
                    or not attr["name"] or "\x00" in attr["name"] or attr["name"] in names
                    or type(attr.get("size")) is not int):
                raise ValueError("Invalid or duplicate extended attribute.")
            names.add(attr["name"])
            target = directory / f"{count:08d}.bin"
            if read_file(target, cancel) != attr.get("sha256") or target.stat().st_size != attr["size"]:
                raise ValueError("Extended attribute verification failed.")
            count += 1
        if progress:
            progress("Verifying metadata", position, len(records))
    if windows:
        inner = directory / "ntfs"
        nested_pin = index.get("ntfs_sha256")
        streams = ntfs_capture.verify(inner, nested_pin, cancel=cancel, progress=progress)["streams"]
        companion = load_index(inner, nested_pin, ntfs_capture.SCHEMA)
        if (companion.get("root") != root or
                {e["path"]: e["file_sha256"] for e in companion["entries"]} !=
                {e["path"]: e["file_sha256"] for e in records}):
            raise ValueError("NTFS and metadata inventories disagree.")
    if sum(1 for _ in directory.iterdir()) != count + 1 + int(windows):
        raise ValueError("Unexpected files in metadata companion.")
    if _inventory(directory, cancel=cancel) != before:
        raise ValueError("Companion changed during verification.")
    return dict(entries=len(records), xattrs=count, streams=streams, index_sha256=pin.lower())
