"""Operator-approved mapped ZIP derivatives. Originals are never renamed.

The index binds source names, observed aliases, portable member names and
SHA-256 digests to one ZIP. An independent index pin is required to verify or
restore. Restoration publishes only after checking exact on-disk spellings.
"""
import hashlib
import json
import os
import stat
import zipfile

import fs_compat
from history import utc_now
from preservation import check, checked_path, check_locations, load_index, new_folder, read_file, write_index
from transfer import _identity

SCHEMA = "org.forensicpack.portable-zip/v1"
ARCHIVE = "mapped.zip"


def _identity_of(entry):
    return tuple(entry[k] for k in ("dev", "ino", "mode", "size", "mtime_ns", "ctime_ns"))


def _review(source, destination, preview, mapping, cancel):
    if (not isinstance(preview, dict) or preview.get("schema") != fs_compat.SCHEMA
            or preview.get("complete") is not True or not isinstance(mapping, dict) or not mapping
            or mapping != preview.get("proposed_mapping")):
        raise ValueError("A complete scan and the exact reviewed name plan are required.")
    current = fs_compat.scan(source, destination, cancel=cancel)
    if (not current["complete"] or current["source"]["path"] != preview["source"]["path"]
            or current["entries"] != preview.get("entries")
            or current["root_identity"] != preview.get("root_identity")
            or mapping != current["proposed_mapping"]):
        raise ValueError("Source or name plan changed. Repeat the compatibility review.")
    limit = current["destination"]["max_file_bytes"]
    if limit and current["bytes"] >= limit:
        raise ValueError("Mapped ZIP exceeds the destination file limit. Choose a larger-file filesystem.")
    if current["destination"]["read_only"]:
        raise ValueError("Destination volume reports read-only access.")
    return current


def _progress(progress, phase, index, count):
    if progress:
        progress(phase, index, count)


def create(source, destination, mapping, *, preview, cancel=None, progress=None):
    """Publish a portable derivative in a new folder with its original name index."""
    check(cancel)
    source, destination = check_locations(source, destination)
    current = _review(source, destination, preview, mapping, cancel)
    entries = current["entries"]
    approved = current["proposed_mapping"]
    base = source if source.is_dir() else source.parent
    with new_folder(source, destination, cancel) as stage:
        archive = stage / ARCHIVE
        rows = []
        with archive.open("xb") as raw:
            with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as bundle:
                for index, entry in enumerate(entries, 1):
                    check(cancel)
                    original = entry["path"]
                    path = checked_path(base / original)
                    identity = _identity_of(entry)
                    if _identity(path) != identity:
                        raise ValueError(f"Source changed after review: {original!r}")
                    member = zipfile.ZipInfo(approved[original])
                    member.create_system = 3
                    directory = entry["kind"] == "directory"
                    member.external_attr = ((stat.S_IFDIR | 0o700) << 16 | 0x10 if directory
                                            else (stat.S_IFREG | 0o600) << 16)
                    member.file_size = 0 if directory else entry["size"]
                    if directory:
                        bundle.writestr(member, b"")
                        digest = None
                    else:
                        with bundle.open(member, "w", force_zip64=member.file_size >= zipfile.ZIP64_LIMIT) as dest:
                            digest = read_file(path, cancel, dest, identity)
                    rows.append(dict(original=original, mapped=member.filename, kind=entry["kind"],
                                     size=member.file_size, sha256=digest, long_name=entry["long_name"],
                                     short_name=entry["short_name"], alias_status=entry["status"]))
                    _progress(progress, "Creating mapped ZIP", index, len(entries))
            raw.flush()
            os.fsync(raw.fileno())
        payload = dict(schema=SCHEMA, utc=utc_now(), entries=rows, archive_sha256=read_file(archive, cancel),
                       files=current["files"], directories=current["directories"], bytes=current["bytes"],
                       scope="Logical files and directory names. Preserve filesystem metadata separately.")
        pin = write_index(stage, payload)
        before = {p: _identity(p) for p in stage.iterdir()}
        limit = current["destination"]["max_file_bytes"]
        if limit and any(identity[3] > limit for identity in before.values()):
            raise ValueError("Mapped ZIP or index exceeds the destination file limit.")
        result = verify(stage, pin, cancel=cancel, progress=progress)
        _review(source, destination, preview, approved, cancel)
        if before != {p: _identity(p) for p in stage.iterdir()}:
            raise ValueError("Staged archive or index changed before publication.")
    return dict(result, path=str(destination))


def _validated_index(directory, pin):
    payload = load_index(directory, pin, SCHEMA)
    # Require the canonical representation written by write_index. Ambiguous
    # duplicate keys and non-finite numbers cannot be interpreted as a plan.
    data = json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii") + b"\n"
    if hashlib.sha256(data).hexdigest() != pin.lower():
        raise ValueError("Invalid portable index encoding.")
    rows = payload.get("entries")
    if not isinstance(rows, list) or not rows:
        raise ValueError("Missing portable index entries.")
    originals, directories, total = {}, set(), 0
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("original"), str)
                or not isinstance(row.get("mapped"), str) or type(row.get("size")) is not int or row["size"] < 0):
            raise ValueError("Invalid portable index entry.")
        original = row["original"]
        leaf = fs_compat._components(original)[-1]
        status = row.get("alias_status")
        alias = row.get("short_name")
        if (row.get("long_name") != leaf or status not in ("absent", "present", "unsupported")
                or "short_name" not in row or (status != "present" and alias is not None)
                or (status == "present" and (not isinstance(alias, str) or not alias
                                             or any(char in alias for char in "/\\\0")))):
            raise ValueError("Invalid long or short filename record.")
        if original in originals:
            raise ValueError("Duplicate portable source path.")
        if original.endswith("/"):
            if row.get("kind") != "directory" or row["size"] or row.get("sha256") is not None:
                raise ValueError("Invalid directory entry.")
            directories.add(original)
        else:
            if row.get("kind") != "file" or not isinstance(row.get("sha256"), str) or len(row["sha256"]) != 64:
                raise ValueError("Invalid file entry.")
            total += row["size"]
        originals[original] = row["mapped"]
    for original in originals:
        parent, sep, _ = original.removesuffix("/").rpartition("/")
        if (sep and parent + "/" not in directories) or (original.endswith("/") and original[:-1] in originals):
            raise ValueError("Missing or conflicting parent directory.")
    if fs_compat.propose_mapping(originals, directory) != originals:
        raise ValueError("Index does not match the deterministic portable name plan.")
    counts = dict(files=len(rows) - len(directories), directories=len(directories), bytes=total)
    if any(type(payload.get(key)) is not int or payload[key] != value for key, value in counts.items()):
        raise ValueError("Portable inventory totals do not match.")
    return payload


def _copy_member(stream, row, cancel, output=None):
    digest = hashlib.sha256()
    read = 0
    while True:
        check(cancel)
        block = stream.read(1 << 20)
        if not block:
            break
        read += len(block)
        if read > row["size"]:
            raise ValueError("Oversized portable member.")
        digest.update(block)
        if output is not None:
            output.write(block)
    if read != row["size"] or digest.hexdigest() != row["sha256"]:
        raise ValueError(f"Portable file hash mismatch: {row['original']!r}")


def _member(bundle, member, row, target, cancel):
    directory = row["kind"] == "directory"
    if (member.orig_filename != row["mapped"] or member.filename != row["mapped"]
            or member.file_size != row["size"] or member.is_dir() != directory
            or stat.S_IFMT(member.external_attr >> 16) != (stat.S_IFDIR if directory else stat.S_IFREG)
            or member.compress_type != zipfile.ZIP_STORED or member.compress_size != member.file_size
            or member.flag_bits & 1):
        raise ValueError("Unexpected portable ZIP member or attributes.")
    path = None
    if target is not None:
        parts = fs_compat._components(row["original"])
        if os.name == "nt" and any(fs_compat._unsafe(part) for part in parts):
            raise ValueError("An original path cannot be restored literally on Windows. Retain the portable ZIP.")
        path = target.joinpath(*parts)
        if not path.is_relative_to(target):
            raise ValueError("Restore target outside private staging.")
        checked_path(path.parent)
    with bundle.open(member) as src:
        if directory:
            if src.read(1):
                raise ValueError("Nonempty directory entry.")
            if path:
                path.mkdir(mode=0o700)
        elif path is None:
            _copy_member(src, row, cancel)
        else:
            with path.open("xb") as output:
                _copy_member(src, row, cancel, output)
                output.flush()
                os.fsync(output.fileno())
            if read_file(path, cancel) != row["sha256"]:
                raise ValueError("Restored file readback mismatch.")


def _run(directory, pin, cancel, progress, target=None):
    check(cancel)
    directory = checked_path(directory)
    if {entry.name for entry in directory.iterdir()} != {ARCHIVE, "index.json"}:
        raise ValueError("Unexpected or missing files in the mapped ZIP folder.")
    payload = _validated_index(directory, pin)
    rows = payload["entries"]
    archive = checked_path(directory / ARCHIVE)
    before = _identity(archive)
    if read_file(archive, cancel, expected=before) != payload["archive_sha256"]:
        raise ValueError("Portable archive SHA-256 mismatch.")
    with archive.open("rb") as raw, zipfile.ZipFile(raw) as bundle:
        if not os.path.samestat(archive.lstat(), os.fstat(raw.fileno())) or before != _identity(archive):
            raise ValueError("Portable archive changed while opening.")
        members = bundle.infolist()
        if len(members) != len(rows):
            raise ValueError("Unexpected number of ZIP entries.")
        for index, (member, row) in enumerate(zip(members, rows, strict=True), 1):
            check(cancel)
            _member(bundle, member, row, target, cancel)
            _progress(progress, "Restoring original names" if target else "Checking mapped ZIP", index, len(rows))
    if _identity(archive) != before or read_file(directory / "index.json", cancel) != pin.lower():
        raise ValueError("Mapped ZIP or index changed during verification.")
    return payload


def _result(data, pin):
    return dict(files=data["files"], directories=data["directories"], bytes=data["bytes"],
                archive_sha256=data["archive_sha256"], index_sha256=pin.lower(), verified=True)


def verify(directory, pin, *, cancel=None, progress=None):
    """Check the retained index, inventory, ZIP structure and member hashes."""
    return _result(_run(directory, pin, cancel, progress), pin)


def restore(directory, pin, destination, *, cancel=None, progress=None):
    """Restore exact logical paths or fail closed when the host cannot represent them."""
    check(cancel)
    directory, destination = check_locations(directory, destination)
    with new_folder(directory, destination, cancel) as stage:
        payload = _run(directory, pin, cancel, progress, stage)
        observed = fs_compat.scan(stage, destination, cancel=cancel)
        expected = {row["original"]: row for row in payload["entries"]}
        if not observed["complete"] or set(observed["paths"]) != set(expected):
            raise ValueError("Restored names differ from the original inventory. Keep the mapped ZIP.")
        aliases_changed = []
        for entry in observed["entries"]:
            check(cancel)
            row = expected[entry["path"]]
            if entry["kind"] == "file":
                restored = stage / entry["path"]
                if read_file(restored, cancel, expected=_identity_of(entry)) != row["sha256"]:
                    raise ValueError("Restored file changed before publication.")
            if row.get("short_name") != entry["short_name"]:
                aliases_changed.append(entry["path"])
    return dict(_result(payload, pin), path=str(destination), aliases_changed=aliases_changed,
                scope="Original logical names and bytes. No metadata or short aliases were set.")
