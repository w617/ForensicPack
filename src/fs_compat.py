"""Read-only filesystem review. Mapping is a proposal, never an in-place edit.

Paths are exact relative names, delimited by '/' with a trailing '/' for
directories. A POSIX backslash is evidence, not a path delimiter. A scan reports
metadata observations, not content verification or permission to copy.
"""
import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import unicodedata
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

import psutil

from history import utc_now
from transfer import native_path, publish_new
from utils import application_data_dir, split_size_arg

SCHEMA = "org.forensicpack.filesystem-review/v1"
NAME_PLAN = "org.forensicpack.portable-name-plan/v1"
FAT_LIMIT = (1 << 32) - 1
_FAT = {"fat", "fat12", "fat16", "fat32", "vfat", "msdos", "msdosfs"}
_RESERVED = re.compile(r"CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]", re.I)
_ACTION = "Review a reversible name plan for a separate copy. Preserve the original name and path."
_SPLIT = "Choose 7z with 3 GiB volumes, or use a destination supporting larger files."


def _finding(code, path, detail, action, severity="error"):
    return dict(severity=severity, code=code, path=str(path), detail=detail, action=action)


def _windows_path(path):
    text = str(path)
    if text.startswith("\\\\?\\"):
        return text
    if text.startswith("\\\\"):
        return "\\\\?\\UNC\\" + text[2:]
    return "\\\\?\\" + text


@lru_cache(maxsize=1)
def _windows_functions():
    from ctypes import wintypes as w

    class FindData(ctypes.Structure):
        _fields_ = [
            ("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
            ("modified", w.FILETIME), ("size_high", w.DWORD), ("size_low", w.DWORD),
            ("reserved0", w.DWORD), ("reserved1", w.DWORD),
            ("name", w.WCHAR * 260), ("alternate", w.WCHAR * 14),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.FindFirstFileW.argtypes = [w.LPCWSTR, ctypes.POINTER(FindData)]
    kernel.FindFirstFileW.restype = w.HANDLE
    kernel.FindClose.argtypes = [w.HANDLE]
    kernel.FindClose.restype = w.BOOL
    kernel.GetVolumePathNameW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD]
    kernel.GetVolumePathNameW.restype = w.BOOL
    kernel.GetVolumeInformationW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD, w.LPDWORD,
                                             w.LPDWORD, w.LPDWORD, w.LPWSTR, w.DWORD]
    kernel.GetVolumeInformationW.restype = w.BOOL
    return kernel, FindData


def _windows_aliases(path):
    # Standard FindFirstFileW returns the directory entry's cAlternateFileName.
    # GetShortPathName can return an unchanged path when aliases are unavailable.
    if not path.name or any(c in path.name for c in "*?\0"):
        raise ValueError("An exact, non-wildcard directory entry is required.")
    kernel, data_type = _windows_functions()
    data = data_type()
    handle = kernel.FindFirstFileW(_windows_path(path), ctypes.byref(data))
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if data.attributes & 0x400 or not data.name:
            raise ValueError("Reparse point or missing directory entry.")
        return data.name, data.alternate or None
    finally:
        if not kernel.FindClose(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def aliases(path):
    """Never infer that a name containing '~' is an alias, or manufacture an SFN."""
    path = native_path(path)
    info = dict(long_name=path.name, short_name=None, status="unsupported", detail="")
    if os.name != "nt":
        return info
    try:
        long_name, short_name = _windows_aliases(path)
        info.update(long_name=long_name, short_name=short_name, status="present" if short_name else "absent")
    except (OSError, ValueError) as exc:
        info.update(status="error", detail=str(exc))
    return info


def _windows_volume(path):
    from ctypes import wintypes as w

    kernel, _ = _windows_functions()
    root = ctypes.create_unicode_buffer(32768)
    fs = ctypes.create_unicode_buffer(261)
    length = w.DWORD()
    flags = w.DWORD()
    if not kernel.GetVolumePathNameW(_windows_path(path), root, len(root)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel.GetVolumeInformationW(root.value, None, 0, None, ctypes.byref(length),
                                         ctypes.byref(flags), fs, len(fs)):
        raise ctypes.WinError(ctypes.get_last_error())
    return dict(mount=root.value, filesystem=fs.value, max_name_length=length.value or None,
                read_only=bool(flags.value & 0x80000), named_streams=bool(flags.value & 0x40000),
                persistent_acls=bool(flags.value & 8), case_preserving=bool(flags.value & 2))


def _darwin_volume(path):
    # Firmlinks (for example macOS /Users) can make a mount-prefix search
    # ambiguous. Ask about the observed device rather than guessing from a path.
    from subprocess import SubprocessError
    from drive_mapping import _darwin_device, _darwin_info
    try:
        row = _darwin_info(_darwin_device(path.stat().st_dev))
    except (AttributeError, OSError, SubprocessError, ValueError):
        row = {}
    if not row.get("FilesystemType") or not row.get("MountPoint"):
        return _posix_volume(path)
    length = os.pathconf(path, "PC_NAME_MAX")
    return dict(mount=row["MountPoint"], filesystem=row["FilesystemType"],
                read_only=row.get("ReadOnlyVolume"), max_name_length=length if length > 0 else None,
                case_sensitive=row.get("CaseSensitive"))


def _posix_volume(path):
    # Pick the deepest whole-component mount, never the first string prefix.
    rows = [row for row in psutil.disk_partitions(all=True)
            if Path(row.mountpoint).is_absolute() and path.is_relative_to(row.mountpoint)]
    if not rows:
        raise ValueError("No matching mount point.")
    depth = max(len(Path(row.mountpoint).parts) for row in rows)
    rows = [row for row in rows if len(Path(row.mountpoint).parts) == depth]
    if len({(r.mountpoint, r.fstype, r.opts) for r in rows}) != 1:
        raise ValueError("Ambiguous mount point.")
    row = rows[0]
    if not row.fstype or path.stat().st_dev != Path(row.mountpoint).stat().st_dev:
        raise ValueError("Mount identity could not be confirmed.")
    length = os.pathconf(path, "PC_NAME_MAX")
    return dict(mount=row.mountpoint, filesystem=row.fstype, max_name_length=length if length > 0 else None,
                read_only="ro" in row.opts.split(","))


def _plain(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link or reparse point excluded from traversal: {path}")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise ValueError(f"Unsupported filesystem entry: {path}")
    return info


def _existing(path):
    if ".." in path.parts:
        raise ValueError("Use an absolute location without parent traversal.")
    for parent in (*reversed(path.parents), path):
        try:
            info = _plain(parent)
        except FileNotFoundError:
            if parent == parent.parent:
                raise
            return parent.parent
        if parent != path and not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError(str(parent))
    return path


def volume(path):
    """Read OS metadata at the nearest existing ancestor, without test writes."""
    path = native_path(path)
    result = dict(path=str(path), filesystem="Unknown", mount=None, free_bytes=None, max_file_bytes=None,
                  max_name_length=None, recommended_split_gib=None, read_only=None, status="unknown",
                  case_sensitive=None, named_streams=None, persistent_acls=None, detail="")
    try:
        anchor = _existing(path)
        result.update(probed_path=str(anchor), exists=anchor == path)
        result["free_bytes"] = shutil.disk_usage(anchor).free
        probe = _windows_volume if os.name == "nt" else _darwin_volume if sys.platform == "darwin" else _posix_volume
        result.update(probe(anchor))
        fs = result["filesystem"].casefold()
        if fs in _FAT:
            result.update(max_file_bytes=FAT_LIMIT, recommended_split_gib=3,
                          case_sensitive=False, named_streams=False, persistent_acls=False)
        elif fs == "exfat":
            result.update(max_file_bytes=(1 << 64) - 1, case_sensitive=False,
                          named_streams=False, persistent_acls=False)
        # Case sensitivity can vary by volume, directory or driver. Do not
        # infer it from platform, NTFS flags, APFS, ext4 or share names.
        result.update(status="detected", detail="Existing parent" if anchor != path else "")
    except (OSError, ValueError, psutil.Error) as exc:
        result["detail"] = str(exc)
    return result


def _fold(name):
    return unicodedata.normalize("NFC", name.casefold()).rstrip(" .")


def _unsafe(component):
    if (component[-1] in " ." or any(c in '<>:"\\|?*' or not c.isprintable() for c in component)
            or _RESERVED.fullmatch(component.partition(".")[0].rstrip())):
        return "unsafe_name"
    if len(component.encode("utf-8")) > 255 or len(component.encode("utf-16-le")) > 510:
        return "name_limit"
    return None


def _components(path):
    if not isinstance(path, str) or not path or "\0" in path:
        raise ValueError("Expected a relative path without NUL characters.")
    parts = path.removesuffix("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Empty, absolute and traversal paths cannot be represented.")
    return parts


def _siblings(paths):
    """Represent both implicit and explicit folders, with spelling intact."""
    groups = defaultdict(set)
    for path in paths:
        parts = _components(path)
        parent = ""
        for i, name in enumerate(parts):
            is_dir = i < len(parts) - 1 or path.endswith("/")
            groups[parent, _fold(name)].add((name, is_dir))
            parent += name + "/"
    return groups


def analyze_names(paths, destination):
    """Review *every* component, including file/directory prefix conflicts."""
    findings = []
    seen = set()
    for path in paths:
        try:
            _components(path)
        except ValueError as exc:
            findings.append(_finding("invalid_path", path, str(exc), "Review the source path before proceeding."))
            continue
        if path in seen:
            findings.append(_finding("duplicate_path", path, "The exact path occurs twice.",
                                     "Review the inventory. Do not combine entries."))
            continue
        seen.add(path)
        if len((str(destination) + "/" + path).encode("utf-16-le", "surrogatepass")) // 2 >= 240:
            findings.append(_finding("long_path", path, "Projected path reaches 240 or more UTF-16 units.",
                                     "Choose a shorter destination root and validate restore support.", "warning"))

    for (parent, _), members in _siblings(sorted(seen)).items():
        first, *rest = sorted(members)
        for name, is_dir in [first, *rest]:
            rel = parent + name + ("/" if is_dir else "")
            issue = _unsafe(name)
            if issue:
                detail = ("Component exceeds a portable length limit." if issue == "name_limit" else
                          "Reserved, ambiguous or unsupported filename component.")
                findings.append(_finding(issue, rel, detail, _ACTION))
            if (name, is_dir) != first:
                if first[1] != is_dir:
                    code = "type_collision"
                elif unicodedata.normalize("NFC", name) == unicodedata.normalize("NFC", first[0]):
                    code = "normalization_collision"
                else:
                    code = "case_collision"
                other = parent + first[0] + ("/" if first[1] else "")
                findings.append(_finding(code, rel, f"May resolve to the same name as {other!r}.", _ACTION))
    return findings


def propose_mapping(paths, destination):
    """Return a deterministic, injective plan. Nothing here writes or renames.

    Remap every sibling in a collision group rather than privileging input
    order. Reserve even unchanged sibling names before allocating substitutes.
    """
    paths = list(paths)
    if len(paths) != len(set(paths)):
        raise ValueError("Duplicate original path. A reversible map cannot collapse entries.")
    groups = _siblings(paths)
    occupied = defaultdict(set)
    for parent, key in groups:
        occupied[parent].add(key)
    replacements = {}
    for (parent, _), members in sorted(groups.items()):
        for name, is_dir in sorted(members):
            if len(members) == 1 and not _unsafe(name):
                continue
            original = parent + name + ("/" if is_dir else "")
            digest = hashlib.sha256(original.encode("utf-8", "surrogatepass")).hexdigest()
            base = ("fp-dir-" if is_dir else "fp-file-") + digest[:24]
            candidate = base
            n = 0
            while _fold(candidate) in occupied[parent]:
                n += 1
                candidate = f"{base}-{n}"
            occupied[parent].add(_fold(candidate))
            replacements[original] = candidate

    result = {}
    for path in sorted(paths):
        parent, mapped = "", ""
        parts = _components(path)
        for i, name in enumerate(parts):
            suffix = "/" if i < len(parts) - 1 or path.endswith("/") else ""
            parent += name + suffix
            mapped += replacements.get(parent, name) + suffix
        result[path] = mapped
    if any(row["severity"] == "error" for row in analyze_names(result.values(), destination)):
        raise ValueError("Proposed names are not distinct. Preserve the originals and review the inventory.")
    return result


def size_findings(destination, estimated_bytes, archive_fmt, split_enabled=False, split_size_str=""):
    """Conservative, per-package FAT check using the same volume size as the 7z command."""
    dest = destination if isinstance(destination, dict) else volume(destination)
    limit = dest.get("max_file_bytes")
    if not limit:
        return []
    split = split_size_arg(split_enabled, archive_fmt, split_size_str, lambda *_: None)
    if split:
        size = int(split[:-1]) * (1 << (30 if split[-1] == "g" else 20))
        if size > limit:
            return [_finding("split_limit", dest["path"], f"Requested 7z volume exceeds {limit:,} bytes.", _SPLIT)]
        return []
    if estimated_bytes > limit:
        return [_finding("file_limit", dest["path"], f"Uncompressed estimate exceeds {limit:,} bytes.", _SPLIT)]
    if estimated_bytes >= limit * .95:
        return [_finding("file_margin", dest["path"], "Archive overhead may exceed the single-file limit.",
                         _SPLIT, "warning")]
    return []


def _check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise InterruptedError("Filesystem review cancelled.")


def _snapshot(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _children(path, expected, cancel):
    """Only open directories. Refuse a link or identity change during enumeration."""
    if _snapshot(_plain(path)) != expected:
        raise ValueError("Directory changed before enumeration.")
    children = []
    fd = None
    try:
        if os.scandir in os.supports_fd and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if _snapshot(os.fstat(fd)) != expected:
                raise ValueError("Directory changed during open.")
        with os.scandir(fd if fd is not None else path) as entries:
            for entry in entries:
                _check_cancel(cancel)
                children.append(path / entry.name)
        if _snapshot(_plain(path)) != expected:
            raise ValueError("Directory changed during enumeration.")
        return children
    finally:
        if fd is not None:
            os.close(fd)


def _inspect_tree(report, source, cancel, progress):
    issues = report["findings"]

    def fail(path, exc):
        report["complete"] = False
        issues.append(dict(_finding("inventory_error", path, str(exc),
                                    "Resolve the unreadable or unsupported entry and repeat the review."),
                           errno=getattr(exc, "winerror", None) or getattr(exc, "errno", None)))

    try:
        if _existing(source) != source:
            raise FileNotFoundError(f"Missing source: {source}")
        root = _plain(source)
    except (OSError, ValueError) as exc:
        fail(source, exc)
        return
    report["root_identity"] = list(_snapshot(root))
    stack = [source]
    base = source if stat.S_ISDIR(root.st_mode) else source.parent
    visited = set()
    last = time.monotonic()
    while stack:
        _check_cancel(cancel)
        path = stack.pop()
        try:
            info = _plain(path)
            is_dir = stat.S_ISDIR(info.st_mode)
            if path != base:
                rel = path.relative_to(base).as_posix() + ("/" if is_dir else "")
                names = aliases(path)
                identity = dict(path=rel, kind="directory" if is_dir else "file", size=info.st_size,
                                mode=info.st_mode, mtime_ns=info.st_mtime_ns, ctime_ns=info.st_ctime_ns,
                                dev=info.st_dev, ino=info.st_ino, **names)
                report["entries"].append(identity)
                report["paths"].append(rel)
                if names["status"] == "present":
                    report["aliases"].append(dict(path=rel, **names))
                if names["status"] == "error":
                    report["complete"] = False
                    issues.append(_finding("alias_error", rel, names["detail"],
                                           "Resolve the directory entry lookup and repeat the review."))
                if names["long_name"] != path.name:
                    report["complete"] = False
                    issues.append(_finding("alias_spelling", rel, "Directory entry spelling differs from input.",
                                           "Select the exact long name and repeat the review."))
                if len(str(path).encode("utf-16-le", "surrogatepass")) // 2 >= 240:
                    issues.append(_finding("long_source", rel, "Source path reaches 240 or more UTF-16 units.",
                                           "Confirm long-path access on the reading host.", "warning"))
                if info.st_dev != root.st_dev and path.parent.stat().st_dev != info.st_dev:
                    issues.append(_finding("nested_volume", rel, "Entry is on a different source volume.",
                                           "Review this mount and its metadata separately.", "warning"))
                if is_dir:
                    report["directories"] += 1
                else:
                    report["files"] += 1
                    report["bytes"] += info.st_size
                    report["largest_file_bytes"] = max(info.st_size, report["largest_file_bytes"])
            if is_dir:
                key = info.st_dev, info.st_ino
                if info.st_ino and key in visited:
                    raise ValueError("Repeated directory identity or mount cycle.")
                if info.st_ino:
                    visited.add(key)
                children = _children(path, _snapshot(info), cancel)
                if not children:
                    issues.append(_finding("empty_directory", path, "Directory has no entries.",
                                           "Use a copy format that explicitly preserves empty directories.", "warning"))
                stack.extend(sorted(children, key=lambda p: p.name, reverse=True))
        except InterruptedError:
            raise
        except (OSError, ValueError) as exc:
            fail(path, exc)
        if progress and time.monotonic() - last > .15:
            progress(report["files"], report["bytes"])
            last = time.monotonic()
    if progress:
        progress(report["files"], report["bytes"])


def _review_destination(report, destination, cancel):
    dest, issues = report["destination"], report["findings"]
    if dest["read_only"]:
        issues.append(_finding("read_only", destination, "The destination volume reports read-only access.",
                               "Select a writable destination outside the evidence."))
    if dest["free_bytes"] is not None and dest["free_bytes"] < report["bytes"]:
        issues.append(_finding("capacity", destination, "Available space is below the logical source size.",
                               "Allow for the full source size and archive overhead."))
    if dest["max_file_bytes"]:
        for entry in report["entries"]:
            if entry["kind"] == "file" and entry["size"] > dest["max_file_bytes"]:
                issues.append(_finding("member_limit", entry["path"],
                                       "This file exceeds the destination's individual file limit.",
                                       "Use a larger-file filesystem for restoration. " + _SPLIT))
        if dest["recommended_split_gib"]:
            issues.append(_finding("split_recommended", destination, "Single files must be smaller than 4 GiB.",
                                   _SPLIT, "warning"))
        if report["bytes"] > dest["max_file_bytes"]:
            issues.append(_finding("package_limit", destination, "A single archive may exceed the filesystem limit.",
                                   _SPLIT, "warning"))
    try:
        parent = _existing(destination)
        if not stat.S_ISDIR(_plain(parent).st_mode):
            raise NotADirectoryError(str(parent))
        if parent == destination:
            names = {_fold(path.split("/")[0]) for path in report["paths"]}
            short_names = {_fold(row["short_name"]) for row in report["aliases"]
                           if "/" not in row["path"].removesuffix("/")}
            source_names = names | short_names
            with os.scandir(destination) as entries:
                for entry in entries:
                    _check_cancel(cancel)
                    if _fold(entry.name) in names:
                        issues.append(_finding("existing_entry", entry.path, "Matching top-level name already exists.",
                                               "Choose a new folder before restoring loose files.", "warning"))
                    elif _fold(entry.name) in short_names:
                        issues.append(_finding("existing_alias", entry.path, "Name matches a source short name.",
                                               "Choose a new folder before restoring loose files.", "warning"))
                    elif os.name == "nt":
                        other = aliases(entry.path)
                        if other["status"] == "error":
                            issues.append(_finding("destination_alias_error", entry.path, other["detail"],
                                                   "Verify destination aliases before restoring files.", "warning"))
                        elif other["short_name"] and _fold(other["short_name"]) in source_names:
                            issues.append(_finding("existing_alias", entry.path,
                                                   f"Existing short name {other['short_name']!r} matches a source name.",
                                                   "Choose a new folder before restoring loose files.", "warning"))
    except InterruptedError:
        raise
    except (OSError, ValueError) as exc:
        report["complete"] = False
        issues.append(_finding("destination_error", destination, str(exc), "Select a readable destination folder."))


def scan(source, destination, *, cancel=None, progress=None):
    """Review a tree and a prospective destination without creating either."""
    _check_cancel(cancel)
    if not source or not destination:
        raise ValueError("Choose a source and destination.")
    source, destination = native_path(source), native_path(destination)
    report = dict(schema=SCHEMA, utc=utc_now(), source=volume(source), destination=volume(destination),
                  files=0, bytes=0, largest_file_bytes=0, directories=0, aliases=[], entries=[],
                  paths=[], findings=[], proposed_mapping={}, complete=True)
    issues = report["findings"]
    for role in ("source", "destination"):
        item = report[role]
        if item["status"] != "detected":
            issues.append(_finding("unknown_volume", item["path"], item["detail"] or "Unknown filesystem.",
                                   "Verify the volume and its limits independently.", "warning"))
    if source.is_relative_to(destination) or destination.is_relative_to(source):
        issues.append(_finding("overlap", destination, "The source and destination overlap.",
                               "Choose separate evidence and delivery locations."))
    if os.name != "nt":
        issues.append(_finding("alias_availability", source, "Windows short names are unavailable on this host.",
                               "Use Windows to record existing 8.3 aliases where supported.", "info"))
    _inspect_tree(report, source, cancel, progress)
    _check_cancel(cancel)
    report["paths"].sort()
    issues.extend(analyze_names(report["paths"], destination))
    _review_destination(report, destination, cancel)
    _check_cancel(cancel)
    if report["complete"]:
        report["proposed_mapping"] = propose_mapping(report["paths"], destination)
    _check_cancel(cancel)
    return report


def export_report(report, output, *, mapping_only=False):
    """Publish a new JSON document outside the selected source and private profile."""
    if report.get("schema") != SCHEMA or not output:
        raise ValueError("Select a filesystem review and export filename.")
    source = native_path(report["source"]["path"])
    path = native_path(output)
    if path.suffix.lower() != ".json" or _existing(path.parent) != path.parent:
        raise ValueError("Choose a new JSON file in an existing folder.")
    if os.name == "nt" and _unsafe(path.name):
        raise ValueError("Choose a literal JSON filename without reserved Windows names or streams.")
    if path.exists() or path.is_symlink():
        raise FileExistsError(path)
    app = application_data_dir()
    for protected in (source, app):
        if path.resolve().is_relative_to(protected.resolve()):
            raise ValueError("Choose a location outside source evidence and application data.")
    if (app / "history.db").is_file():
        if app.resolve().is_relative_to(source.resolve()):
            raise ValueError("Keep application records outside the evidence selection.")
        from history import HistoryStore
        from vault import check_destinations
        check_destinations(HistoryStore(), [path])
    payload = report
    if mapping_only:
        if not report["complete"] or not report["proposed_mapping"]:
            raise ValueError("A complete nonempty inventory is required for a name plan.")
        payload = dict(schema=NAME_PLAN, utc=report["utc"], source=report["source"], destination=report["destination"],
                       proposed_mapping=report["proposed_mapping"], applied=False)
    data = json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False).encode() + b"\n"
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".fp-review-") as folder:
        stage = Path(folder) / "report.json"
        with stage.open("xb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        publish_new(stage, path)
    return path
