"""Direct transfers carry one verified archive set and its exact retained manifest.

Transport integrity is separate from member verification and signer authentication.
No member is extracted and no path from inside a manifest is followed on receipt.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import unicodedata

from history import HistoryStore
from transfer import _identity, native_path
from utils import ARCHIVE_FORMATS, archive_suffix
from verification_center import validate_record_metadata

_MANIFEST = "manifest.json"
_SIGNATURE = "manifest.json.sig"
_LIMITS = {_MANIFEST: 64 << 20, _SIGNATURE: 8 << 10}
_MAX_TOTAL = 1 << 50
_MAX_FILES = 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_RESERVED = re.compile(r"CON|CONIN\$|CONOUT\$|PRN|AUX|NUL|(?:COM|LPT)[0-9¹²³]", re.IGNORECASE)


def _cancelled(cancel):
    if cancel.is_set():
        raise InterruptedError("Direct transfer cancelled.")


def _basename(name):
    if (not isinstance(name, str) or not name or len(name) > 255 or not name.isprintable()
            or len(name.encode("utf-8")) > 255 or name != name.strip() or name.endswith(".")
            or any(c in name for c in '<>:"/\\|?*') or _RESERVED.fullmatch(name.split(".")[0].rstrip())
            or name.casefold() == "receipt.json"):
        raise ValueError("Direct transfer requires portable file names.")


def _archive_format(case, names):
    for fmt in ARCHIVE_FORMATS:
        if names == {case + archive_suffix(fmt)}:
            return fmt
    if names and names == {f"{case}.7z.{n:03d}" for n in range(1, len(names) + 1)}:
        return "7z"
    raise ValueError("Expected one archive or a complete numbered set of 7z volumes.")


def validate_offer(offer):
    """Validate the entire untrusted inventory before displaying it or creating files."""
    if (not isinstance(offer, dict) or set(offer) != {"case", "run", "files"}
            or not isinstance(offer["run"], str) or not re.fullmatch("[0-9a-f]{32}", offer["run"])
            or not isinstance(offer["files"], list) or not 2 <= len(offer["files"]) <= _MAX_FILES):
        raise ValueError("Invalid direct package offer.")
    _basename(offer["case"])
    names = set()
    total = 0
    for item in offer["files"]:
        if not isinstance(item, dict) or set(item) != {"name", "size", "sha256"}:
            raise ValueError("Invalid file description.")
        name, size = item["name"], item["size"]
        _basename(name)
        if (type(size) is not int or not 0 < size <= _LIMITS.get(name, _MAX_TOTAL)
                or not isinstance(item["sha256"], str) or not _DIGEST.fullmatch(item["sha256"])):
            raise ValueError("Invalid file size or SHA-256.")
        names.add(name)
        total += size
    if total > _MAX_TOTAL or len(names) != len(offer["files"]) or _MANIFEST not in names:
        raise ValueError("Invalid package size, duplicate file or missing manifest.")
    # Exact names derived from one case prevent aliasing, traversal and arbitrary sidecars.
    _archive_format(offer["case"], names.difference(_LIMITS))


def check_eligible(run_id):
    store = HistoryStore()
    row = store.get(run_id)
    events = store.events(run_id)
    if (row["status"] != "success" or row["verification"] != "PASS"
            or row["content_verification"] != "PASS" or events and events[-1]["status"].lower() != "pass"):
        raise ValueError("Choose a verified package with no outstanding recheck issues.")
    return row


def _regular(path):
    for parent in path.parents:
        _identity(parent)
    before = _identity(path)
    if not stat.S_ISREG(before[2]) or path.lstat().st_nlink != 1:
        raise ValueError("Direct transfer requires regular, unlinked files.")
    return before


class _PreparedPaths(list):
    """Keep the verified identities local. They never appear in a network offer."""

    def __init__(self, paths, identities):
        super().__init__(paths)
        self.identities = identities


@contextmanager
def open_checked(path, size, expected=None):
    """Check names and open descriptors on both sides of a bounded read."""
    path = native_path(path)
    before = _regular(path)
    if before[3] != size or expected is not None and before != expected:
        raise ValueError("Package file changed before transfer.")
    with path.open("rb") as stream:
        def check():
            if not os.path.samestat(os.fstat(stream.fileno()), path.lstat()) or _regular(path) != before:
                raise ValueError("Package file changed during transfer.")
        check()
        yield stream
        check()


def _read(path, limit):
    size = _regular(path)[3]
    if not 0 < size <= limit:
        raise ValueError("Invalid package metadata size.")
    with open_checked(path, size) as stream:
        raw = stream.read(size + 1)
        if len(raw) != size:
            raise ValueError("Package metadata changed.")
        return raw


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate field in package manifest.")
    return data


def _parse(raw, case, run):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("Excessive JSON nesting in package manifest.") from exc
    if (not isinstance(data, dict) or data.get("schema") != "org.forensicpack.package-manifest/v1"
            or data.get("run_id") != run or data.get("case_name") != case
            or data.get("content_verification") != "PASS" or data.get("scan_issues") != []
            or not isinstance(data.get("files"), list) or not data["files"]
            or not isinstance(data.get("archive_parts"), dict) or not 0 < len(data["archive_parts"]) < _MAX_FILES):
        raise ValueError("Package manifest does not match this verified run.")
    parts = data["archive_parts"]
    if (_archive_format(case, set(parts)) != data.get("archive_format")
            or any(not isinstance(h, str) or not _DIGEST.fullmatch(h.lower()) for h in parts.values())):
        raise ValueError("Invalid manifest archive format or SHA-256.")
    return data


def _check_files(offer, paths, phase, progress, cancel, *, read_manifest=False):
    files = offer["files"]
    total = sum(item["size"] for item in files)
    done = 0
    progress(phase, done, total)
    identities = {path: _regular(path) for path in paths}
    manifest = bytearray()
    for item, path in zip(files, paths, strict=True):
        _cancelled(cancel)
        digest = hashlib.sha256()
        left = item["size"]
        with open_checked(path, left, identities[path]) as stream:
            while left:
                _cancelled(cancel)
                block = stream.read(min(left, 4 << 20))
                if not block:
                    raise ValueError("Truncated direct transfer file.")
                digest.update(block)
                if read_manifest and item["name"] == _MANIFEST:
                    manifest.extend(block)
                done += len(block)
                left -= len(block)
                progress(phase, done, total)
        if digest.hexdigest() != item["sha256"]:
            raise ValueError("Package SHA-256 mismatch.")
    _cancelled(cancel)
    if any(identities[path] != _regular(path) for path in paths):
        raise ValueError("Package changed during verification.")
    return manifest, identities


def prepare(run_id, progress, cancel):
    """Hash local bytes against the history-pinned manifest before offering them."""
    _cancelled(cancel)
    row = check_eligible(run_id)
    case = row["case_name"]
    _basename(case)
    root = native_path(row["run_dir"])
    path = native_path(row["manifest_path"])
    if path != root / f"{case}.manifest.json" or root.name != run_id:
        raise ValueError("Expected the retained run manifest.")
    raw = _read(path, _LIMITS[_MANIFEST])
    pin = hashlib.sha256(raw).hexdigest()
    if pin != row["manifest_sha256"].lower():
        raise ValueError("Retained manifest SHA-256 mismatch.")
    data = _parse(raw, case, run_id)
    if data["archive_format"] != row["archive_format"]:
        raise ValueError("History archive format does not match the manifest.")
    for field in ("checksum_path", "audit_path"):
        if row[field]:
            sidecar = native_path(row[field])
            if sidecar.parent != root:
                raise ValueError("Unexpected run metadata location.")
            _regular(sidecar)
    validate_record_metadata(row, data)
    paths = [path]
    files = [{"name": _MANIFEST, "size": len(raw), "sha256": pin}]
    recorded = json.loads(row["result_json"]).get("Signature Path")
    if recorded:
        signature = native_path(recorded)
        if signature != path.with_name(path.name + ".sig"):
            raise ValueError("Unexpected signature location.")
        sig = _read(signature, _LIMITS[_SIGNATURE])
        paths.append(signature)
        files.append({"name": _SIGNATURE, "size": len(sig), "sha256": hashlib.sha256(sig).hexdigest()})
    archive = native_path(row["archive_path"])
    parts = data["archive_parts"]
    if archive.name not in parts:
        raise ValueError("History archive does not match the manifest.")
    if archive.name.endswith(".001"):
        prefix = archive.name[:-3]
        actual = {entry.name for entry in archive.parent.iterdir()
                  if entry.name[:len(prefix)].casefold() == prefix.casefold() and entry.name[len(prefix):].isdecimal()}
        if actual != set(parts):
            raise ValueError("Missing or unexpected archive volumes.")
    for name, digest in sorted(parts.items(), key=lambda pair: (len(pair[0]), pair[0])):
        _cancelled(cancel)
        _basename(name)
        part = archive.with_name(name)
        paths.append(part)
        files.append({"name": name, "size": _regular(part)[3], "sha256": digest.lower()})
    offer = {"case": case, "run": run_id, "files": files}
    validate_offer(offer)
    _, identities = _check_files(offer, paths, "Checking package", progress, cancel)
    check_eligible(run_id)
    return offer, _PreparedPaths(paths, identities)


def verify_received(offer, directory, progress, cancel):
    """Read every staged byte back before the receiver publishes the package."""
    _cancelled(cancel)
    validate_offer(offer)
    root = native_path(directory)
    files = offer["files"]
    paths = [root / item["name"] for item in files]
    raw, identities = _check_files(offer, paths, "Verifying copy", progress, cancel, read_manifest=True)
    data = _parse(raw, offer["case"], offer["run"])
    expected = {item["name"]: item["sha256"] for item in files if item["name"] not in _LIMITS}
    if expected != {k: v.lower() for k, v in data["archive_parts"].items()}:
        raise ValueError("Received archive set differs from its manifest.")
    # macOS may enumerate names in decomposed Unicode form.
    actual = [unicodedata.normalize("NFC", entry.name) for entry in root.iterdir()]
    if sorted(actual) != sorted(unicodedata.normalize("NFC", path.name) for path in paths):
        raise ValueError("Unexpected files in the received package.")
    if any(identities[path] != _regular(path) for path in paths):
        raise ValueError("Package changed after verification.")
    _cancelled(cancel)
    return identities
