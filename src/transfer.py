"""Verified local/UNC copies with isolated staging and exclusive publication."""
import ctypes
import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from hashing import hash_file


@dataclass(frozen=True)
class TransferRecord:
    source: str
    destination: str
    size: int
    hashes: dict[str, str]
    verified: bool


def _identity(path):
    s = path.lstat()
    if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link or reparse point: {path}")
    if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):
        raise ValueError(f"Unsupported file type: {path}")
    return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def native_path(path):
    """Expand only the two fixed Darwin system aliases, never user links."""
    path = Path(path).absolute()
    if sys.platform == "darwin" and path.parts[1:2] in (("var",), ("tmp",)):
        alias = Path("/") / path.parts[1]
        target = Path("/private") / alias.name
        if alias.is_symlink() and os.readlink(alias) in (str(target), f"private/{alias.name}"):
            path = target.joinpath(*path.parts[2:])
    return path


def _inventory(root, cancel=None):
    result = {}
    pending = [root]
    while pending:
        if cancel is not None and cancel.is_set():
            raise InterruptedError("Inventory cancelled.")
        path = pending.pop()
        if path in result:
            raise ValueError(f"Ambiguous or duplicate inventory path: {path}")
        entry = _identity(path)
        result[path] = entry
        if stat.S_ISDIR(entry[2]):
            pending.extend(sorted(path.iterdir(), reverse=True))
    return result


def publish_new(stage, target):
    """Fail closed if the OS cannot guarantee no replacement."""
    if os.name == "nt":
        stage.rename(target)
    elif stage.is_file():
        os.link(stage, target)
    elif sys.platform.startswith("linux"):
        lib = ctypes.CDLL(None, use_errno=True)
        if not hasattr(lib, "renameat2"):
            raise OSError("Atomic no-replace directory rename unavailable")
        if lib.renameat2(-100, os.fsencode(stage), -100, os.fsencode(target), 1):
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), str(target))
    elif sys.platform == "darwin":
        lib = ctypes.CDLL(None, use_errno=True)
        if lib.renamex_np(os.fsencode(stage), os.fsencode(target), 4):
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), str(target))
    else:
        raise OSError("Atomic no-replace directory rename unavailable")


def copy_with_verification(source: Path, destination: Path, algorithms=None):
    source, destination = native_path(source), native_path(destination)
    from exception_log import attempt
    from utils import application_data_dir
    app = application_data_dir().resolve()
    if app.is_relative_to(source.resolve()) or source.resolve().is_relative_to(app):
        raise ValueError("Keep the evidence source separate from application data.")
    with attempt("Local transfer", path=source) as marker:
        return _copy_checked(source, destination, algorithms, marker)


def _copy_checked(source, destination, algorithms, marker):
    from fs_compat import analyze_names
    _identity(source)
    for base in (source, destination):
        for node in (base, *base.parents):
            if node.exists() or node.is_symlink():
                _identity(node)
    target = destination / source.name if (
        source.is_dir() or destination.is_dir() or not destination.suffix
    ) else destination
    src, dst = source.resolve(), target.resolve()
    if src == dst or src in dst.parents or dst in src.parents:
        raise ValueError("Overlapping transfer paths")
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    algorithms = list(dict.fromkeys([*(algorithms or []), "SHA256"]))
    snapshot = _inventory(source)
    names = [(Path(target.name) / path.relative_to(source)).as_posix()
             + ("/" if stat.S_ISDIR(entry[2]) else "") for path, entry in snapshot.items()]
    for finding in analyze_names(names, target.parent):
        if finding["severity"] == "error":
            raise ValueError(f"Transfer name conflict: {finding['path']!r}. {finding['detail']}")
    marker.checkpoint("Copying files")
    target.parent.mkdir(parents=True, exist_ok=True)
    records = []
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".fp-transfer-") as tmp:
        stage = Path(tmp) / "payload"
        for path, identity in snapshot.items():
            rel = path.relative_to(source)
            output = stage / rel
            if stat.S_ISDIR(identity[2]):
                output.mkdir()
                continue
            if _identity(path) != identity:
                raise ValueError("Source changed before transfer")
            expected = hash_file(path, algorithms)
            with path.open("rb") as reader, output.open("xb") as writer:
                if not os.path.samestat(os.fstat(reader.fileno()), path.lstat()):
                    raise ValueError("Source identity changed")
                while block := reader.read(4 << 20):
                    writer.write(block)
                    marker.bytes_done += len(block)
                writer.flush()
                os.fsync(writer.fileno())
            if output.stat().st_size != identity[3] or hash_file(output, algorithms) != expected:
                raise RuntimeError(f"Transfer verification failed: {path}")
            os.utime(output, ns=(path.stat().st_atime_ns, identity[4]))
            os.chmod(output, stat.S_IMODE(identity[2]) & 0o777)
            records.append(TransferRecord(str(path), str(target / rel), identity[3], expected, True))
        if not records or snapshot != _inventory(source):
            raise ValueError("Empty or changed source inventory")
        actual = {path.relative_to(stage).as_posix() for path in _inventory(stage)}
        if actual != {path.relative_to(source).as_posix() for path in snapshot}:
            raise ValueError("Destination changed the source names. Copy withheld.")
        marker.checkpoint("Publishing verified copy")
        publish_new(stage, target)
    return records
