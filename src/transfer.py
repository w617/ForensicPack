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


def _inventory(root):
    result = {}
    pending = [root]
    while pending:
        path = pending.pop()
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
                writer.flush()
                os.fsync(writer.fileno())
            if output.stat().st_size != identity[3] or hash_file(output, algorithms) != expected:
                raise RuntimeError(f"Transfer verification failed: {path}")
            os.utime(output, ns=(path.stat().st_atime_ns, identity[4]))
            os.chmod(output, stat.S_IMODE(identity[2]) & 0o777)
            records.append(TransferRecord(str(path), str(target / rel), identity[3], expected, True))
        if not records or snapshot != _inventory(source):
            raise ValueError("Empty or changed source inventory")
        publish_new(stage, target)
    return records
