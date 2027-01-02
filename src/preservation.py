"""Common safeguards for separate, no-replacement evidence derivatives."""
import hashlib
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from transfer import _identity, native_path, publish_new
from utils import application_data_dir


def check(cancel):
    if cancel is not None and cancel.is_set():
        raise InterruptedError("Operation cancelled. Originals retained.")


def checked_path(path):
    path = native_path(path)
    if ".." in path.parts:
        raise ValueError("Choose an exact path without parent traversal.")
    for node in (*reversed(path.parents), path):
        _identity(node)
    return path


def check_locations(source, destination):
    from history import HistoryStore
    from vault import check_destinations

    source = checked_path(source)
    destination = native_path(destination)
    if not destination.name or destination.name in (".", ".."):
        raise ValueError("A new destination folder is required.")
    from fs_compat import _unsafe
    if _unsafe(destination.name):
        raise ValueError("Choose an unambiguous new destination folder name.")
    checked_path(destination.parent)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"Destination already exists: {destination}")
    src, dst, app = source.resolve(), destination.resolve(), application_data_dir().resolve()
    if (dst.is_relative_to(src) or src.is_relative_to(dst)
            or any(p.is_relative_to(app) or app.is_relative_to(p) for p in (src, dst))):
        raise ValueError("Keep source, destination and application records separate.")
    check_destinations(HistoryStore(), [destination])
    return source, destination


@contextmanager
def new_folder(source, destination, cancel=None):
    check(cancel)
    source, destination = check_locations(source, destination)
    parent = _identity(destination.parent)[:2]
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".fp-export-", suffix=".partial") as folder:
        stage = Path(folder) / "payload"
        stage.mkdir(mode=0o700)
        yield stage
        check(cancel)
        check_locations(source, destination)
        if parent != _identity(destination.parent)[:2]:
            raise ValueError("Destination changed during export.")
        publish_new(stage, destination)


def read_file(path, cancel=None, output=None, expected=None):
    """Bounded read with identity checks, optionally copying into a staged stream."""
    path = checked_path(path)
    before = _identity(path)
    if not stat.S_ISREG(before[2]) or (expected is not None and before != expected):
        raise ValueError(f"Source file changed: {path}")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        if not os.path.samestat(path.lstat(), os.fstat(handle.fileno())) or before != _identity(path):
            raise ValueError(f"File changed while opening: {path}")
        while True:
            check(cancel)
            block = handle.read(1 << 20)
            if not block:
                break
            digest.update(block)
            if output is not None:
                output.write(block)
            size += len(block)
    if before != _identity(path) or size != before[3]:
        raise ValueError(f"File changed during read: {path}")
    return digest.hexdigest()


def write_index(stage, payload):
    data = json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii") + b"\n"
    path = stage / "index.json"
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    pin = hashlib.sha256(data).hexdigest()
    if read_file(path) != pin:
        raise ValueError("Index failed readback verification.")
    return pin


def load_index(directory, pin, schema):
    path = checked_path(Path(directory) / "index.json")
    raw = path.read_bytes()
    if not isinstance(pin, str) or hashlib.sha256(raw).hexdigest() != pin.lower():
        raise ValueError("Index differs from the trusted SHA-256.")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema") != schema:
        raise ValueError("Unexpected index schema.")
    return data
