"""Secondary archive copies. Trust retained local history, never the storage target."""
import hashlib
import os
import re
import shutil
import tempfile
from pathlib import Path

from history import HistoryStore
from transfer import _identity, native_path, publish_new
from verification_center import load_record_manifest, validate_record_metadata, _part_name


def parts(run):
    row = HistoryStore().get(run)
    manifest = load_record_manifest(row)
    validate_record_metadata(row, manifest)
    volumes = manifest.get("archive_parts")
    if not volumes or not all(re.fullmatch("[0-9a-fA-F]{64}", d) for d in volumes.values()):
        raise ValueError("Missing or invalid archive digests")
    return row, [(_part_name(n), d.lower()) for n, d in sorted(volumes.items())]


def digest(path):
    before = _identity(path)
    with path.open("rb") as stream:
        hasher = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
        result = hasher.hexdigest()
    if before != _identity(path):
        raise ValueError("File changed during verification")
    return result


def copy(src, dst, expected=None):
    before = _identity(src)
    with src.open("rb") as inp, dst.open("xb") as out:
        shutil.copyfileobj(inp, out, 1024 * 1024)
        out.flush()
        os.fsync(out.fileno())
    if before != _identity(src) or (expected and digest(dst) != expected):
        raise ValueError("Unstable source or archive digest mismatch")


def isolated_destination(row, destination, *, storage=None, require_new=True):
    """Refuse writes into original evidence, package, managed records or storage."""
    destination = native_path(destination)
    parent = destination.parent if require_new else destination
    for node in (parent, *parent.parents):
        _identity(node)
    if require_new and (destination.exists() or destination.is_symlink()):
        raise ValueError("Choose a new restore folder")
    protected = [Path(row["source_path"]), Path(row["archive_path"]).parent,
                 Path(row["run_dir"]), HistoryStore().path.parent]
    if protected[0].is_file():
        protected.append(protected[0].parent)
    if storage is not None:
        protected.append(Path(storage))
    if any(destination.resolve().is_relative_to(p.resolve()) for p in protected):
        raise ValueError("Destination overlaps protected evidence, archive, storage or records")
    return destination


def vault(run, root, cross_case=False, output=None):
    row, volumes = parts(run)
    scope = "case:" + row["case_id"] if row["case_id"] else "run:" + run
    if output is not None:
        output = isolated_destination(row, output, storage=root)
    else:
        root = isolated_destination(row, root, require_new=False)
    _identity(root)
    pool = root / ("shared" if cross_case else hashlib.sha256(scope.encode()).hexdigest())
    if output is None:
        pool.mkdir(mode=0o700, exist_ok=True)
    _identity(pool)
    reused = 0
    parent = output.parent if output else pool
    _identity(parent)
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        stage = Path(tmp) / "parts"
        stage.mkdir()
        for name, sha in volumes:
            obj = pool / sha
            if output:
                copy(obj, stage / name, sha)
                continue
            source = Path(row["archive_path"]).parent / name
            if obj.exists():
                if digest(source) != sha or digest(obj) != sha:
                    raise ValueError("Existing object or source failed verification")
                reused += 1
            else:
                copy(source, stage / name, sha)
                publish_new(stage / name, obj)
                if digest(obj) != sha:
                    raise ValueError("Stored object failed verification")
        if output:
            publish_new(stage, output)
    return {"run": run, "volumes": len(volumes), "reused": reused,
            "operation": "restore" if output else "store", "scope": pool.name}
