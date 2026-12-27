"""Opt-in resumable archive delivery. Partial bytes are always untrusted."""
import hashlib
import json
import os
import shutil
import stat
from contextlib import contextmanager

from hashing import hash_file
from transfer import publish_new

BLOCK = 4 << 20


def _inspect(path, directory=False):
    info = path.lstat()
    correct = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not correct or getattr(info, "st_file_attributes", 0) & 0x400 or (not directory and info.st_nlink != 1):
        raise ValueError(f"Unsafe checkpoint or delivery entry: {path}")
    return info


@contextmanager
def _lock(path):
    try:
        with path.open("xb") as lock:
            lock.write(b"L")
    except FileExistsError:
        pass
    before = _inspect(path)
    with path.open("r+b") as handle:
        if not os.path.samestat(before, os.fstat(handle.fileno())):
            raise ValueError("Transfer lock identity changed")
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield  # Closing the descriptor releases the lock after errors and cancellation.


def _sync(writer):
    writer.flush()
    os.fsync(writer.fileno())


def _copy(source, output, size, expected, token):
    existed = output.exists() or output.is_symlink()
    old = _inspect(output) if existed else None
    offset = old.st_size if old else 0
    if offset > size:
        raise ValueError(f"Oversized partial volume: {output.name}")
    digest = hashlib.sha256()
    with source.open("rb") as src, output.open("r+b" if existed else "x+b") as dst:
        if not os.path.samestat(old or _inspect(output), os.fstat(dst.fileno())):
            raise ValueError("Checkpoint identity changed")
        remaining = offset
        while remaining:
            token.raise_if_requested(0)
            length = min(BLOCK, remaining)
            block = src.read(length)
            if len(block) != length or block != dst.read(length):
                raise ValueError(f"Partial volume mismatch at offset {offset - remaining}: {output.name}")
            digest.update(block)
            remaining -= length
        while True:
            token.raise_if_requested(0)
            block = src.read(BLOCK)
            if not block:
                break
            if dst.write(block) != len(block):
                raise OSError("Short destination write")
            digest.update(block)
            _sync(dst)
        if digest.hexdigest().upper() != expected:
            raise ValueError(f"Source changed during transfer: {source.name}")
    return offset


def _validate(folder, parts, token):
    _inspect(folder, True)
    if {p.name for p in folder.iterdir()} != set(parts):
        raise ValueError("Unexpected or missing delivery volumes")
    verified = {}
    for name, digest in parts.items():
        token.raise_if_requested(0)
        path = folder / name
        before = _inspect(path)
        actual = hash_file(path, ["SHA256"], job_id=0, token=token)["SHA256"]
        after = _inspect(path)
        if (actual != digest.upper() or not os.path.samestat(before, after)
                or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size):
            raise ValueError(f"Delivery readback failed: {name}")
        verified[name] = actual
    return verified


def resume_delivery(target, sources, parts, row, token, entry):
    from lab_tools import _identity
    marker = {"version": 1, "run": row["run_id"], "manifest": row["manifest_sha256"],
              "volumes": parts}
    raw = json.dumps(marker, sort_keys=True, separators=(",", ":")).encode()
    key = hashlib.sha256(raw).hexdigest()
    work = target / f".fp-transfer-{key}.partial"
    final = target / f"ForensicPack_{key}"
    stage = work / "volumes"
    entry.update(resumable=True, checkpoint=str(work), reused_bytes=0)
    snapshots = {name: _identity(path) for name, path in sources.items()}
    for name, path in sources.items():
        token.raise_if_requested(0)
        if hash_file(path, ["SHA256"], token=token, job_id=0)["SHA256"] != parts[name].upper():
            raise ValueError(f"Source volume no longer matches manifest: {name}")
    if final.exists() or final.is_symlink():
        entry.update(volumes=_validate(final, parts, token), archive_dir=str(final),
                     status="pass", already_delivered=True)
        entry.pop("checkpoint")
        return
    work.mkdir(mode=0o700, exist_ok=True)
    _inspect(work, True)
    with _lock(work / "lock"):
        meta = work / "checkpoint.json"
        if not meta.exists() and not stage.exists():
            with meta.open("xb") as stream:
                stream.write(raw)
                _sync(stream)
        if _inspect(meta).st_size != len(raw) or meta.read_bytes() != raw:
            raise ValueError("Checkpoint metadata mismatch. Retain it for review.")
        stage.mkdir(mode=0o700, exist_ok=True)
        _inspect(stage, True)
        if final.exists() or final.is_symlink():
            raise FileExistsError(final)
        existing = list(stage.iterdir())
        if any(p.name not in parts for p in existing):
            raise ValueError("Unexpected checkpoint content")
        needed = sum(info[2] for info in snapshots.values()) - sum(_inspect(p).st_size for p in existing)
        if shutil.disk_usage(target).free < needed:
            raise ValueError("Insufficient free space to finish transfer")
        for name, path in sources.items():
            entry["reused_bytes"] += _copy(path, stage / name, snapshots[name][2], parts[name].upper(), token)
        verified = _validate(stage, parts, token)
        if any(_identity(path) != snapshots[name] for name, path in sources.items()):
            raise ValueError("Source changed during replication")
        token.raise_if_requested(0)
        publish_new(stage, final)
        entry.update(status="pass", archive_dir=str(final), volumes=verified, already_delivered=False)
        entry.pop("checkpoint")
    try:
        meta.unlink()
        (work / "lock").unlink()
        work.rmdir()
    except OSError as exc:
        entry["cleanup_warning"] = f"Verified delivery retained. Review {work}: {exc}"
