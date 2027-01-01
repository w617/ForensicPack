"""Optional remote chunks. Retain the sender database with the package records."""
import hashlib
import json
import os
import re
import uuid
from contextlib import nullcontext
from pathlib import Path

from transfer import _identity
from vault import digest

BLOCK = 64 * 1024 * 1024


def layout(db, transfer_id, run, remote, row, volumes, create):
    db.execute("""CREATE TABLE IF NOT EXISTS remote_layouts(
        id TEXT PRIMARY KEY, binding TEXT NOT NULL, sizes TEXT NOT NULL)""")
    binding = json.dumps([run, remote, row["manifest_sha256"], BLOCK])
    if create:
        sizes = []
        for name, _ in volumes:
            source = Path(row["archive_path"]).parent / name
            sizes.append(_identity(source)[3])
        db.execute("INSERT INTO remote_layouts VALUES(?,?,?)", (transfer_id, binding, json.dumps(sizes)))
        db.execute("""CREATE TABLE IF NOT EXISTS remote_chunks(
            id TEXT, volume INTEGER, part INTEGER, object_id TEXT, sha TEXT,
            PRIMARY KEY(id, volume, part))""")
    entry = db.execute("SELECT binding,sizes FROM remote_layouts WHERE id=?", (transfer_id,)).fetchone()
    if not entry:
        return None
    if entry["binding"] != binding:
        raise ValueError("Chunked transfer does not match the retained package or remote")
    # A serial uploader can have one unverified write outstanding. Keep this
    # separate from the verified map, including for pre-upgrade transfers.
    db.execute("""CREATE TABLE IF NOT EXISTS remote_pending_chunks(
        id TEXT PRIMARY KEY, volume INTEGER NOT NULL, part INTEGER NOT NULL,
        object_id TEXT NOT NULL, sha TEXT NOT NULL)""")
    sizes = json.loads(entry["sizes"])
    if len(sizes) != len(volumes) or any(type(n) is not int or n <= 0 for n in sizes):
        raise ValueError("Invalid chunk layout")
    return sizes


def _write_part(source, path, offset, length):
    before = _identity(source)
    with source.open("rb") as src, path.open("xb") as dst:
        src.seek(offset)
        remaining = length
        while remaining:
            data = src.read(min(remaining, 1024 * 1024))
            if not data:
                raise ValueError("Archive truncated during upload")
            dst.write(data)
            remaining -= len(data)
    if _identity(source) != before:
        raise ValueError("Archive changed during upload")
    return digest(path)


def read_if_present(transfer, key, path):
    """Only a definite missing key permits a create-only retry under the same name."""
    try:
        transfer(key, path)
    except (FileNotFoundError, KeyError) as exc:
        # Mapping-backed transports signal absence with the exact object key.
        if isinstance(exc, KeyError) and exc.args != (key,):
            raise
        if path.exists() or path.is_symlink():
            raise ValueError("Interrupted remote readback. Review before retrying.") from exc
        return False
    return True


def process_volume(store, transfer, record, volume, size, source, target, expected, scratch, *, upload, restore, mapping=None):
    """Read every checkpoint and reconcile a pending write before creating any new objects."""
    transfer_id = record["id"]
    whole = hashlib.sha256()
    part = scratch / "chunk"
    pending = None
    if mapping is not None:
        if upload:
            raise ValueError("Portable recovery is read-only")
        known = dict(enumerate(mapping))
    else:
        with store.connect() as db:
            db.execute("BEGIN")
            known = {r["part"]: r for r in db.execute(
                "SELECT * FROM remote_chunks WHERE id=? AND volume=?", (transfer_id, volume))}
            pending = db.execute("SELECT * FROM remote_pending_chunks WHERE id=? AND volume=?",
                                 (transfer_id, volume)).fetchone()
        if (set(known) != set(range(len(known))) or len(known) > (size + BLOCK - 1) // BLOCK
                or (pending and (pending["part"] != len(known) or pending["part"] * BLOCK >= size))):
            raise ValueError("Inconsistent remote chunk checkpoints. Inspect transfer history.")
    if upload and len(known) < (size + BLOCK - 1) // BLOCK:
        if _identity(source)[3] != size or digest(source) != expected:
            raise ValueError("Local source changed before chunk upload")
    with (target.open("xb") if restore else nullcontext()) as output:
        for index, offset in enumerate(range(0, size, BLOCK)):
            length = min(BLOCK, size - offset)
            prior = known.get(index)
            intent = pending if pending and pending["part"] == index else None
            checkpoint = prior or intent
            if checkpoint is None:
                if not upload:
                    raise ValueError("Missing remote chunk checkpoint")
                object_id = uuid.uuid4().hex
                sha = _write_part(source, part, offset, length)
                with store.connect() as db:
                    db.execute("INSERT INTO remote_pending_chunks VALUES(?,?,?,?,?)",
                               (transfer_id, volume, index, object_id, sha))
            else:
                object_id, sha = checkpoint["object_id"], checkpoint["sha"]
                if not re.fullmatch("[0-9a-f]{32}", object_id) or not re.fullmatch("[0-9a-f]{64}", sha):
                    raise ValueError("Invalid chunk identifier or digest")
            key = f"{record['remote']}/{transfer_id}/chunks/{object_id}"
            if intent and upload:
                present = read_if_present(transfer, key, part)
                if not present and _write_part(source, part, offset, length) != sha:
                    raise ValueError("Source does not match the pending chunk digest")
            else:
                present = False
            if not present:
                if prior is None and upload:
                    transfer(part, key)
                    part.unlink()
                transfer(key, part)
            if _identity(part)[3] != length:
                raise ValueError("Remote chunk length mismatch")
            check = hashlib.sha256()
            with part.open("rb") as src:
                for data in iter(lambda: src.read(1024 * 1024), b""):
                    check.update(data)
                    whole.update(data)
                    if output:
                        output.write(data)
            if check.hexdigest() != sha:
                raise ValueError("Remote chunk SHA-256 mismatch")
            part.unlink()
            if prior is None and upload:
                with store.connect() as db:
                    if not db.execute("""DELETE FROM remote_pending_chunks
                            WHERE id=? AND volume=? AND part=? AND object_id=? AND sha=?""",
                                      (transfer_id, volume, index, object_id, sha)).rowcount:
                        raise ValueError("Chunk checkpoint changed during readback")
                    db.execute("INSERT INTO remote_chunks VALUES(?,?,?,?,?)",
                               (transfer_id, volume, index, object_id, sha))
            record["checked_bytes"] += length
        if output:
            output.flush()
            os.fsync(output.fileno())
    if whole.hexdigest() != expected or (restore and digest(target) != expected):
        raise ValueError("Reassembled archive digest mismatch")
