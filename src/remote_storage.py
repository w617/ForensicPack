"""Optional rclone transfer with local SHA-256 readback against retained history."""
import configparser
from contextlib import nullcontext
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from history import HistoryStore, utc_now
from resumable import _lock
from remote_chunks import layout, process_volume
from transfer import _identity, publish_new
from vault import parts, digest, copy, isolated_destination


def client(config, remote):
    executable = shutil.which("rclone")
    if not executable:
        raise RuntimeError("Install rclone on the trusted application PATH")
    _identity(config)
    pinned = {config: digest(config)}
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(config.read_text(encoding="utf-8"))
    except (configparser.Error, UnicodeError):
        raise ValueError("Use a dedicated plain rclone config with restricted permissions") from None
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]+:[A-Za-z0-9_-][A-Za-z0-9_./-]*", remote):
        raise ValueError("Expected profile:bucket-or-folder[/prefix]")
    profile, prefix = remote.split(":")
    if any(p in ("", ".", "..") for p in prefix.split("/")) or profile not in parser:
        raise ValueError("Invalid remote path or profile")
    section = parser[profile]
    backend = section.get("type")
    flags = []
    if backend == "sftp":
        hosts = Path(section.get("known_hosts_file", ""))
        if not hosts.is_absolute() or not hosts.is_file():
            raise ValueError("Require an absolute known_hosts_file for SFTP")
        pinned[hosts] = digest(hosts)
        flags = ["--sftp-known-hosts-file", str(hosts), "--sftp-shell-type", "none"]
    elif backend == "s3":
        endpoint = section.get("endpoint", "")
        if endpoint and urlsplit(endpoint).scheme != "https":
            raise ValueError("Require HTTPS for custom S3 endpoints")
    else:
        raise ValueError("Only SFTP and S3 profiles supported")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}

    def transfer(src, dst):
        if any(digest(path) != pin for path, pin in pinned.items()):
            raise ValueError("Remote configuration or trust file changed during transfer")
        args = [executable, "copyto", str(src), str(dst), "--config", str(config.absolute()),
                "--immutable", "--retries", "1", "--low-level-retries", "2", *flags]
        if isinstance(dst, str):
            args.append("--ignore-existing")
        result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        if result.returncode:
            raise RuntimeError(f"{backend} transfer failed (rclone exit {result.returncode})")
    transfer.pins = list(pinned.values())
    return transfer


def validate_transfer_id(transfer_id):
    if not re.fullmatch("[0-9a-f]{32}", transfer_id or ""):
        raise ValueError("Invalid transfer ID")


def remote_copy(run, config, remote, output=None, transfer_id=None, *, check_only=False, resume=False, chunked=False):
    sending = output is None and not check_only
    if chunked and (not sending or resume):
        raise ValueError("Choose chunk mode when creating a new upload only")
    if resume and not sending:
        raise ValueError("Resume applies to uploads only")
    if resume:
        validate_transfer_id(transfer_id)
    elif sending:
        if transfer_id is not None:
            raise ValueError("Transfer ID requires check, resume or restore")
        transfer_id = uuid.uuid4().hex
    store = HistoryStore()
    lock = _lock(store.path.parent / f"upload-{transfer_id}.lock") if sending else nullcontext()
    with lock:
        return _transfer(run, config, remote, output, transfer_id, check_only, resume, store, chunked)


def _transfer(run, config, remote, output, transfer_id, check_only, resume, store, chunked):
    row, volumes = parts(run)
    if check_only:
        validate_transfer_id(transfer_id)
        if output is not None:
            raise ValueError("Remote checks cannot publish output")
    elif output is not None:
        validate_transfer_id(transfer_id)
        output = isolated_destination(row, output)
    transfer = client(config, remote)
    record = {"id": transfer_id, "run": run, "remote": remote, "manifest": row["manifest_sha256"],
              "operation": "remote check" if check_only else "restore" if output else "send", "volumes": len(volumes)}
    sending = output is None and not check_only
    completed = 0
    attempt = uuid.uuid4().hex
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS remote_attempts(
            attempt TEXT PRIMARY KEY, updated TEXT, status TEXT, details TEXT)""")
        sizes = layout(db, transfer_id, run, remote, row, volumes, chunked)
        if sizes:
            record.update(layout="chunks-v1", total_bytes=sum(sizes), checked_bytes=0)
        if sending:
            fields = [run, remote, record["manifest"], len(volumes), transfer.pins]
            if sizes:
                fields.extend(["chunks-v1", sizes])
            binding = json.dumps(fields)
            db.execute("""CREATE TABLE IF NOT EXISTS upload_progress(
                id TEXT PRIMARY KEY, binding TEXT, completed INTEGER, attempt TEXT)""")
            if resume:
                previous = db.execute("""SELECT p.binding,p.completed,p.attempt,a.status FROM upload_progress p
                    JOIN remote_attempts a ON a.attempt=p.attempt WHERE p.id=?""", (transfer_id,)).fetchone()
                if not previous or previous["binding"] != binding or previous["status"] not in ("review", "incomplete"):
                    raise ValueError("No matching interrupted upload with the original profile and trust files")
                completed = previous["completed"]
                if not 0 <= completed <= len(volumes):
                    raise ValueError("Invalid upload checkpoint")
                record.update(operation="resume", resumed_from=previous["attempt"])
                db.execute("UPDATE upload_progress SET attempt=? WHERE id=?", (attempt, transfer_id))
            else:
                db.execute("INSERT INTO upload_progress VALUES(?,?,0,?)", (transfer_id, binding, attempt))
            record["verified_volumes"] = 0
        db.execute("INSERT INTO remote_attempts VALUES(?,?,?,?)",
                   (attempt, utc_now(), "incomplete", json.dumps(record)))
    try:
        with tempfile.TemporaryDirectory(dir=output.parent if output else None) as temp:
            scratch = Path(temp).absolute()
            stage = scratch / "verified"
            stage.mkdir()
            for i, (name, sha) in enumerate(volumes):
                target = stage / name
                if sizes:
                    process_volume(store, transfer, record, i, sizes[i], Path(row["archive_path"]).parent / name,
                                   target, sha, scratch, upload=sending and i >= completed, restore=bool(output))
                else:
                    key = f"{remote}/{transfer_id}/{i:06d}"
                    if sending and i >= completed:
                        local = scratch / "upload"
                        copy(Path(row["archive_path"]).parent / name, local, sha)
                        transfer(local, key)
                        local.unlink()
                    transfer(key, target)
                    if digest(target) != sha:
                        raise ValueError("Remote readback mismatch")
                if sending:
                    record["verified_volumes"] = i + 1
                    with store.connect() as db:
                        db.execute("UPDATE upload_progress SET completed=? WHERE id=? AND attempt=?",
                                   (max(completed, i + 1), transfer_id, attempt))
                        db.execute("UPDATE remote_attempts SET details=?,updated=? WHERE attempt=?",
                                   (json.dumps(record), utc_now(), attempt))
                if not output and not sizes:
                    target.unlink()
            if output:
                publish_new(stage, output)
    except (OSError, ValueError, RuntimeError):
        with store.connect() as db:
            db.execute("UPDATE remote_attempts SET status='review', updated=? WHERE attempt=?", (utc_now(), attempt))
        raise
    with store.connect() as db:
        db.execute("UPDATE remote_attempts SET status='verified', updated=?, details=? WHERE attempt=?",
                   (utc_now(), json.dumps(record), attempt))
    return record
