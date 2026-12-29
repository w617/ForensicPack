"""Optional rclone transfer with local SHA-256 readback against retained history."""
import configparser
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
from transfer import _identity, publish_new
from vault import parts, digest, copy, isolated_destination


def client(config, remote):
    executable = shutil.which("rclone")
    if not executable:
        raise RuntimeError("Install rclone on the trusted application PATH")
    _identity(config)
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
        flags = ["--sftp-known-hosts-file", str(hosts)]
    elif backend == "s3":
        endpoint = section.get("endpoint", "")
        if endpoint and urlsplit(endpoint).scheme != "https":
            raise ValueError("Require HTTPS for custom S3 endpoints")
    else:
        raise ValueError("Only SFTP and S3 profiles supported")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}

    def transfer(src, dst):
        args = [executable, "copyto", str(src), str(dst), "--config", str(config.absolute()),
                "--immutable", "--retries", "1", "--low-level-retries", "2", *flags]
        result = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        if result.returncode:
            raise RuntimeError(f"{backend} transfer failed (rclone exit {result.returncode})")
    return transfer


def validate_transfer_id(transfer_id):
    if not re.fullmatch("[0-9a-f]{32}", transfer_id or ""):
        raise ValueError("Invalid transfer ID")


def remote_copy(run, config, remote, output=None, transfer_id=None, *, check_only=False):
    row, volumes = parts(run)
    if check_only:
        validate_transfer_id(transfer_id)
        if output is not None:
            raise ValueError("Remote checks cannot publish output")
    elif output:
        validate_transfer_id(transfer_id)
        output = isolated_destination(row, output)
    elif transfer_id is not None:
        raise ValueError("Transfer ID requires check or restore")
    else:
        transfer_id = uuid.uuid4().hex
    transfer = client(config, remote)
    record = {"id": transfer_id, "run": run, "remote": remote, "manifest": row["manifest_sha256"],
              "operation": "remote check" if check_only else "restore" if output else "send", "volumes": len(volumes)}
    store = HistoryStore()
    attempt = uuid.uuid4().hex
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS remote_attempts(
            attempt TEXT PRIMARY KEY, updated TEXT, status TEXT, details TEXT)""")
        db.execute("INSERT INTO remote_attempts VALUES(?,?,?,?)",
                   (attempt, utc_now(), "incomplete", json.dumps(record)))
    try:
        with tempfile.TemporaryDirectory(dir=output.parent if output else None) as temp:
            scratch = Path(temp).absolute()
            stage = scratch / "verified"
            stage.mkdir()
            for i, (name, sha) in enumerate(volumes):
                key = f"{remote}/{transfer_id}/{i:06d}"
                if not output and not check_only:
                    local = scratch / "upload"
                    copy(Path(row["archive_path"]).parent / name, local, sha)
                    transfer(local, key)
                    local.unlink()
                target = stage / name
                transfer(key, target)
                if digest(target) != sha:
                    raise ValueError("Remote readback mismatch")
                if not output:
                    target.unlink()
            if output:
                publish_new(stage, output)
    except (OSError, ValueError, RuntimeError):
        with store.connect() as db:
            db.execute("UPDATE remote_attempts SET status='review', updated=? WHERE attempt=?", (utc_now(), attempt))
        raise
    with store.connect() as db:
        db.execute("UPDATE remote_attempts SET status='verified', updated=? WHERE attempt=?", (utc_now(), attempt))
    return record
