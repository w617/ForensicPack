"""Optional rclone transfer with local SHA-256 readback against retained history."""
import configparser
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from history import HistoryStore, utc_now
from exception_log import attempt as track_transfer
from resumable import _lock
from remote_chunks import layout, process_volume, read_if_present
from transfer import _identity, publish_new
from vault import parts, digest, copy, isolated_destination


_upload_binding = ContextVar("upload_binding", default=None)


@contextmanager
def bind_upload(callback):
    """Link a scheduled send and its upload history in one database transaction."""
    token = _upload_binding.set(callback)
    try:
        yield
    finally:
        _upload_binding.reset(token)


def rclone_executable():
    if getattr(sys, "frozen", False):
        # An unrelated PATH entry must never override the packaged, pinned engine.
        root = Path(sys._MEIPASS)
        tools = root / "tools"
        path = tools / ("rclone.exe" if os.name == "nt" else "rclone")
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError("Packaged rclone is missing or inaccessible. Repair the installation.")
        _identity(tools)
        _identity(path)
        return str(path)
    executable = shutil.which("rclone")
    if not executable:
        raise RuntimeError("Install rclone on the trusted application PATH")
    return executable


def _stats(line, phase, progress):
    # Never forward remote object names, logs or credential details into the GUI.
    try:
        stats = json.loads(line)["stats"]
        current, total = int(stats["bytes"]), int(stats.get("totalBytes", 0))
    except (KeyError, ValueError, TypeError, OverflowError):
        return
    if current >= 0 and total >= 0:
        progress(phase, current, total)


def ftp_password(path):
    """Read and fingerprint the same bytes. An obscured token is a transferable secret."""
    before = _identity(path)
    if not path.is_file() or not 23 <= before[3] <= 8192:
        raise ValueError("Select an FTP password file created in Transfers.")
    data = path.read_bytes()
    if _identity(path) != before:
        raise ValueError("FTP credential changed while reading it.")
    token = data.removesuffix(b"\n").removesuffix(b"\r")
    if not re.fullmatch(rb"[a-zA-Z0-9_-]{23,}", token) or len(token) % 4 == 1:
        raise ValueError("Select an FTP password file created in Transfers.")
    return token.decode("ascii"), hashlib.sha256(data).hexdigest()


def _test_methods(transfer, remote, backend, run):
    """One synthetic object per managed session. Never accept a remote path from the caller."""
    owner = expected = restored = None
    verified = False

    def folder(test_id):
        validate_transfer_id(test_id)
        return f"{remote}/forensicpack-test-{test_id}"

    def exists(test_id):
        # Match a colliding directory or file at exactly one level without retaining other names.
        name = f"/forensicpack-test-{test_id}"
        return bool(run("lsf", remote, "--max-depth", "1", "--include", name, "--include", name + "/",
                        capture=True))

    def upload(test_id, source):
        nonlocal owner, expected, restored
        directory = folder(test_id)
        if owner is not None:
            raise ValueError("Start a new connection for each destination test.")
        source = Path(source)
        before = _identity(source)
        if source.name != "probe.bin" or not source.is_file() or before[3] != 16384:
            raise ValueError("Expected a 16 KiB synthetic test object.")
        with source.open("rb") as stream:
            payload = stream.read(16385)
        header = b"ForensicPack synthetic destination check\n" + test_id.encode("ascii") + b"\n"
        if len(payload) != 16384 or not payload.startswith(header) or _identity(source) != before:
            raise ValueError("Invalid synthetic test object.")
        owner = test_id
        if exists(test_id):
            raise FileExistsError("Destination test path is already occupied. Nothing was written.")
        # Stage only the validated, bounded bytes. A later source replacement cannot be uploaded.
        with tempfile.TemporaryDirectory(prefix="fp-probe-") as tmp:
            staged = Path(tmp) / "probe.bin"
            staged.write_bytes(payload)
            # A skip is not proof of ownership, even if the preflight listing was empty.
            run("copyto", str(staged), directory + "/probe.bin", "--immutable",
                "--ignore-existing", "--error-on-no-transfer")
        expected = hashlib.sha256(payload).digest()
        restored = source.with_name("restored.bin")

    def read(test_id):
        if expected is None or owner != test_id:
            raise ValueError("No successful test upload in this session.")
        # A single extra byte distinguishes an oversized object from a valid prefix.
        return run("cat", folder(test_id), "--max-depth", "1", "--include", "/probe.bin",
                   "--count", "16385", capture=True)

    def download(test_id, output):
        nonlocal verified
        verified = False
        if Path(output) != restored:
            raise ValueError("Use the test session's private restore path.")
        payload = read(test_id)
        with restored.open("xb") as stream:
            stream.write(payload)
        verified = len(payload) == 16384 and hashlib.sha256(payload).digest() == expected

    def cleanup(test_id):
        nonlocal verified
        if not verified or owner != test_id:
            raise ValueError("Cleanup requires this session's verified test object.")
        verified = False
        # Recheck immediately before removal. A failed or changed read leaves the object untouched.
        if hashlib.sha256(read(test_id)).digest() != expected:
            raise ValueError("Test object changed. Cleanup refused.")
        directory = folder(test_id)
        run("deletefile", directory + "/probe.bin")
        if backend != "s3":
            run("rmdir", directory)  # Nonrecursive, refuses any remaining entries.
        if exists(test_id):
            raise RuntimeError("Test path still present after cleanup.")

    transfer.test_upload = upload
    transfer.test_download = download
    transfer.test_cleanup = cleanup


def client(config, remote, *, bandwidth=0, retries=0, progress=None, expected_pins=None, managed=False,
           ftp_profile=None):
    if type(bandwidth) is not int or type(retries) is not int or not 0 <= bandwidth <= 1048576 or not 0 <= retries <= 5:
        raise ValueError("Invalid bandwidth or retry limit")
    executable = rclone_executable()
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
    protocol = backend
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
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
    elif backend == "ftp":
        if not managed or not ftp_profile or not expected_pins:
            raise ValueError("Use a saved FTP or FTPS connection in Transfers.")
        protocol = ftp_profile["backend"]
        mode = ftp_profile.get("tls_mode")
        if protocol == "ftp":
            if ftp_profile.get("allow_plaintext") is not True or mode is not None:
                raise ValueError("Unencrypted FTP requires explicit approval.")
        elif protocol != "ftps" or mode not in ("explicit", "implicit"):
            raise ValueError("Invalid FTPS mode.")
        # Explicit TLS must fail closed if AUTH TLS is refused. Never inherit
        # rclone settings or let a config choose a weaker TLS mode.
        flags = [f"--ftp-tls={str(mode == 'implicit').lower()}",
                 f"--ftp-explicit-tls={str(mode == 'explicit').lower()}",
                 "--ftp-no-check-certificate=false"]
        key = Path(ftp_profile["credential"])
        env["RCLONE_FTP_PASS"], pinned[key] = ftp_password(key)
    else:
        raise ValueError("Use a dedicated SFTP or S3 profile, or a saved transfer connection.")
    if managed:
        # A named, shared credentials file must not be displaced by ambient AWS credentials.
        env = {k: v for k, v in env.items() if not k.upper().startswith("AWS_")}
        env.update(AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull)
        if backend == "s3":
            # The SDK also resolves the profile before rclone applies backend options.
            env.update(AWS_SHARED_CREDENTIALS_FILE=section["shared_credentials_file"],
                       AWS_PROFILE=section["profile"])
        for field in ("key_file", "shared_credentials_file"):
            if section.get(field):
                path = Path(section[field])
                pinned[path] = digest(path)
    if expected_pins is not None and list(pinned.values()) != expected_pins:
        raise ValueError("Connection or trust material changed. Review the saved connection.")
    flags.extend(["--config", str(config.absolute()), "--ask-password=false", "--contimeout", "15s",
                  "--timeout", "2m", "--low-level-retries", "2"])
    if bandwidth:
        flags.extend(["--bwlimit", f"{bandwidth}M"])
    settings = dict(env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def check_pins():
        if any(digest(path) != pin for path, pin in pinned.items()):
            raise ValueError("Remote configuration or trust file changed during transfer")

    def probe():
        check_pins()
        try:
            result = subprocess.run([executable, "lsf", remote, "--max-depth", "1", "--retries", "1", *flags],
                                    **settings, stderr=subprocess.DEVNULL, timeout=35)
        except subprocess.TimeoutExpired:
            raise RuntimeError("Connection test timed out") from None
        if result.returncode:
            raise RuntimeError(f"{protocol.upper()} listing failed (exit {result.returncode}). Check the path, trust and list access.")
        check_pins()
        return "Read-only listing succeeded. Write access was not tested."

    def transfer(src, dst):
        check_pins()
        uploading = isinstance(dst, str)
        args = [executable, "copyto", str(src), str(dst), "--immutable", "--retries", str(1 + retries),
                "--retries-sleep", "2s", *flags]
        if uploading:
            args.append("--ignore-existing")
        if backend == "ftp" and not getattr(sys, "frozen", False):
            # Older PATH helpers treat MLSD 501 on a new directory as fatal.
            # LIST also lets a pending read distinguish an absent object.
            args.append("--ftp-disable-mlsd")
        if progress is None:
            code = subprocess.run(args, **settings, stderr=subprocess.DEVNULL).returncode
        else:
            phase = "Uploading" if uploading else "Reading back"
            progress(phase, 0, 0)
            args.extend(["--use-json-log", "--stats", "1s", "--stats-log-level", "NOTICE"])
            with subprocess.Popen(args, **settings, stderr=subprocess.PIPE) as process:
                for line in process.stderr:
                    _stats(line, phase, progress)
                code = process.wait()
        if not uploading and code in (3, 4):
            # rclone distinguishes missing directory/file from network errors.
            check_pins()
            raise FileNotFoundError(f"{protocol} remote object not found")
        if code:
            raise RuntimeError(f"{protocol} transfer failed (rclone exit {code})")
        check_pins()
    transfer.probe = probe
    transfer.pins = list(pinned.values())
    transfer.protocol = protocol
    if backend == "ftp":
        transfer.tls_mode = mode
    if managed and expected_pins:
        def run_test(*args, capture=False):
            check_pins()
            test_flags = ["--retries", "1", *flags]
            if backend == "ftp" and not getattr(sys, "frozen", False):
                test_flags.append("--ftp-disable-mlsd")
            if backend == "s3":
                test_flags.append("--s3-no-check-bucket")
            options = dict(settings, stdout=subprocess.PIPE if capture else subprocess.DEVNULL)
            try:
                result = subprocess.run([executable, *args, *test_flags], **options,
                                        stderr=subprocess.DEVNULL, timeout=45)
            except (OSError, subprocess.TimeoutExpired):
                raise RuntimeError("Destination test command unavailable or timed out.") from None
            check_pins()
            if result.returncode:
                raise RuntimeError(f"Destination test {args[0]} failed (exit {result.returncode}).")
            return result.stdout

        _test_methods(transfer, remote, backend, run_test)
    return transfer


def validate_transfer_id(transfer_id):
    if not re.fullmatch("[0-9a-f]{32}", transfer_id or ""):
        raise ValueError("Invalid transfer ID")


def remote_copy(run, config, remote, output=None, transfer_id=None, *, check_only=False, resume=False,
                chunked=False, connection=None, progress=None, fingerprint=None, _event=None):
    operation = "resume" if resume else "check" if check_only else "restore" if output else "send"
    scope = nullcontext(_event) if _event is not None else track_transfer(
        f"Remote {operation}", run_id=run, transfer_id=transfer_id, path=output)
    with scope as event:
        return _remote_copy(run, config, remote, output, transfer_id, check_only, resume, chunked,
                            connection, event.observe(progress), fingerprint, event)


def _remote_copy(run, config, remote, output, transfer_id, check_only, resume, chunked,
                 connection, progress, fingerprint, event):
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
    event.checkpoint("Validating package", transfer_id=transfer_id)
    store = HistoryStore()
    lock = _lock(store.path.parent / f"upload-{transfer_id}.lock") if sending else nullcontext()
    with lock:
        return _transfer(run, config, remote, output, transfer_id, check_only, resume, store, chunked,
                         connection, progress, fingerprint, event)


def _transfer(run, config, remote, output, transfer_id, check_only, resume, store, chunked, connection, progress,
              fingerprint, event):
    row, volumes = parts(run)
    if check_only:
        validate_transfer_id(transfer_id)
        if output is not None:
            raise ValueError("Remote checks cannot publish output")
    elif output is not None:
        validate_transfer_id(transfer_id)
        output = isolated_destination(row, output)
    transfer = connection if connection is not None else client(config, remote)
    record = {"id": transfer_id, "run": run, "remote": remote, "manifest": row["manifest_sha256"],
              "operation": "remote check" if check_only else "restore" if output else "send", "volumes": len(volumes)}
    if fingerprint is not None:
        record["fingerprint"] = fingerprint
    if getattr(transfer, "protocol", None) in ("ftp", "ftps"):
        record.update(protocol=transfer.protocol, tls_mode=transfer.tls_mode)
    sending = output is None and not check_only
    completed = 0
    attempt = uuid.uuid4().hex
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS remote_attempts(
            attempt TEXT PRIMARY KEY, updated TEXT, status TEXT, details TEXT)""")
        sizes = layout(db, transfer_id, run, remote, row, volumes, chunked)
        if sizes:
            record.update(layout="chunks-v1", total_bytes=sum(sizes), checked_bytes=0)
        if not sending and fingerprint is not None and db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='upload_progress'").fetchone():
            pending = db.execute("""SELECT a.details FROM upload_progress p JOIN remote_attempts a ON a.attempt=p.attempt
                                    WHERE p.id=? AND a.status IN ('incomplete','review')""", (transfer_id,)).fetchone()
            if pending:
                original = json.loads(pending["details"])
                if any(original.get(k) != record[k] for k in ("id", "run", "manifest", "remote")) or (
                        original.get("fingerprint", fingerprint) != fingerprint):
                    raise ValueError("Interrupted delivery requires the original profile and package.")
        if sending:
            fields = [run, remote, record["manifest"], len(volumes), transfer.pins]
            if sizes:
                fields.extend(["chunks-v1", sizes])
            binding = json.dumps(fields)
            db.execute("""CREATE TABLE IF NOT EXISTS upload_progress(
                id TEXT PRIMARY KEY, binding TEXT, completed INTEGER, attempt TEXT)""")
            if resume:
                previous = db.execute("""SELECT p.binding,p.completed,p.attempt,a.status,a.details FROM upload_progress p
                    JOIN remote_attempts a ON a.attempt=p.attempt WHERE p.id=?""", (transfer_id,)).fetchone()
                if (not previous or previous["binding"] != binding or previous["status"] not in ("review", "incomplete")
                        or json.loads(previous["details"]).get("fingerprint", fingerprint) != fingerprint):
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
        callback = _upload_binding.get()
        if sending and not resume and callback is not None:
            callback(db, record.copy())
    try:
        event.checkpoint("Checking transfer")
        checked = 0
        with tempfile.TemporaryDirectory(dir=output.parent if output else None) as temp:
            scratch = Path(temp).absolute()
            stage = scratch / "verified"
            stage.mkdir()
            for i, (name, sha) in enumerate(volumes):
                if progress:
                    progress("Preparing volume", i, len(volumes))
                target = stage / name
                if sizes:
                    process_volume(store, transfer, record, i, sizes[i], Path(row["archive_path"]).parent / name,
                                   target, sha, scratch, upload=sending and i >= completed, restore=bool(output))
                else:
                    key = f"{remote}/{transfer_id}/{i:06d}"
                    # A deterministic full-volume key may already exist when readback was interrupted.
                    present = resume and i == completed and read_if_present(transfer, key, target)
                    if sending and i >= completed and not present:
                        local = scratch / "upload"
                        copy(Path(row["archive_path"]).parent / name, local, sha)
                        transfer(local, key)
                        local.unlink()
                    if not present:
                        transfer(key, target)
                    if digest(target) != sha:
                        raise ValueError("Remote readback mismatch")
                checked += sizes[i] if sizes else target.stat().st_size
                event.bytes_done = checked
                if sending:
                    record["verified_volumes"] = i + 1
                    with store.connect() as db:
                        db.execute("UPDATE upload_progress SET completed=? WHERE id=? AND attempt=?",
                                   (max(completed, i + 1), transfer_id, attempt))
                        db.execute("UPDATE remote_attempts SET details=?,updated=? WHERE attempt=?",
                                   (json.dumps(record), utc_now(), attempt))
                if progress:
                    progress("Verified volumes", i + 1, len(volumes))
                if not output and not sizes:
                    target.unlink()
            if output:
                publish_new(stage, output)
    except (OSError, ValueError, RuntimeError):
        event.bytes_done = max(event.bytes_done, record.get("checked_bytes", 0))
        with store.connect() as db:
            db.execute("UPDATE remote_attempts SET status='review', updated=? WHERE attempt=?", (utc_now(), attempt))
        raise
    with store.connect() as db:
        db.execute("UPDATE remote_attempts SET status='verified', updated=?, details=? WHERE attempt=?",
                   (utc_now(), json.dumps(record), attempt))
    return record
