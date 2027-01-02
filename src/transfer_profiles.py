"""Local connection references. Never persist credential contents or start a network call on load."""
import configparser
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from history import HistoryStore, utc_now
from exception_log import attempt
from remote_storage import client, ftp_password, rclone_executable, remote_copy, validate_transfer_id
from vault import digest


def _text(value, label, max_len=512):
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value) > max_len:
        raise ValueError(f"Enter a valid {label}.")
    return value.strip()


def _file(value, label):
    path = Path(_text(str(value), label, 4096))
    if not path.is_absolute() or not path.is_file() or not 0 < path.stat().st_size <= 8 * 1024 * 1024:
        raise ValueError(f"Choose a local {label} file (up to 8 MiB).")
    return path


def write_ftp_password(path, password):
    """Create a new private file. Never put the password in argv or the profile database."""
    path = Path(path)
    if (not path.is_absolute() or not isinstance(password, str) or not password or
            len(password.encode("utf-8")) > 4096 or any(c in password for c in "\r\n\0")):
        raise ValueError("Choose a new file and a nonempty, single-line password.")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
    try:
        result = subprocess.run([rclone_executable(), "--config", os.devnull, "obscure", "-"],
                                input=password.encode("utf-8") + b"\n", capture_output=True, env=env,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=15)
    except subprocess.TimeoutExpired:
        raise RuntimeError("Creating the FTP password file timed out.") from None
    token = result.stdout.rstrip(b"\r\n")
    if result.returncode or not re.fullmatch(rb"[A-Za-z0-9_-]{23,}", token):
        raise RuntimeError("Could not create an FTP password file.")
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        stream.write(token + b"\n")


def _prepare(name, backend, destination, credential, *, host="", user="", port=None, known_hosts="",
             endpoint="", region="", aws_profile="default", bandwidth=0, retries=2,
             tls_mode=None, allow_plaintext=False):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,39}", name):
        raise ValueError("Use 2–40 letters, digits, underscores or dashes, starting with a letter.")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_./-]{0,510}", destination) or any(
            part in ("", ".", "..") for part in destination.split("/")):
        raise ValueError("Enter a relative folder or bucket/prefix without a trailing slash.")
    if type(bandwidth) is not int or not 0 <= bandwidth <= 1048576 or type(retries) is not int or not 0 <= retries <= 5:
        raise ValueError("Use a whole MiB/s limit (0 for unlimited) and 0–5 retries.")
    key = _file(credential, "credential")
    values = {"name": name, "backend": backend, "destination": destination, "credential": str(key),
              "bandwidth": bandwidth, "retries": retries}
    if allow_plaintext is not False and backend != "ftp":
        raise ValueError("Plaintext approval is valid only for FTP.")
    if tls_mode is not None and backend != "ftps":
        raise ValueError("Select a TLS mode only for FTPS.")
    if backend in ("ftp", "ftps"):
        if backend == "ftp":
            if allow_plaintext is not True:
                raise ValueError("Unencrypted FTP exposes passwords and data. Confirm plaintext FTP explicitly.")
            values.update(allow_plaintext=True)
        else:
            tls_mode = "explicit" if tls_mode is None else tls_mode
            if tls_mode not in ("explicit", "implicit"):
                raise ValueError("Choose explicit or implicit FTPS.")
            values.update(tls_mode=tls_mode)
        if port is None:
            port = 990 if tls_mode == "implicit" else 21
        if (not re.fullmatch(r"[a-zA-Z0-9._:-]+", host) or type(port) is not int
                or not 1 <= port <= 65535):
            raise ValueError("Enter a valid FTP host and port between 1 and 65535.")
        user = _text(user, "FTP username", 128)
        values.update(host=host, user=user, port=port)
        # Keep even the reversible rclone token out of the temporary config.
        section = dict(type="ftp", host=host, user=user, port=str(port),
                       tls=str(tls_mode == "implicit").lower(), explicit_tls=str(tls_mode == "explicit").lower(),
                       no_check_certificate="false")
        files = [key]
        ftp_password(key)
    elif backend == "sftp":
        port = 22 if port is None else port
        if not re.fullmatch(r"[a-zA-Z0-9._:-]+", host) or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Enter the SFTP host and a port between 1 and 65535.")
        user = _text(user, "SSH user", 128)
        known = _file(known_hosts, "known hosts")
        if known.samefile(key):
            raise ValueError("Choose separate SSH private key and known hosts files.")
        values.update(host=host, user=user, port=port, known_hosts=str(known))
        section = dict(type="sftp", host=host, user=user, port=str(port), key_file=str(key),
                       known_hosts_file=str(known), disable_hashcheck="true", shell_type="none")
        files = [known, key]
    elif backend == "s3":
        if endpoint:
            url = urlsplit(_text(endpoint, "HTTPS endpoint"))
            if (url.scheme != "https" or not url.hostname or url.username is not None or url.query or
                    url.fragment or url.path not in ("", "/") or "\\" in endpoint or " " in endpoint):
                raise ValueError("A custom endpoint must be an HTTPS origin without credentials, query or path.")
            _ = url.port
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", region):
            raise ValueError("Enter an S3 region.")
        aws_profile = _text(aws_profile, "AWS profile name", 128)
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read_string(key.read_text(encoding="utf-8"))
        except (configparser.Error, UnicodeError):
            raise ValueError("Choose an AWS shared credentials file.") from None
        if not all(cfg.get(aws_profile, item, fallback="").strip() for item in
                   ("aws_access_key_id", "aws_secret_access_key")):
            raise ValueError("The AWS profile needs an access key ID and secret key in the credentials file.")
        values.update(region=region, endpoint=endpoint, aws_profile=aws_profile)
        section = dict(type="s3", provider="Other" if endpoint else "AWS", region=region,
                       profile=aws_profile, shared_credentials_file=str(key), env_auth="true")
        if endpoint:
            section.update(endpoint=endpoint, force_path_style="true")
        files = [key]
    else:
        raise ValueError("Choose SFTP, S3, FTPS or FTP.")
    text = f"[{name}]\n" + "".join(f"{k} = {v}\n" for k, v in section.items())
    pins = [hashlib.sha256(text.encode()).hexdigest(), *(digest(p) for p in files)]
    fingerprint = hashlib.sha256(json.dumps([values, pins], sort_keys=True).encode()).hexdigest()
    return values, text, pins, fingerprint



def _init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS transfer_profiles(
        name TEXT PRIMARY KEY COLLATE NOCASE, settings TEXT NOT NULL,
        fingerprint TEXT NOT NULL, updated TEXT NOT NULL)""")


def _public(row):
    item = json.loads(row["settings"])
    if item.get("name") != row["name"]:
        raise ValueError("Invalid saved connection.")
    return dict(item, fingerprint=row["fingerprint"], updated=row["updated"],
                remote=f"{item['name']}:{item['destination']}")


def list_profiles():
    with HistoryStore().connect() as db:
        _init(db)
        return [_public(row) for row in db.execute("SELECT * FROM transfer_profiles ORDER BY name")]


def save_profile(name, backend, destination, credential, *, previous=None, **options):
    values, _, _, fingerprint = _prepare(name, backend, destination, credential, **options)
    with HistoryStore().connect() as db:
        _init(db)
        if previous is not None:
            if not db.execute("""UPDATE transfer_profiles SET settings=?,fingerprint=?,updated=?
                                  WHERE name=? COLLATE BINARY AND fingerprint=?""",
                              (json.dumps(values), fingerprint, utc_now(), name, previous)).rowcount:
                raise ValueError("Connection changed. Refresh before editing.")
        else:
            try:
                db.execute("INSERT INTO transfer_profiles VALUES(?,?,?,?)",
                           (name, json.dumps(values), fingerprint, utc_now()))
            except sqlite3.IntegrityError:
                raise ValueError("A connection with this name already exists.") from None
        return _public(db.execute("SELECT * FROM transfer_profiles WHERE name=?", (name,)).fetchone())


def remove_profile(name, fingerprint):
    with HistoryStore().connect() as db:
        _init(db)
        if not db.execute("DELETE FROM transfer_profiles WHERE name=? AND fingerprint=?", (name, fingerprint)).rowcount:
            raise ValueError("Connection changed. Refresh before removing.")


def _resolve(name, expected=None, *, local_only=False):
    with HistoryStore().connect() as db:
        _init(db)
        row = db.execute("SELECT * FROM transfer_profiles WHERE name=?", (name,)).fetchone()
    if row is None:
        raise ValueError("Unknown transfer connection.")
    item = _public(row)
    if expected is not None and row["fingerprint"] != expected:
        raise ValueError("Saved connection changed. Review the destination and create a new schedule.")
    if local_only and any(item.get(field, "").startswith(("//", "\\\\")) for field in ("credential", "known_hosts")):
        # Merely displaying a local result must not initiate UNC credential access.
        raise ValueError("Network file credentials cannot be rechecked offline.")
    _, config, pins, fingerprint = _prepare(**json.loads(row["settings"]))
    if row["fingerprint"] != fingerprint:
        raise ValueError("Credentials, destination or trust files changed. Review and save the connection again.")
    return item, config, pins


def load_profile(name):
    return _resolve(name)[0]


def confirm_protocol(profile, allow_plaintext):
    if profile["backend"] == "ftp":
        if allow_plaintext is not True:
            raise ValueError("FTP exposes passwords and files. Explicitly approve with --allow-plaintext-ftp.")
    elif allow_plaintext is not False:
        raise ValueError("Use --allow-plaintext-ftp only for a saved unencrypted FTP connection.")


def transfer_command(args):
    if args.action in ("test", "test-destination", "test-history"):
        if (args.run is not None or args.output is not None or args.transfer_id is not None
                or args.chunked or args.writers_stopped):
            raise ValueError("Connection checks take no evidence, output or transfer options.")
        if args.action == "test-history":
            from destination_check import check_history
            if args.allow_plaintext_ftp:
                raise ValueError("Local test history requires no FTP approval.")
            return {"checks": check_history(args.connection)}
    profile = load_profile(args.connection)
    confirm_protocol(profile, args.allow_plaintext_ftp)
    if args.chunked and args.action != "send":
        raise ValueError("Use --chunked only for a new upload.")
    if args.writers_stopped != (args.action == "resume"):
        raise ValueError("Confirm --writers-stopped only when resuming an interrupted upload.")
    if bool(args.transfer_id) != (args.action in ("check", "restore", "resume")):
        raise ValueError("Supply --transfer-id only for check, restore and resume.")
    if args.action == "test":
        return {"result": probe_profile(profile["name"], profile["fingerprint"])}
    if args.action == "test-destination":
        from destination_check import test_destination
        return test_destination(profile["name"], profile["fingerprint"], allow_plaintext=args.allow_plaintext_ftp)
    if not args.run:
        raise ValueError("Supply the package --run ID.")
    return run_profile(profile["name"], args.run, expected_fingerprint=profile["fingerprint"],
                       operation=args.action, transfer_id=args.transfer_id, output=args.output, chunked=args.chunked)


@contextmanager
def _connection(name, expected, progress):
    item, config, pins = _resolve(name, expected)
    with tempfile.TemporaryDirectory(prefix="fp-connection-") as folder:
        path = Path(folder) / "rclone.conf"
        path.write_bytes(config.encode())
        options = {"ftp_profile": item} if item["backend"] in ("ftp", "ftps") else {}
        connection = client(path, item["remote"], bandwidth=item["bandwidth"], retries=item["retries"],
                            expected_pins=pins, managed=True, progress=progress, **options)
        yield item, path, connection


def probe_profile(name, expected_fingerprint):
    with attempt("Test connection"), _connection(name, expected_fingerprint, None) as (_, _, connection):
        return connection.probe()


def run_profile(name, run_id, *, expected_fingerprint, operation="send", transfer_id=None,
                output=None, chunked=False, progress=None):
    label = operation if operation in ("send", "check", "restore", "resume") else "request"
    with attempt(f"Remote {label}", run_id=run_id, transfer_id=transfer_id, path=output) as event:
        return _run_profile(name, run_id, expected_fingerprint, operation, transfer_id, output,
                            chunked, progress, event)


def _run_profile(name, run_id, expected_fingerprint, operation, transfer_id, output, chunked, progress, event):
    if operation not in {"send", "check", "restore", "resume"}:
        raise ValueError("Unknown transfer operation")
    if (operation == "restore") != (output is not None):
        raise ValueError("Choose a new output folder only for a restore.")
    if operation != "send":
        validate_transfer_id(transfer_id)
    if operation in ("send", "resume"):
        store = HistoryStore()
        run = store.get(run_id)
        events = store.events(run_id)
        if (run["status"] != "success" or run["content_verification"] != "PASS" or run["verification"] != "PASS"
                or (events and events[-1]["status"].lower() != "pass")):
            raise ValueError("A successful, fully verified package with no outstanding recheck issue is required.")
    with _connection(name, expected_fingerprint, event.observe(progress) if progress else None) as (item, config, connection):
        if operation in ("send", "resume"):
            source = Path(run["source_path"]).resolve()
            for field in ("credential", "known_hosts"):
                if item.get(field) and Path(item[field]).resolve().is_relative_to(source):
                    raise ValueError("Keep credential and trust files outside packaged sources.")
        result = remote_copy(run_id, config, item["remote"], output, transfer_id, check_only=operation == "check",
                             resume=operation == "resume", chunked=chunked, connection=connection, progress=progress,
                             fingerprint=item["fingerprint"], _event=event)
    return dict(result, status="verified")


def send_profile(name, run_id, *, expected_fingerprint, chunked=False, progress=None):
    return run_profile(name, run_id, expected_fingerprint=expected_fingerprint, chunked=chunked, progress=progress)
