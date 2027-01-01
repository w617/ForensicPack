"""Opt-in write/readback checks against disposable loopback-only receivers."""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

import transfer_profiles as profiles
from destination_check import check_history, latest_check
from history import HistoryStore
from test_ftp_loopback import _receiver


# Similar names are deliberate. Cleanup must leave earlier objects intact.
SENTINEL = "forensicpack-test-" + "0" * 32 + "/probe.bin"
CONTENTS = b"Existing object from an unrelated run"


@pytest.fixture(autouse=True)
def local_only(tmp_path, monkeypatch):
    if not shutil.which("rclone"):
        pytest.skip("Requires rclone")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    staging = tmp_path / "private staging"
    staging.mkdir(mode=0o700)
    monkeypatch.setattr(tempfile, "tempdir", str(staging))
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(staging))
    yield
    # This includes the temporary connection configuration and both local copies.
    assert not list(staging.glob("fp-*"))


@pytest.fixture
def tls(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("Requires OpenSSL")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return cert, key


def _cli(profile, secret, *, expected=0, consent=False):
    args = ["transfer", "test-destination", "--connection", profile["name"]]
    if consent:
        args.append("--allow-plaintext-ftp")
    binary = os.environ.get("FP_TEST_PACKAGED_CLI")
    if binary:
        process = subprocess.run([binary, *args], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
        output = process.stdout + process.stderr
        code = process.returncode
    else:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from cli import run_cli
        stream = StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            code = run_cli(args)
        output = stream.getvalue().encode()
    assert secret not in output
    assert code == expected, output[-600:]


def _exercise(profile, secret, *, failure=False):
    name, pin = profile["name"], profile["fingerprint"]
    _cli(profile, secret, expected=int(failure), consent=profile["backend"] == "ftp")
    record = latest_check(name, pin)
    assert record["current"] and record["name"] == name and record["fingerprint"] == pin
    assert record["started_utc"] and record["finished_utc"]
    assert record["remote"] == profile["remote"]
    assert re.fullmatch(re.escape(profile["remote"]) + r"/forensicpack-test-[0-9a-f]{32}/probe\.bin",
                        record["object"])
    assert secret not in json.dumps(record).encode()
    assert secret not in HistoryStore().path.read_bytes()
    assert HistoryStore().search()[1] == 0
    with HistoryStore().connect() as db:
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name IN ('remote_attempts','upload_progress')").fetchone()
    if failure:
        assert record["status"] == "review"
    else:
        assert record["status"] == "verified" and record["verified"]
        assert record["cleanup"] == "removed" and record["stage"] == "complete"
        assert re.fullmatch(r"[0-9a-fA-F]{64}", record["sha256"])
        assert record["restored_sha256"] == record["sha256"]
    return record


def _sentinel(folder):
    path = folder / SENTINEL
    path.parent.mkdir(parents=True)
    path.write_bytes(CONTENTS)
    return path


@pytest.mark.parametrize("mode,condition", [
    ("ftp", "ok"), ("explicit", "ok"), ("implicit", "ok"),
    ("explicit", "read_only"), ("explicit", "no_read"),
    ("explicit", "no_delete"), ("explicit", "corrupt"),
])
def test_destination_ftp(tmp_path, monkeypatch, tls, mode, condition):
    pytest.importorskip("pyftpdlib")
    pytest.importorskip("OpenSSL")
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler

    cert, key = tls
    server = tmp_path / "receiver"
    inbox = server / "inbox"
    sentinel = _sentinel(inbox)
    password = "synthetic-transfer-secret"
    credential = tmp_path / "credential"
    profiles.write_ftp_password(credential, password)
    permissions = {"read_only": "elr", "no_read": "eladfmwMT", "no_delete": "elrafmwMT"}
    if condition in permissions:
        original = DummyAuthorizer.add_user

        def add_user(self, username, password, home, **kwargs):
            return original(self, username, password, home, perm=permissions[condition])

        monkeypatch.setattr(DummyAuthorizer, "add_user", add_user)
    uploads = []

    def received(_handler, filename):
        data = Path(filename).read_bytes()
        uploads.append(data)
        if condition == "corrupt" and data:
            Path(filename).write_bytes(bytes([data[0] ^ 1]) + data[1:])

    monkeypatch.setattr(FTPHandler, "on_file_received", received)
    with _receiver(server, mode, cert, key, password) as (port, commands):
        plain = mode == "ftp"
        profile = profiles.save_profile("Lab", "ftp" if plain else "ftps", "inbox", credential,
                                        host="127.0.0.1", port=port, user="demo", retries=0,
                                        tls_mode=None if plain else mode, allow_plaintext=plain)
        if plain:
            _cli(profile, password.encode(), expected=1)
            assert not commands
        elif mode == "implicit":
            _cli(profile, password.encode(), expected=1)
            assert not {"USER", "PASS", "STOR"}.intersection(commands)
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        assert "succeeded" in profiles.probe_profile("Lab", profile["fingerprint"])
        assert not uploads and not {"STOR", "DELE"}.intersection(commands)
        commands.clear()
        record = _exercise(profile, password.encode(), failure=condition != "ok")
        if mode == "implicit":
            # A later success must not erase the earlier trust failure.
            newest, prior = check_history("Lab", profile["fingerprint"])
            assert newest == record and prior["status"] == "review" and prior["stage"] == "list"
            assert newest["object"] != prior["object"] and prior["cleanup"] == "not_needed"
        if not plain:
            assert "PROT P" in commands and "PROT C" not in commands
        assert sentinel.read_bytes() == CONTENTS
        assert credential.read_bytes().strip() not in HistoryStore().path.read_bytes()
        obj = inbox / record["object"].removeprefix(profile["remote"] + "/")
        if condition == "read_only":
            assert record["stage"] == "upload" and not record["verified"]
            assert not uploads and not obj.exists()
        else:
            payload, = uploads
            assert len(payload) == 16384 and password.encode() not in payload and CONTENTS not in payload
            assert hashlib.sha256(payload).hexdigest() == record["sha256"].lower()
        if condition in {"no_read", "corrupt", "no_delete"}:
            assert record["cleanup"] == "review" and obj.is_file()
            assert record["verified"] == (condition == "no_delete")
            if condition == "no_delete":
                assert record["stage"] == "cleanup" and obj.read_bytes() == payload
            else:
                assert record["stage"] in {"download", "verify"} and "DELE" not in commands
                assert (obj.read_bytes() != payload) == (condition == "corrupt")
        else:
            assert sorted(inbox.rglob("*")) == [sentinel.parent, sentinel]


def test_destination_sftp(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("Requires ssh-keygen")
    root = tmp_path / "receiver"
    pool = root / "pool"
    sentinel = _sentinel(pool)
    for key in ("client", "host"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / key)], check=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    known = tmp_path / "known"
    known.write_text(f"[127.0.0.1]:{port} " + (tmp_path / "host.pub").read_text())
    with subprocess.Popen(["rclone", "serve", "sftp", str(root), "--dir-cache-time", "0",
                           "--addr", f"127.0.0.1:{port}", "--key", str(tmp_path / "host"),
                           "--authorized-keys", str(tmp_path / "client.pub"), "--config", os.devnull]) as server:
        try:
            for _ in range(100):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(.03)
            profile = profiles.save_profile("Lab", "sftp", "pool", tmp_path / "client", user="demo",
                                            host="127.0.0.1", port=port, known_hosts=known, retries=0)
            _exercise(profile, b"BEGIN OPENSSH PRIVATE KEY")
            assert sorted(pool.rglob("*")) == [sentinel.parent, sentinel]
            assert sentinel.read_bytes() == CONTENTS
        finally:
            server.terminate()


def test_destination_s3(tmp_path, monkeypatch, tls):
    create_app = pytest.importorskip("moto.server").create_backend_app
    import boto3
    from werkzeug.serving import make_server

    cert, key = tls
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    server = make_server("127.0.0.1", 0, create_app("s3"), ssl_context=(str(cert), str(key)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        secret = "synthetic-s3-secret"
        credentials = tmp_path / "credentials"
        credentials.write_text(f"[lab]\naws_access_key_id=synthetic\naws_secret_access_key={secret}\n")
        endpoint = f"https://127.0.0.1:{server.server_port}"
        client = boto3.client("s3", endpoint_url=endpoint, verify=str(cert), region_name="us-east-1",
                              aws_access_key_id="synthetic", aws_secret_access_key=secret)
        bucket = "forensicpack-destination-test"
        client.create_bucket(Bucket=bucket)
        client.put_object(Bucket=bucket, Key="pool/" + SENTINEL, Body=CONTENTS)
        profile = profiles.save_profile("Lab", "s3", bucket + "/pool", credentials, aws_profile="lab",
                                        region="us-east-1", endpoint=endpoint, retries=0)
        _exercise(profile, secret.encode())
        obj, = client.list_objects_v2(Bucket=bucket)["Contents"]
        assert obj["Key"] == "pool/" + SENTINEL
        assert client.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read() == CONTENTS
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
