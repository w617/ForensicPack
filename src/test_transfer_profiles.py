"""Credential references, network opt-in, pinned material and retry settings."""
import json
from types import SimpleNamespace

import pytest

import remote_storage
import transfer_profiles as profiles
from history import HistoryStore


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "credentials"
    path.write_text("[default]\naws_access_key_id=synthetic\naws_secret_access_key=never_record_me\n")
    return path


def save(key, **kw):
    return profiles.save_profile("Vault", "s3", "cases/final", key, region="us-east-1", **kw)


def test_saved_references_and_rotation(key, monkeypatch):
    monkeypatch.setattr(profiles, "client", lambda *a, **kw: pytest.fail("Unexpected network access"))
    first = save(key)
    assert first == profiles.load_profile("Vault")
    assert first["remote"] == "Vault:cases/final"
    assert "never_record_me" not in json.dumps(profiles.list_profiles())
    assert b"never_record_me" not in HistoryStore().path.read_bytes()
    with pytest.raises(ValueError, match="already exists"):
        save(key)
    key.write_text(key.read_text().replace("never_record_me", "rotated"))
    with pytest.raises(ValueError, match="changed"):
        profiles.probe_profile("Vault", first["fingerprint"])
    second = save(key, previous=first["fingerprint"])
    with pytest.raises(ValueError, match="changed"):
        profiles.probe_profile("Vault", first["fingerprint"])
    with pytest.raises(ValueError):
        profiles.remove_profile("Vault", first["fingerprint"])
    profiles.remove_profile("Vault", second["fingerprint"])
    assert profiles.list_profiles() == [] and key.is_file()


@pytest.mark.parametrize("kw", [
    {"retries": -1}, {"retries": 6}, {"bandwidth": -1}, {"endpoint": "http://invalid"},
    {"endpoint": "https://user:pw@example.com"}, {"endpoint": "https://example.com?secret=x"},
    {"aws_profile": "default\nother=bad"},
])
def test_invalid_settings(key, kw):
    with pytest.raises(ValueError):
        save(key, **kw)


def test_unsafe_paths_and_incomplete_profiles(key):
    for kind, path in (("ftp", "test"), ("ftps", "test"), ("s3", "a/../b"), ("s3", "bad\npath")):
        with pytest.raises(ValueError):
            profiles.save_profile("Vault", kind, path, key, region="us-east-1")


@pytest.fixture
def ftp_key(tmp_path):
    key = tmp_path / "private.pass"
    key.write_bytes(b"X" * 32 + b"\n")
    return key


def test_ftp_password_file_creation(tmp_path, monkeypatch):
    secret = "dummy password"
    path = tmp_path / "vault.pass"

    def run(args, **kwargs):
        assert args[-2:] == ["obscure", "-"] and secret not in str(args)
        assert kwargs["input"] == secret.encode() + b"\n"
        assert not any(k.upper().startswith("RCLONE_") for k in kwargs["env"])
        return SimpleNamespace(returncode=0, stdout=b"X" * 32 + b"\n")

    monkeypatch.setenv("RCLONE_FTP_PASS", "ignore")
    monkeypatch.setattr(profiles, "rclone_executable", lambda: "rclone")
    monkeypatch.setattr(profiles.subprocess, "run", run)
    for password in ("", "name\nsecond", "a\rb", "a\0b"):
        with pytest.raises(ValueError):
            profiles.write_ftp_password(path, password)
    profiles.write_ftp_password(path, secret)
    with pytest.raises(FileExistsError):
        profiles.write_ftp_password(path, secret)
    assert path.read_bytes() == b"X" * 32 + b"\n"
    if remote_storage.os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("protocol,options,port", [
    ("ftp", {"allow_plaintext": True}, 21),
    ("ftps", {}, 21),
    ("ftps", {"tls_mode": "implicit"}, 990),
])
def test_ftp_profile_pins_and_config(ftp_key, protocol, options, port, monkeypatch):
    token = ftp_key.read_text().strip()
    profile = profiles.save_profile("Lab", protocol, "incoming", ftp_key, host="localhost", user="demo", **options)
    assert profile["port"] == port and token not in json.dumps(profiles.list_profiles())
    assert token.encode() not in HistoryStore().path.read_bytes()
    monkeypatch.setattr(remote_storage, "rclone_executable", lambda: "rclone")
    monkeypatch.setenv("RCLONE_FTP_NO_CHECK_CERTIFICATE", "true")
    monkeypatch.setenv("RCLONE_FTP_PASS", "wrong")

    def invoke(args, **kwargs):
        assert token not in str(args)
        assert kwargs["env"]["RCLONE_FTP_PASS"] == token
        assert "RCLONE_FTP_NO_CHECK_CERTIFICATE" not in kwargs["env"]
        assert "--ftp-no-check-certificate=false" in args
        assert f"--ftp-explicit-tls={str(profile.get('tls_mode') == 'explicit').lower()}" in args
        assert f"--ftp-tls={str(profile.get('tls_mode') == 'implicit').lower()}" in args
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(remote_storage.subprocess, "run", invoke)
    with profiles._connection("Lab", profile["fingerprint"], None) as (_, path, client):
        assert token not in path.read_text()
        with pytest.raises(ValueError, match="saved FTP"):
            remote_storage.client(path, "Lab:incoming")
        client.probe()
        ftp_key.write_bytes(b"Y" * 32)
        with pytest.raises(ValueError, match="changed"):
            client.probe()
    with pytest.raises(ValueError, match="changed"):
        profiles.load_profile("Lab")


def test_insecure_ftp_requires_consent_and_valid_credentials(ftp_key):
    for protocol, options in [("ftp", {}), ("ftp", {"allow_plaintext": 1}),
                              ("ftps", {"tls_mode": "off"}), ("ftps", {"allow_plaintext": True}),
                              ("ftp", {"allow_plaintext": True, "tls_mode": "explicit"}),
                              ("ftps", {"port": 65536})]:
        with pytest.raises(ValueError):
            profiles.save_profile("Lab", protocol, "out", ftp_key, host="localhost", user="demo", **options)
    ftp_key.write_text("raw password\nmore")
    with pytest.raises(ValueError, match="password file"):
        profiles.save_profile("Lab", "ftps", "out", ftp_key, host="localhost", user="demo")


def test_ftp_job_consent_checked_again_before_intake(ftp_key, tmp_path, monkeypatch):
    from cli import build_parser, run_cli
    from local_schedule import schedule

    profiles.save_profile("Lab", "ftp", "out", ftp_key, host="localhost", user="demo", allow_plaintext=True)
    monkeypatch.setattr(profiles, "client", lambda *a, **kw: pytest.fail("Unexpected connection"))
    assert run_cli(["transfer", "test", "--connection", "Lab"]) == 1
    args = ["schedule", "watch", "--name", "trial", "--watch", str(tmp_path / "watch"),
            str(tmp_path / "out"), "--upload-profile", "Lab"]
    parse = build_parser().parse_args
    with pytest.raises(ValueError, match="allow-plaintext"):
        schedule(parse(args))
    job, = schedule(parse(args + ["--allow-plaintext-ftp"]))["schedules"]
    config = json.loads(job["settings"])
    assert config.pop("allow_plaintext_ftp") is True and config["upload_protocol"] == "ftp"
    with HistoryStore().connect() as db:
        db.execute("UPDATE local_schedule SET settings=? WHERE name='trial'", (json.dumps(config),))
    outcome = schedule(parse(["schedule", "tick"]))
    assert outcome["status"] == "review" and "allow-plaintext" in outcome["jobs"][0]["error"]
    assert schedule(parse(["schedule", "list"]))["schedules"][0]["state"] == "paused"


def test_read_only_probe_and_bound_copy(key, monkeypatch):
    first = save(key, retries=3, bandwidth=16)
    calls = []

    def run(args, **kwargs):
        assert "never_record_me" not in str(args)
        assert "AWS_ACCESS_KEY_ID" not in kwargs["env"] and "RCLONE_CONFIG" not in kwargs["env"]
        assert kwargs["env"]["AWS_SHARED_CREDENTIALS_FILE"] == str(key)
        assert kwargs["env"]["AWS_PROFILE"] == "default"
        calls.append(args)
        return SimpleNamespace(returncode=0)

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ignore")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "ignore")
    monkeypatch.setenv("AWS_PROFILE", "ignore")
    monkeypatch.setenv("RCLONE_CONFIG", "ignore")
    monkeypatch.setattr(remote_storage, "rclone_executable", lambda: "rclone")
    monkeypatch.setattr(remote_storage.subprocess, "run", run)
    assert "Read-only" in profiles.probe_profile("Vault", first["fingerprint"])
    assert len(calls) == 1 and calls[0][1] == "lsf" and "copyto" not in calls[0]
    with profiles._connection("Vault", first["fingerprint"], None) as (_, path, transfer):
        assert "never_record_me" not in path.read_text()
        transfer(key.parent / "synthetic", "Vault:cases/final/id")
        args = calls[-1]
        assert args[args.index("--retries") + 1] == "4"
        assert args[args.index("--bwlimit") + 1] == "16M"
        assert "--immutable" in args and "--ignore-existing" in args
        key.write_text("changed")
        with pytest.raises(ValueError, match="changed"):
            transfer(key.parent / "synthetic", "Vault:cases/final/id")
        assert len(calls) == 2
    assert not path.exists()


def test_failed_reverification_blocks_sending(key, monkeypatch):
    store = HistoryStore()
    with store.connect() as db:
        db.execute("""INSERT INTO runs(run_id,started_utc,status,case_name,run_dir,verification,content_verification)
                   VALUES('r','utc','success','test','','PASS','PASS')""")
        db.execute("INSERT INTO verification_events VALUES('a','r','utc','failed','')")
    monkeypatch.setattr(profiles, "client", lambda *a, **kw: pytest.fail("No transfer allowed"))
    with pytest.raises(ValueError, match="verified package"):
        profiles.send_profile("Vault", "r", expected_fingerprint=save(key)["fingerprint"])


def test_stats_ignores_logs():
    calls = []
    for data in [b"not json", b'{"msg":"private"}', b'{"stats":{"bytes":50,"totalBytes":70}}']:
        remote_storage._stats(data, "Uploading", lambda *args: calls.append(args))
    assert calls == [("Uploading", 50, 70)]
