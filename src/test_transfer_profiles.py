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


def test_no_ftp_or_unsafe_path(key):
    for kind, path in (("ftp", "test"), ("ftps", "test"), ("s3", "a/../b"), ("s3", "bad\npath")):
        with pytest.raises(ValueError):
            profiles.save_profile("Vault", kind, path, key, region="us-east-1")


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
