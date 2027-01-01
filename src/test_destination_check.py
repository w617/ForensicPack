"""Isolation, reporting and interruption tests without a network connection."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from cli import run_cli
import destination_check as checks
from history import HistoryStore
import transfer_profiles as profiles


@pytest.fixture
def destination(tmp_path, monkeypatch):
    key = tmp_path / "credentials"
    key.write_text("[default]\naws_access_key_id=synthetic\naws_secret_access_key=do_not_record\n")
    saved = profiles.save_profile("Lab", "s3", "bucket/cases", key, region="us-east-1")
    state = SimpleNamespace(key=key, profile=saved, pin=saved["fingerprint"], events=[], payloads=[],
                            mode="ok", paths=[], leftover={})

    def probe():
        state.events.append("list")
        if state.mode == "list":
            raise RuntimeError("do_not_record")
        return "OK"

    def upload(test_id, source):
        state.events.append("upload")
        state.paths.append(source)
        assert source.exists() and source.name == "probe.bin"
        data = source.read_bytes()
        assert len(data) == 16384 and test_id.encode() in data and b"do_not_record" not in data
        record = checks.latest_check("Lab", state.pin)
        assert record["object"] == f"{record['remote']}/forensicpack-test-{test_id}/probe.bin"
        assert record["status"] == "incomplete" and record["cleanup"] == "review"
        assert hashlib.sha256(data).hexdigest() == record["sha256"]
        if state.mode == "collision":
            raise FileExistsError
        state.leftover[test_id] = data
        state.payloads.append(data)
        if state.mode == "crash":
            raise SystemExit(73)
        if state.mode == "upload":
            raise OSError("do_not_record")

    def download(test_id, output):
        state.events.append("download")
        assert not output.exists() and state.paths[-1].parent == output.parent
        data = state.leftover[test_id]
        if state.mode == "download":
            raise RuntimeError("do_not_record")
        if state.mode == "changed":
            state.key.write_text(state.key.read_text().replace("do_not_record", "new-secret"))
        if state.mode == "truncated":
            data = data[:-1]
        if state.mode == "long":
            data += b"+"
        if state.mode == "corrupt":
            data = bytes([data[0] ^ 1]) + data[1:]
        output.write_bytes(data)

    def cleanup(test_id):
        state.events.append("cleanup")
        if state.mode == "cleanup":
            raise RuntimeError("do_not_record")
        del state.leftover[test_id]

    client = SimpleNamespace(probe=probe, test_upload=upload, test_download=download, test_cleanup=cleanup)
    monkeypatch.setattr(profiles, "client", lambda *a, **kw: client)
    monkeypatch.setattr(HistoryStore, "get", lambda *a: pytest.fail("Unexpected package access"))
    return state


def test_read_only_and_synthetic_remain_separate(destination, capsys):
    d = destination
    assert checks.latest_check("Lab", d.pin) is None
    assert run_cli(["transfer", "test", "--connection", "Lab"]) == 0
    assert d.events == ["list"] and checks.check_history("Lab") == []
    capsys.readouterr()
    for _ in range(2):
        assert run_cli(["transfer", "test-destination", "--connection", "Lab"]) == 0
        record = json.loads(capsys.readouterr().out)
        assert record == checks.latest_check("lab", d.pin)
        assert record["current"] and record["verified"] and record["status"] == "verified"
        assert record["cleanup"] == "removed" and record["sha256"] == record["restored_sha256"]
    assert d.events == ["list"] + ["list", "upload", "download", "cleanup"] * 2
    assert len(set(d.payloads)) == 2 and not d.leftover
    assert all(not p.parent.exists() for p in d.paths)
    records = checks.check_history("Lab")
    assert len(records) == 2 and records[0]["object"] != records[1]["object"]
    assert records[:1] == checks.check_history("Lab", limit=1)
    assert str(d.key) not in json.dumps(records)
    assert b"do_not_record" not in HistoryStore().path.read_bytes()
    with HistoryStore().connect() as db:
        assert not db.execute("SELECT 1 FROM runs").fetchone()
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='remote_attempts'").fetchone()


@pytest.mark.parametrize("mode,stage", [
    ("list", "list"), ("collision", "upload"), ("upload", "upload"), ("download", "download"),
    ("truncated", "verify"), ("long", "verify"), ("corrupt", "verify"), ("cleanup", "cleanup"),
])
def test_review_never_conflates_cleanup_with_readback(destination, mode, stage, capsys):
    d = destination
    d.mode = mode
    assert run_cli(["transfer", "test-destination", "--connection", "Lab"]) == 1
    output = capsys.readouterr().out
    assert "do_not_record" not in output
    result = json.loads(output)
    assert result == checks.latest_check("Lab", d.pin)
    assert result["status"] == "review" and result["stage"] == stage
    assert result["verified"] == (stage == "cleanup")
    assert ("cleanup" in d.events) == (stage == "cleanup")
    assert result["cleanup"] == ("not_needed" if mode in ("collision", "list") else "review")
    assert bool(d.leftover) == (result["cleanup"] == "review")
    assert all(not p.parent.exists() for p in d.paths)


def test_incomplete_check_is_retained_without_automatic_retry(destination, capsys):
    d = destination
    d.mode = "crash"
    with pytest.raises(SystemExit):
        checks.test_destination("Lab", d.pin)
    result = checks.latest_check("Lab", d.pin)
    assert result["status"] == "incomplete" and not result["finished_utc"]
    assert result["cleanup"] == "review" and result["id"] in d.leftover
    assert not d.paths[0].parent.exists()
    profiles.remove_profile("Lab", d.pin)
    assert run_cli(["transfer", "test-history", "--connection", "Lab"]) == 0
    record, = json.loads(capsys.readouterr().out)["checks"]
    assert not record["current"] and record["object"] == result["object"]
    assert d.events == ["list", "upload"]


def test_changes_invalidate_earlier_result_and_stop_cleanup(destination):
    d = destination
    checks.test_destination("Lab", d.pin)
    assert not checks.latest_check("Lab", "wrong")["current"]
    saved = profiles.save_profile("Lab", "s3", "another/bucket", d.key, previous=d.pin, region="us-east-1")
    assert not checks.latest_check("Lab", saved["fingerprint"])["current"]
    with pytest.raises(ValueError, match="changed"):
        checks.test_destination("Lab", d.pin)
    d.pin, d.mode = saved["fingerprint"], "changed"
    d.events.clear()
    result = checks.test_destination("Lab", d.pin)
    assert not result["current"] and result["cleanup"] == "review" and result["status"] == "review"
    assert "cleanup" not in d.events and not checks.latest_check("Lab", d.pin)["current"]


@pytest.mark.parametrize("flag", [["--run", "case"], ["--output", "out"], ["--chunked"],
                                  ["--transfer-id", "1" * 32], ["--writers-stopped"], ["--allow-plaintext-ftp"]])
def test_refuse_evidence_arguments_without_network(destination, flag):
    assert run_cli(["transfer", "test-destination", "--connection", "Lab", *flag]) == 1
    assert not destination.events and checks.check_history("Lab") == []


def test_unc_references_not_read_by_history(destination, monkeypatch):
    checks.test_destination("Lab", destination.pin)
    with HistoryStore().connect() as db:
        row = db.execute("SELECT settings FROM transfer_profiles").fetchone()
        changed = dict(json.loads(row[0]), credential=r"\\example.invalid\share\credentials")
        db.execute("UPDATE transfer_profiles SET settings=?", (json.dumps(changed),))
    monkeypatch.setattr(profiles, "_prepare", lambda **kwargs: pytest.fail("UNC path accessed"))
    assert not checks.latest_check("Lab", destination.pin)["current"]
