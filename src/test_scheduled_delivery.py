"""UTC scheduling, verified packaging and durable transmission state with simulated transport."""
import datetime as dt
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cli import build_parser
from history import HistoryStore
from local_schedule import next_due, reports, schedule
import transfer_profiles


def epoch(value):
    return int(dt.datetime.fromisoformat(value).replace(tzinfo=dt.timezone.utc).timestamp())


@pytest.mark.parametrize("cadence,after,expected", [
    ("daily", "2028-01-31 11:15", "2028-02-01 11:15"),
    ("weekly", "2028-02-15 11:16", "2028-02-21 11:15"),
    ("monthly", "2028-01-31 11:17", "2028-02-29 11:15"),
    ("monthly", "2028-02-29 11:15", "2028-03-31 11:15"),
    ("monthly", "2028-12-31 12:00", "2029-01-31 11:15"),
    ("monthly", "2029-02-02 00:00", "2029-02-28 11:15"),
])
def test_calendar_utc(cadence, after, expected):
    settings = {"anchor_utc": epoch("2028-01-31 11:15"), "cadence": cadence}
    assert next_due(settings, 60, epoch(after)) == epoch(expected)
    assert next_due({}, 90, epoch(after)) == epoch(after) + 90


@pytest.fixture
def job(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(base / "state"))
    root, out = base / "watch", base / "output"
    root.mkdir()
    out.mkdir()
    case = root / "case01"
    case.mkdir()
    source = case / "sample.bin"
    source.write_bytes(b"synthetic")
    marker = root / "case01.ready.json"
    marker.write_text('{"case_id":"DEMO-01"}', encoding="utf-8")
    old = time.time() - 180
    for path in source, case, marker:
        os.utime(path, (old, old))
    flags = ["watch", "--name", "watcher", "--watch", str(root), str(out), "--upload-profile", "lab"]
    parse = build_parser().parse_args
    credentials = base / "synthetic.ini"
    credentials.write_text("[default]\naws_access_key_id=demo\naws_secret_access_key=fixtureOnly\n")
    profile = transfer_profiles.save_profile("lab", "s3", "cases", credentials, region="us-east-1")
    state = SimpleNamespace(flags=flags, source=source, marker=marker, profile=profile, copies={}, mode="ok",
                            run=lambda *args: schedule(parse(["schedule", *args])))

    def transfer(src, dst):
        if isinstance(dst, str):
            state.copies[dst] = Path(src).read_bytes()
            if state.mode == "crash":
                raise SystemExit(2)
        else:
            Path(dst).write_bytes(b"damaged" if state.mode == "damage" else state.copies[src])
    transfer.pins = ["fixed"]

    original = transfer_profiles.send_profile

    def send(name, run, *, expected_fingerprint, chunked):
        assert expected_fingerprint == profile["fingerprint"] and name == "lab"
        record = original(name, run, expected_fingerprint=expected_fingerprint, chunked=chunked)
        if state.mode == "mismatch":
            record["manifest"] = "0" * 64
        return record

    monkeypatch.setattr(transfer_profiles, "client", lambda *args, **kwargs: transfer)
    monkeypatch.setattr(transfer_profiles, "send_profile", send)
    return state


def replay(job):
    with HistoryStore().connect() as db:
        db.execute("UPDATE local_schedule SET due=0")
    return job.run("tick")


@pytest.mark.parametrize("chunked", [True, False])
def test_watch_delivery(job, chunked):
    assert reports(None) == []
    row, = job.run(*job.flags, "--cadence", "weekly", *(["--chunked"] if chunked else []))["schedules"]
    assert json.loads(row["settings"])["cadence"] == "weekly"
    result = job.run("tick")
    assert result["status"] == "pass", result
    sent, = result["jobs"][0]["deliveries"]
    assert "fixtureOnly" not in json.dumps(reports("watcher"))
    assert sent["status"] == "verified" and sent["transfer_id"] and Path(sent["receipt"]).is_file()
    assert job.source.read_bytes() == b"synthetic" and job.marker.is_file()
    assert len(job.copies) == 1
    assert job.run("list")["schedules"][0]["due"] == row["due"] + 604800
    assert replay(job)["jobs"][0]["deliveries"] == []
    assert len(job.copies) == 1
    assert reports(None, reviews_only=True) == []
    assert job.run("reports", "--name", "watcher")["reports"][1]["result"]["deliveries"] == [sent]


@pytest.mark.parametrize("mode", ["damage", "mismatch", "crash"])
def test_ambiguous_delivery_never_resubmits(job, mode):
    job.run(*job.flags)
    job.mode = mode
    if mode == "crash":
        with pytest.raises(SystemExit):
            job.run("tick")
        assert reports("watcher")[0]["status"] == "running"
        assert replay(job)["jobs"] == []
        job.run("acknowledge", "--name", "watcher")
    else:
        assert job.run("tick")["status"] == "review"
    assert job.run("list")["schedules"][0]["state"] == "paused"
    failed, = reports(None, reviews_only=True)
    assert failed["result"]["deliveries"][0]["status"] == "review"
    assert len(job.copies) == 1
    job.mode = "ok"
    job.run("resume", "--name", "watcher")
    replay(job)
    assert len(job.copies) == 1
    assert job.source.read_bytes() == b"synthetic"


def test_destination_must_stay_pinned(job):
    with pytest.raises(ValueError, match="changed"):
        job.run(*job.flags, "--upload-fingerprint", "stale")
    job.run(*job.flags, "--upload-fingerprint", job.profile["fingerprint"])
    transfer_profiles.save_profile("lab", "s3", "other", job.profile["credential"], region="us-east-1",
                                   previous=job.profile["fingerprint"])
    assert job.run("tick")["status"] == "review"
    assert not job.copies and not HistoryStore().search()[1]
    assert job.run("list")["schedules"][0]["state"] == "paused"


def test_existing_local_claim_is_never_uploaded(job):
    job.run(*job.flags[:-2])
    assert job.run("tick")["status"] == "pass"
    job.flags[2] = "new"
    job.run(*job.flags)
    assert job.run("tick")["jobs"][0]["deliveries"] == []
    assert not job.copies


def test_bad_local_package_blocks_upload(job, monkeypatch):
    job.run(*job.flags)
    monkeypatch.setattr("watch_intake.complete_case", lambda *_: {"receipt": "synthetic"})
    assert job.run("tick")["status"] == "review"
    assert job.run("list")["schedules"][0]["state"] == "paused"
    assert not job.copies


def test_reject_credential_in_watched_folder(job):
    key = job.source.parent / "key.ini"
    key.write_bytes(Path(job.profile["credential"]).read_bytes())
    transfer_profiles.save_profile("lab", "s3", "cases", key, region="us-east-1",
                                   previous=job.profile["fingerprint"])
    with pytest.raises(ValueError, match="credential"):
        job.run(*job.flags)
    assert not job.copies and not HistoryStore().search()[1]


def test_incompatible_scheduler_options(job):
    with pytest.raises(ValueError, match="custom"):
        job.run(*job.flags, "--cadence", "monthly", "--every", "3600")
    with pytest.raises(ValueError, match="profile"):
        job.run(*job.flags[:-2], "--upload-fingerprint", "only")
    with pytest.raises(ValueError, match="profile"):
        job.run("scrub", "--upload-profile", "lab")
    with pytest.raises(ValueError, match="Chunking"):
        job.run(*job.flags[:-2], "--chunked")


def test_watch_marker_change_blocks_upload(job):
    job.run(*job.flags)
    assert job.run("tick")["status"] == "pass"
    job.marker.write_text('{"case_id":"DIFFERENT"}', encoding="utf-8")
    old = time.time() - 180
    os.utime(job.marker, (old, old))
    assert replay(job)["status"] == "review"
    assert job.run("list")["schedules"][0]["state"] == "paused"
    assert len(job.copies) == 1
