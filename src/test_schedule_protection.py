"""Protected watch jobs with disposable credentials and an isolated local history."""
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from history import HistoryStore
from test_scheduled_delivery import job as job, replay


def keys(root, suffix=""):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    private, public = root / ("private" + suffix), root / ("trusted" + suffix)
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    public.chmod(0o644)
    return private, public


@pytest.fixture
def policy(tmp_path):
    pytest.importorskip("py7zr")
    password = tmp_path / "private-pass"
    password.write_bytes(b"Synthetic-Only-Example123!\r\n")
    password.chmod(0o600)
    private, public = keys(tmp_path)
    enc = ["--archive-password-file", str(password)]
    sign = ["--signing-key", str(private), "--trusted-public-key", str(public)]
    return SimpleNamespace(password=password, private=private, public=public,
                           enc=enc, sign=sign, both=enc+sign)


@pytest.mark.parametrize("mode,send", [("enc", False), ("sign", False), ("both", True)])
def test_protected_schedule_works_and_preserves_inputs(job, policy, mode, send, tmp_path):
    flags = job.flags + ["--chunked"] if send else job.flags[:-2]
    row, = job.run(*flags, *getattr(policy, mode), "--cadence", "daily")["schedules"]
    config = json.loads(row["settings"])
    assert bool(config["protection"].get("password_file")) == (mode != "sign")
    assert bool(config["protection"].get("signer")) == (mode != "enc")
    original = (job.source.read_bytes(), job.marker.read_bytes())
    result = job.run("tick")
    assert result["status"] == "pass", result
    report, = result["jobs"]
    receipt = json.loads(Path(report["results"][0]["detail"]).read_bytes())
    assert receipt["protection"] == report["protection"]
    assert receipt["verification"]["signature_status"] == ("verified" if mode != "enc" else "not_requested")
    assert receipt["verification"]["content_status"] == "verified"
    archive = Path(HistoryStore().get(receipt["run_id"])["archive_path"])
    assert archive.suffix == (".zip" if mode == "sign" else ".7z")
    if send:
        delivery, = report["deliveries"]
        assert delivery["status"] == "verified" and delivery["transfer_id"]
        assert list(job.copies.values()) == [archive.read_bytes()]
    else:
        assert not job.copies
    first = archive.stat().st_mtime_ns, archive.read_bytes()
    repeated = replay(job)
    assert repeated["status"] == "pass"
    assert repeated["jobs"][0]["results"][0]["status"] == "already_claimed"
    assert first == (archive.stat().st_mtime_ns, archive.read_bytes())
    assert (job.source.read_bytes(), job.marker.read_bytes()) == original
    assert len(job.copies) == int(send)
    # No password or PEM private key in job lists, history, recovery records, metadata or reports.
    secret = policy.password.read_bytes().strip()
    assert secret not in json.dumps([row, result, job.run("reports")]).encode()
    for root in ("state", "output"):
        for path in (tmp_path / root).rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert secret not in data and b"BEGIN PRIVATE KEY" not in data


@pytest.mark.parametrize("damage", ["missing", "rotation", "keypair", "policy", "removed", "space"])
def test_protection_failure_pauses_without_claim(job, policy, damage, tmp_path, monkeypatch):
    job.run(*job.flags, *policy.both)
    if damage == "missing":
        policy.private.unlink()
    elif damage == "rotation":
        policy.password.write_bytes(b"a different password")
    elif damage == "keypair":
        keys(tmp_path)
    elif damage == "space":
        monkeypatch.setattr("schedule_protection.shutil.disk_usage", lambda _: SimpleNamespace(free=0))
    else:
        with HistoryStore().connect() as db:
            row = db.execute("SELECT settings FROM local_schedule").fetchone()
            cfg = json.loads(row[0])
            if damage == "policy":
                cfg["protection"].pop("password_file")
            else:
                cfg.pop("protection")
            db.execute("UPDATE local_schedule SET settings=?", (json.dumps(cfg),))
    assert job.run("tick")["status"] == "review"
    assert job.run("list")["schedules"][0]["state"] == "paused"
    assert not list((tmp_path / "output").iterdir()) and not job.copies
    assert job.source.read_bytes() == b"synthetic"
    assert not HistoryStore().search()[1]


def test_missing_signer_and_invalid_secret_never_register(job, policy, tmp_path):
    with pytest.raises(ValueError, match="both"):
        job.run(*job.flags, *policy.sign[:2])
    with pytest.raises(ValueError, match="watch"):
        job.run("tick", *policy.enc)
    _, other = keys(tmp_path, "other")
    with pytest.raises(ValueError, match="match"):
        job.run(*job.flags, *policy.sign[:-1], str(other))
    bad = job.source.parent / "credential.txt"
    bad.write_bytes(policy.password.read_bytes())
    bad.chmod(0o600)
    with pytest.raises(ValueError, match="outside"):
        job.run(*job.flags, "--archive-password-file", str(bad))
    for data in (b"short", b"bad\nsecond line", b"\xff", b"surrounding spaces    "):
        policy.password.write_bytes(data)
        with pytest.raises(ValueError, match="UTF-8|printable"):
            job.run(*job.flags, *policy.enc)
    if os.name == "posix":
        policy.password.chmod(0o644)
        with pytest.raises(ValueError, match="Restrict"):
            job.run(*job.flags, *policy.enc)
    assert not job.run("list")["schedules"]


def test_changed_signature_stops_upload_after_packaging(job, policy, monkeypatch):
    import watch_intake
    original = watch_intake.complete_case

    def damaged(*args, **kwargs):
        report = original(*args, **kwargs)
        Path(report["signature_path"]).write_bytes(b"invalid")
        return report

    monkeypatch.setattr(watch_intake, "complete_case", damaged)
    job.run(*job.flags, *policy.both)
    assert job.run("tick")["status"] == "review"
    assert job.run("list")["schedules"][0]["state"] == "paused"
    assert not job.copies and job.source.read_bytes() == b"synthetic"


def test_protected_interrupted_send_keeps_verified_ciphertext(job, policy, tmp_path):
    from gui_components.transfers_window import recent_attempts
    from transfer_profiles import run_profile
    job.run(*job.flags, *policy.both, "--chunked")
    job.mode = "crash"
    with pytest.raises(SystemExit):
        job.run("tick")
    before = dict(job.copies)
    job.run("acknowledge", "--name", "watcher")
    delivery, = job.run("reports")["reports"][0]["result"]["deliveries"]
    attempt, = recent_attempts(HistoryStore())
    assert delivery["transfer_id"] == attempt["id"]
    assert len(before) == 1
    job.mode = "ok"
    for operation in ("resume", "check", "restore"):
        options = {"output": tmp_path / "restore"} if operation == "restore" else {}
        result = run_profile("lab", attempt["run"], operation=operation, transfer_id=attempt["id"],
                             expected_fingerprint=job.profile["fingerprint"], **options)
        assert result["status"] == "verified"
    assert job.copies == before
    restored, = (tmp_path / "restore").glob("*.7z")
    receipt = json.loads(Path(delivery["receipt"]).read_bytes())
    assert hashlib.sha256(restored.read_bytes()).hexdigest() == receipt["verification"]["sha256"].lower()
    assert job.run("list")["schedules"][0]["state"] == "paused"
