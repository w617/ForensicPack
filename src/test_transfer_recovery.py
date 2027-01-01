"""Durable scheduled upload bindings and recovery of ambiguous remote writes."""
import hashlib
import json
import shutil
import subprocess

import pytest

import remote_storage
import transfer_profiles as profiles
from history import HistoryStore
from schedule_history import reports
from test_scheduled_delivery import job as job
from test_vault import package as package


def interrupted(job, chunked=True):
    job.run(*job.flags, *(["--chunked"] if chunked else []))
    job.mode = "crash"
    with pytest.raises(SystemExit):
        job.run("tick")
    report, = reports("watcher")
    item, = report["result"]["deliveries"]
    assert item["status"] == "sending" and item["fingerprint"] == job.profile["fingerprint"]
    key, = job.copies
    assert key.startswith(f"{item['remote']}/{item['transfer_id']}/")
    with HistoryStore().connect() as db:
        row, = db.execute("SELECT * FROM remote_attempts")
        record = json.loads(row["details"])
        assert row["status"] == "incomplete" and record["id"] == item["transfer_id"]
        assert record["manifest"] == item["manifest_sha256"] and record["run"] == item["run_id"]
        assert record["fingerprint"] == item["fingerprint"]
        if chunked:
            pending, = db.execute("SELECT * FROM remote_pending_chunks")
            assert pending["id"] == item["transfer_id"] and key.endswith("/" + pending["object_id"])
            assert pending["sha"] == hashlib.sha256(job.copies[key]).hexdigest()
            assert not db.execute("SELECT * FROM remote_chunks").fetchall()
    job.run("acknowledge", "--name", "watcher")
    assert reports("watcher")[0]["result"]["deliveries"][0]["transfer_id"] == item["transfer_id"]
    job.mode = "ok"
    return item, key


def recover(item, action="resume", **options):
    return profiles.run_profile(item["profile"], item["run_id"], expected_fingerprint=item["fingerprint"],
                                operation=action, transfer_id=item["transfer_id"], **options)


@pytest.mark.parametrize("chunked", (True, False))
def test_scheduled_crash_reuses_exact_verified_object(job, chunked, tmp_path):
    item, key = interrupted(job, chunked)
    original = job.copies[key]
    # A second upload would crash. Both check and resume should read only.
    job.mode = "crash"
    assert recover(item, "check")["status"] == "verified"
    assert recover(item)["status"] == "verified"
    output = tmp_path / "recovered"
    recover(item, "restore", output=output)
    archive, = output.glob("*.zip")
    assert archive.read_bytes() == original and job.copies == {key: original}
    assert job.source.read_bytes() == b"synthetic"
    if chunked:
        with HistoryStore().connect() as db:
            assert not db.execute("SELECT * FROM remote_pending_chunks").fetchall()
            assert db.execute("SELECT object_id FROM remote_chunks").fetchone()[0] == key.rsplit("/", 1)[1]


@pytest.mark.parametrize("chunked", (True, False))
def test_pending_mismatch_is_never_replaced(job, chunked):
    item, key = interrupted(job, chunked)
    original = job.copies[key]
    changed = bytes([original[0] ^ 1]) + original[1:]
    job.copies[key] = changed
    with pytest.raises(ValueError, match="mismatch"):
        recover(item)
    assert job.copies == {key: changed}
    job.copies[key] = original
    assert recover(item)["status"] == "verified"


def test_ambiguous_read_does_not_authorize_write(job, monkeypatch):
    item, key = interrupted(job)
    writes = []

    def offline(src, dst):
        if isinstance(dst, str):
            writes.append(dst)
        raise RuntimeError("Receiver unavailable")

    offline.pins = ["fixed"]
    with monkeypatch.context() as patch:
        patch.setattr(profiles, "client", lambda *a, **kw: offline)
        with pytest.raises(RuntimeError, match="unavailable"):
            recover(item)
    assert not writes
    # If the first writer never got as far as creating the object, use its original ID.
    original = job.copies.pop(key)
    assert recover(item)["status"] == "verified"
    assert job.copies == {key: original}


def test_profile_change_refuses_recovery_even_with_identical_transport_pins(job, tmp_path):
    item, _ = interrupted(job)
    changed = profiles.save_profile("lab", "s3", "cases", job.profile["credential"], region="us-east-1",
                                    previous=item["fingerprint"], bandwidth=10)
    for action in ("check", "restore", "resume"):
        with pytest.raises(ValueError, match="original profile"):
            options = {"output": tmp_path / "restore"} if action == "restore" else {}
            recover(dict(item, fingerprint=changed["fingerprint"]), action, **options)
    assert not (tmp_path / "restore").exists()


def test_interruption_after_verification_leaves_linked_receipt(job, monkeypatch):
    send = profiles.send_profile

    def stop(*args, **options):
        assert send(*args, **options)["status"] == "verified"
        raise SystemExit("Stopped before scheduler receipt")

    monkeypatch.setattr(profiles, "send_profile", stop)
    job.run(*job.flags, "--chunked")
    with pytest.raises(SystemExit, match="before scheduler receipt"):
        job.run("tick")
    item, = reports("watcher")[0]["result"]["deliveries"]
    assert item["status"] == "sending" and item["transfer_id"]
    job.run("acknowledge", "--name", "watcher")
    assert recover(item, "check")["status"] == "verified"
    with pytest.raises(ValueError, match="matching interrupted"):
        recover(item)
    assert len(job.copies) == 1


def test_failed_binding_prevents_all_writes_and_context_is_reset(package):
    run, archive = package
    objects = {}

    def transfer(src, dst):
        if isinstance(dst, str):
            objects[dst] = src.read_bytes()
        else:
            dst.write_bytes(objects[src])

    def refuse(db, record):
        assert db.execute("SELECT id FROM upload_progress").fetchone()[0] == record["id"]
        raise ValueError("Attempt no longer active")

    transfer.pins = ["test"]
    with remote_storage.bind_upload(refuse), pytest.raises(ValueError, match="no longer active"):
        remote_storage.remote_copy(run, None, "lab:test", connection=transfer, chunked=True)
    assert not objects
    receipt = remote_storage.remote_copy(run, None, "lab:test", connection=transfer, chunked=True)
    with HistoryStore().connect() as db:
        assert db.execute("SELECT COUNT(*) FROM upload_progress").fetchone()[0] == 1
        db.execute("DROP TABLE remote_pending_chunks")  # Emulate a pre-upgrade archive index.
    remote_storage.remote_copy(run, None, "lab:test", connection=transfer, transfer_id=receipt["id"],
                               check_only=True)
    assert list(objects.values()) == [archive.read_bytes()]


def test_ftps_pending_chunk_real_readback(package, tmp_path, monkeypatch):
    """A real TLS upload interrupted before readback should never issue a second STOR."""
    if not shutil.which("rclone") or not shutil.which("openssl"):
        pytest.skip("Requires rclone and OpenSSL")
    from test_ftp_loopback import _receiver

    run, archive = package
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    folder = tmp_path / "receiver"
    (folder / "incoming").mkdir(parents=True)
    secret = "synthetic-only"
    credential = tmp_path / "credential"
    profiles.write_ftp_password(credential, secret)

    def interrupt(phase, *_):
        if phase == "Reading back":
            raise SystemExit("Stopped after write")

    with _receiver(folder, "explicit", cert, key, secret) as (port, commands):
        pin = profiles.save_profile("Lab", "ftps", "incoming", credential, host="127.0.0.1", port=port,
                                    user="demo", tls_mode="explicit")["fingerprint"]
        with pytest.raises(SystemExit, match="after write"):
            profiles.send_profile("Lab", run, expected_fingerprint=pin, progress=interrupt, chunked=True)
        obj, = (folder / "incoming").glob("*/chunks/*")
        assert obj.read_bytes() == archive.read_bytes()
        stores = commands.count("STOR")
        receipt = profiles.run_profile("Lab", run, operation="resume", transfer_id=obj.parents[1].name,
                                       expected_fingerprint=pin)
        assert receipt["status"] == "verified" and stores > 0 and commands.count("STOR") == stores
        assert list((folder / "incoming").glob("*/chunks/*")) == [obj]

        def stop_before_write(phase, *_):
            if phase == "Uploading":
                raise SystemExit("Stopped before write")

        with pytest.raises(SystemExit, match="before write"):
            profiles.send_profile("Lab", run, expected_fingerprint=pin, progress=stop_before_write, chunked=True)
        assert commands.count("STOR") == stores
        with HistoryStore().connect() as db:
            pending, = db.execute("SELECT id,object_id FROM remote_pending_chunks")
        receipt = profiles.run_profile("Lab", run, operation="resume", transfer_id=pending["id"],
                                       expected_fingerprint=pin)
        assert receipt["status"] == "verified"
        second = folder / "incoming" / pending["id"] / "chunks" / pending["object_id"]
        assert second.read_bytes() == archive.read_bytes()
        assert set((folder / "incoming").glob("*/chunks/*")) == {obj, second}
