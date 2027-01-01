from pathlib import Path

import pytest

import engine
from cli import run_cli
from test_hardening_core import config_for, callbacks
from vault import vault


@pytest.fixture
def package(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "one.txt").write_bytes(bytes(range(256)) * 1024)
    result = engine.run_session(config_for(source, tmp_path / "out",
                                case_metadata={"Case ID": "DEMO"}), callbacks())[0]
    assert result.content_verify == "PASS"
    return result.run_id, Path(result.archive_path)


def test_vault(package, tmp_path):
    run, archive = package
    root = tmp_path / "pool"
    root.mkdir()
    assert vault(run, root)["reused"] == 0
    assert vault(run, root, True)["reused"] == 0
    assert vault(run, root, True)["reused"] == 1
    original = archive.read_bytes()
    archive.unlink()
    output = tmp_path / "restored"
    args = ["vault-restore", "--run", run, "--vault", str(root), "--cross-case"]
    assert run_cli(args + ["--output", str(output)]) == 0
    assert run_cli(args + ["--output", str(output)]) == 1
    next((root / "shared").iterdir()).write_bytes(b"corrupt")
    assert run_cli(args + ["--output", str(tmp_path / "failed")]) == 1
    assert not (tmp_path / "failed").exists()
    assert (output / archive.name).read_bytes() == original


def test_recovery(package, tmp_path):
    import shutil
    from parity import parity
    if not shutil.which("par2"):
        pytest.skip("optional par2cmdline unavailable")
    run, archive = package
    original = archive.read_bytes()
    directory = tmp_path / "parity"
    output = tmp_path / "repaired"
    pin = parity(run, directory)["index_sha256"]
    archive.write_bytes(b"!" + original[1:])
    parity(run, directory, output, pin)
    assert (output / archive.name).read_bytes() == original
    assert archive.read_bytes() == b"!" + original[1:]
    failed = tmp_path / "failed"
    args = ["par2-recover", "--run", run, "--parity", str(directory), "--output", str(failed)]
    assert run_cli(args + ["--index-sha256", "bad"]) == 1
    archive.write_bytes(b"damaged beyond repair")
    assert run_cli(args + ["--index-sha256", pin]) == 1
    (directory / "repair.par2").write_bytes(b"bad parity")
    assert run_cli(args + ["--index-sha256", pin]) == 1
    assert not failed.exists()


def test_scheduled_scrub(package, tmp_path):
    from history import HistoryStore
    run, archive = package
    name = ["--name", "daily"]
    assert run_cli(["schedule", "scrub", "--run", run, *name]) == 0
    assert run_cli(["schedule", "tick"]) == 0
    assert len(HistoryStore().events(run)) == 1
    assert run_cli(["schedule", "tick"]) == 0
    assert len(HistoryStore().events(run)) == 1
    with HistoryStore().connect() as db:
        db.execute("UPDATE local_schedule SET state='running',due=0")
    assert run_cli(["schedule", "tick"]) == 0
    assert len(HistoryStore().events(run)) == 1
    assert run_cli(["schedule", "acknowledge", *name]) == 0
    assert run_cli(["schedule", "resume", *name]) == 0
    archive.write_bytes(b"damage")
    assert run_cli(["schedule", "tick"]) == 1


def test_remote_guards(tmp_path):
    import shutil
    from remote_storage import client
    if not shutil.which("rclone"):
        pytest.skip("optional rclone unavailable")
    cfg = tmp_path / "profile"
    cfg.write_text("[lab]\ntype = s3\nendpoint = http://example.invalid\n")
    with pytest.raises(ValueError, match="HTTPS"):
        client(cfg, "lab:bucket")
    cfg.write_text("[lab]\ntype = sftp\n")
    with pytest.raises(ValueError, match="known_hosts"):
        client(cfg, "lab:folder")
    with pytest.raises(ValueError):
        client(cfg, "lab:folder/../other")


def test_loopback_sftp(package, tmp_path, monkeypatch):
    import shutil
    import socket
    import subprocess
    import time
    from remote_storage import remote_copy
    if not all(shutil.which(tool) for tool in ("rclone", "ssh-keygen")):
        pytest.skip("optional SFTP tools unavailable")
    run, archive = package
    root = tmp_path / "server"
    root.mkdir()
    for key in ("client", "host"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / key)], check=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    addr = f"127.0.0.1:{port}"
    cfg = tmp_path / "profile"
    known = tmp_path / "known"
    cfg.write_text(f"[lab]\ntype = sftp\nhost = 127.0.0.1\nport = {port}\nuser = demo\n"
                   f"key_file = {tmp_path / 'client'}\nknown_hosts_file = {known}\ndisable_hashcheck = true\n")
    # Mutations in this test happen behind the server's back. Force a fresh listing for each readback.
    with subprocess.Popen(["rclone", "serve", "sftp", str(root), "--dir-cache-time", "0",
                           "--addr", addr, "--key", str(tmp_path / "host"),
                           "--authorized-keys", str(tmp_path / "client.pub"), "--config", str(cfg)]) as server:
        try:
            for _ in range(100):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(.03)
            known.write_text(f"[127.0.0.1]:{port} " + (tmp_path / "client.pub").read_text())
            with pytest.raises(RuntimeError):
                remote_copy(run, cfg, "lab:pool")
            assert not list(root.iterdir())
            known.write_text(f"[127.0.0.1]:{port} " + (tmp_path / "host.pub").read_text())
            import remote_storage
            from history import HistoryStore
            original_digest = remote_storage.digest

            def interrupt(path):
                if path.name == archive.name:
                    raise SystemExit("interrupted before readback")
                return original_digest(path)

            with monkeypatch.context() as patch:
                patch.setattr(remote_storage, "digest", interrupt)
                with pytest.raises(SystemExit):
                    remote_copy(run, cfg, "lab:pool")
            transfer_id, = [p.name for p in (root / "pool").iterdir()]
            with HistoryStore().connect() as db:
                assert db.execute("SELECT count(*) FROM remote_attempts WHERE status='incomplete'").fetchone()[0] == 1
            obj = root / "pool" / transfer_id / "000000"
            good = obj.read_bytes()
            assert good == archive.read_bytes()
            obj.write_bytes(b"X" * len(good))
            with pytest.raises(ValueError, match="mismatch"):
                remote_copy(run, cfg, "lab:pool", transfer_id=transfer_id, resume=True)
            assert obj.read_bytes() == b"X" * len(good)
            obj.write_bytes(good)
            receipt = remote_copy(run, cfg, "lab:pool", transfer_id=transfer_id, resume=True)
            assert receipt["verified_volumes"] == 1
            with pytest.raises(ValueError, match="matching interrupted"):
                remote_copy(run, cfg, "lab:pool", transfer_id=transfer_id, resume=True)
            check_args = ["--run", run, "--config", str(cfg), "--remote", "lab:pool",
                          "--transfer-id", receipt["id"]]
            assert run_cli(["remote-check", *check_args]) == 0
            out = tmp_path / "restore"
            remote_copy(run, cfg, "lab:pool", out, receipt["id"])
            assert (out / archive.name).read_bytes() == archive.read_bytes()
            (root / "pool" / receipt["id"] / "000000").write_bytes(b"X" * archive.stat().st_size)
            assert run_cli(["remote-check", *check_args]) == 1
            assert (root / "pool" / receipt["id"] / "000000").read_bytes() == b"X" * archive.stat().st_size
            with pytest.raises(ValueError, match="mismatch"):
                remote_copy(run, cfg, "lab:pool", tmp_path / "bad", receipt["id"])
            assert not (tmp_path / "bad").exists()
            chunked = remote_copy(run, cfg, "lab:pool", chunked=True)
            remote_copy(run, cfg, "lab:pool", tmp_path / "blocks", chunked["id"])
            assert (tmp_path / "blocks" / archive.name).read_bytes() == archive.read_bytes()
            from chunk_recovery import export_index, recover
            index = tmp_path / "sftp-index"
            receipt = export_index(run, "lab:pool", chunked["id"], index)
            from transfer_profiles import save_profile, probe_profile, send_profile
            managed = save_profile("Managed", "sftp", "pool", tmp_path / "client", user="demo",
                                   host="127.0.0.1", port=port, known_hosts=known, bandwidth=10, retries=1)
            assert "succeeded" in probe_profile("Managed", managed["fingerprint"])
            events = []
            sent = send_profile("Managed", run, expected_fingerprint=managed["fingerprint"],
                                progress=lambda *args: events.append(args))
            assert sent["status"] == "verified" and events[-1] == ("Verified volumes", 1, 1)
            assert (root / "pool" / sent["id"] / "000000").read_bytes() == archive.read_bytes()
            with monkeypatch.context() as patch:
                patch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "fresh"))
                recover(index, receipt["index_sha256"], tmp_path / "portable", config=cfg, remote="lab:pool")
                assert (tmp_path / "portable" / archive.name).read_bytes() == archive.read_bytes()
                assert not (tmp_path / "fresh").exists()
        finally:
            server.terminate()


def test_labelled_placement(package, tmp_path):
    from tier_storage import place
    run, archive = package
    original = archive.read_bytes()
    root = tmp_path / "mounted"
    root.mkdir()
    marker = root / ".forensicpack-media"
    marker.write_text("LAB1")
    assert place(run, "cold", root, "LAB1", 30)["status"] == "waiting"
    assert run_cli(["schedule", "replicate", "--name", "coldcopy", "--tier", "cold",
                    "--root", str(root), "--run", run, "--media", "LAB1"]) == 0
    assert run_cli(["schedule", "tick"]) == 0
    report = place(run, "cold", root, "LAB1", 0)
    assert report["written"] == 0
    dest = Path(report["path"]) / archive.name
    assert dest.read_bytes() == original
    marker.write_text("LAB2")
    with pytest.raises(ValueError, match="Wrong storage"):
        place(run, "ltfs", root, "LAB1", 0)
    marker.write_text("LAB1")
    dest.write_bytes(b"partial")
    with pytest.raises(ValueError, match="partial"):
        place(run, "cold", root, "LAB1", 0)
    assert dest.read_bytes() == b"partial"
    assert archive.read_bytes() == original


def test_deferred_remote(package, tmp_path, monkeypatch):
    import remote_storage
    from history import HistoryStore
    profile = tmp_path / "config"
    profile.write_text("profile")
    sends = []
    monkeypatch.setattr(remote_storage, "client", lambda *args: None)
    monkeypatch.setattr(remote_storage, "remote_copy", lambda *args: sends.append(args) or {"id": "demo"})
    args = ["schedule", "remote", "--config", str(profile), "--remote", "lab:bucket",
            "--run", package[0], "--name"]
    assert run_cli(args + ["once"]) == 0
    assert run_cli(["schedule", "tick"]) == 0
    assert len(sends) == 1
    assert run_cli(args + ["changed"]) == 0
    profile.write_text("different")
    assert run_cli(["schedule", "tick"]) == 1
    with HistoryStore().connect() as db:
        assert db.execute("SELECT count(*) FROM local_schedule WHERE state='paused'").fetchone()[0] == 2
    assert len(sends) == 1


def test_media_recovery_and_schedule(package, tmp_path):
    from history import HistoryStore
    from media_inventory import inventory, restore
    from storage_activity import activity
    from tier_storage import place
    run, archive = package
    original = archive.read_bytes()
    root = tmp_path / "nas"
    root.mkdir()
    marker = root / ".forensicpack-media"
    marker.write_text("NAS1")
    folder = Path(place(run, "nas", root, "NAS1", 0)["path"])
    replica = folder / archive.name
    flags = ["--root", str(root), "--media", "NAS1"]
    assert run_cli(["media-inventory", *flags]) == 0
    assert inventory(root, "NAS1")["entries"][0]["state"] == "present"
    assert run_cli(["schedule", "scrub", "--name", "bad", "--run", run, *flags]) == 1
    assert run_cli(["schedule", "media-check", "--name", "nas", "--run", run, *flags]) == 0
    archive.unlink()
    assert run_cli(["schedule", "tick"]) == 0
    assert any(r[1] == "Media check" and r[3] == "verified" for r in activity(HistoryStore()))
    out = tmp_path / "recovered"
    assert run_cli(["media-restore", "--output", str(out), "--run", run, *flags]) == 0
    assert (out / archive.name).read_bytes() == original == replica.read_bytes()
    with pytest.raises(ValueError):
        restore(run, root, "NAS1", out)
    with pytest.raises(ValueError):
        restore(run, root, "NAS1", root / "unsafe")
    marker.write_text("NAS2")
    assert run_cli(["media-check", "--run", run, *flags]) == 1
    marker.write_text("NAS1")
    replica.write_bytes(b"damage")
    with HistoryStore().connect() as db:
        db.execute("UPDATE local_schedule SET due=0")
    assert run_cli(["schedule", "tick"]) == 1
    with pytest.raises(ValueError):
        restore(run, root, "NAS1", tmp_path / "failed")
    assert not (tmp_path / "failed").exists()
    assert replica.read_bytes() == b"damage"
    assert not archive.exists()
    folder.rename(root / "fp-unknown")
    assert {r["state"] for r in inventory(root, "NAS1")["entries"]} == {"missing", "untracked"}


def test_media_rejects_extra_and_swapped_files(package, tmp_path, monkeypatch):
    import media_inventory
    from tier_storage import place
    run, archive = package
    root = tmp_path / "mounted"
    root.mkdir()
    (root / ".forensicpack-media").write_text("A")
    folder = Path(place(run, "cold", root, "A", 0)["path"])
    extra = folder / "extra"
    extra.write_bytes(b"unexpected")
    assert media_inventory.check_media([run], root, "A")["status"] == "review"
    extra.unlink()
    digest = media_inventory.digest

    def swap(path):
        value = digest(path)
        (root / ".forensicpack-media").write_text("B")
        return value

    monkeypatch.setattr(media_inventory, "digest", swap)
    assert media_inventory.check_media([run], root, "A")["status"] == "review"
    assert (folder / archive.name).read_bytes() == archive.read_bytes()


def test_restore_isolation(package, tmp_path, monkeypatch):
    import remote_storage
    from tier_storage import place
    run, archive = package
    pool = tmp_path / "pool"
    pool.mkdir()
    vault(run, pool)
    monkeypatch.setattr(remote_storage, "client", lambda *_: pytest.fail("Unexpected network client"))
    for parent in (tmp_path / "source", archive.parent, tmp_path / "appdata"):
        output = parent / "no-write"
        with pytest.raises(ValueError, match="overlaps"):
            vault(run, pool, output=output)
        with pytest.raises(ValueError, match="overlaps"):
            remote_storage.remote_copy(run, None, "lab:bucket", output, "0" * 32)
        with pytest.raises(ValueError, match="overlaps"):
            vault(run, parent)
        with pytest.raises(ValueError, match="overlaps"):
            place(run, "nas", parent, "NAS1", 0)
        assert not output.exists()
    with pytest.raises(ValueError, match="overlaps"):
        vault(run, pool, output=pool / "restore")


def _watch_delivery(tmp_path, managed):
    import os
    import subprocess
    import time
    from history import HistoryStore
    from schedule_history import reports
    from transfer_profiles import run_profile

    def schedule(*args):
        command = ["schedule", *args]
        executable = os.environ.get("FP_TEST_PACKAGED_CLI")
        if executable:
            subprocess.run([executable, *command], check=True, timeout=120)
        else:
            assert run_cli(command) == 0

    inbox, output = tmp_path.resolve() / "inbox", tmp_path.resolve() / "delivery"
    case = inbox / "Lab01"
    case.mkdir(parents=True)
    output.mkdir()
    sample, marker = case / "sample.bin", inbox / "Lab01.ready.json"
    sample.write_bytes(b"synthetic")
    marker.write_text('{"case_id":"Training"}')
    old = time.time() - 180
    for path in (sample, case, marker):
        os.utime(path, (old, old))
    schedule("watch", "--watch", str(inbox), str(output), "--name", "training",
             "--cadence", "monthly", "--upload-profile", managed["name"], "--chunked")
    schedule("tick")
    delivery, = reports("training")[0]["result"]["deliveries"]
    assert delivery["status"] == "verified"
    store = HistoryStore()
    archive = Path(store.get(delivery["run_id"])["archive_path"])
    restore = tmp_path / "watch-restore"
    run_profile(managed["name"], delivery["run_id"], expected_fingerprint=managed["fingerprint"],
                operation="restore", output=restore, transfer_id=delivery["transfer_id"])
    assert (restore / archive.name).read_bytes() == archive.read_bytes()
    assert marker.exists() and sample.read_bytes() == b"synthetic"
    with store.connect() as db:
        db.execute("UPDATE local_schedule SET due=0 WHERE name='training'")
    schedule("tick")
    assert reports("training")[0]["result"]["deliveries"] == []
    assert list(output.rglob("*.zip")) == [archive]


def test_loopback_s3(package, tmp_path, monkeypatch):
    import shutil
    import subprocess
    import threading

    from remote_storage import remote_copy

    if not all(shutil.which(name) for name in ("openssl", "rclone")):
        pytest.skip("Requires OpenSSL and rclone")
    create_app = pytest.importorskip("moto.server").create_backend_app
    from werkzeug.serving import make_server

    run, archive = package
    cert, key = tmp_path / "server.pem", tmp_path / "server.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    server = make_server("127.0.0.1", 0, create_app("s3"), ssl_context=(str(cert), str(key)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        profile = tmp_path / "profile"
        profile.write_text("[lab]\ntype = s3\nprovider = Other\nregion = us-east-1\n"
                           "access_key_id = synthetic\nsecret_access_key = synthetic\nforce_path_style = true\n"
                           f"endpoint = https://127.0.0.1:{server.server_port}\n")
        remote = "lab:forensicpack-test/copy"
        with pytest.raises(RuntimeError, match="transfer failed"):
            remote_copy(run, profile, remote)
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        from history import HistoryStore
        import remote_storage
        original_digest = remote_storage.digest

        def interrupt(path):
            if path.name == archive.name:
                raise SystemExit("interrupted after upload")
            return original_digest(path)

        with monkeypatch.context() as patch:
            patch.setattr(remote_storage, "digest", interrupt)
            with pytest.raises(SystemExit):
                remote_copy(run, profile, remote)
        with HistoryStore().connect() as db:
            transfer_id, = db.execute("SELECT id FROM upload_progress JOIN remote_attempts "
                                      "USING(attempt) WHERE status='incomplete'").fetchone()
        receipt = remote_copy(run, profile, remote, transfer_id=transfer_id, resume=True)
        assert run_cli(["remote-check", "--run", run, "--config", str(profile),
                        "--remote", remote, "--transfer-id", receipt["id"]]) == 0
        restored = tmp_path / "restored"
        remote_copy(run, profile, remote, restored, receipt["id"])
        assert (restored / archive.name).read_bytes() == archive.read_bytes()
        chunked = remote_copy(run, profile, remote, chunked=True)
        check = remote_copy(run, profile, remote, transfer_id=chunked["id"], check_only=True)
        assert check["checked_bytes"] == archive.stat().st_size
        from chunk_recovery import export_index, recover
        index = tmp_path / "s3-index"
        receipt = export_index(run, remote, chunked["id"], index)
        from transfer_profiles import save_profile, probe_profile, send_profile, run_profile
        credentials = tmp_path / "credentials"
        credentials.write_text("[lab]\naws_access_key_id=example\naws_secret_access_key=secret\n")
        managed = save_profile("Cloud", "s3", "forensicpack-test/copy", credentials, aws_profile="lab",
                               region="us-east-1", endpoint=f"https://127.0.0.1:{server.server_port}")
        assert "succeeded" in probe_profile("Cloud", managed["fingerprint"])
        sent = send_profile("Cloud", run, expected_fingerprint=managed["fingerprint"], chunked=True)
        assert sent["status"] == "verified"
        run_profile("Cloud", run, expected_fingerprint=managed["fingerprint"], operation="restore",
                    output=tmp_path / "restored-managed", transfer_id=sent["id"])
        assert (tmp_path / "restored-managed" / archive.name).read_bytes() == archive.read_bytes()
        _watch_delivery(tmp_path, managed)
        monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "new-state"))
        recover(index, receipt["index_sha256"], tmp_path / "portable", config=profile, remote=remote)
        assert (tmp_path / "portable" / archive.name).read_bytes() == archive.read_bytes()
        assert not (tmp_path / "new-state").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_scheduled_remote_check(package, tmp_path, monkeypatch):
    import remote_storage
    from history import HistoryStore
    from storage_activity import activity
    run, archive = package
    profile = tmp_path / "profile"
    profile.write_text("synthetic")
    stored = archive.read_bytes()
    archive.unlink()
    transfer_id = "a" * 32
    downloads = []

    def download(source, destination):
        assert source == f"lab:bucket/{transfer_id}/000000"
        assert isinstance(destination, Path)
        downloads.append(destination)
        destination.write_bytes(stored)

    monkeypatch.setattr(remote_storage, "client", lambda *_: download)
    args = ["--run", run, "--config", str(profile), "--remote", "lab:bucket"]
    schedule = ["schedule", "remote-check", "--name", "daily", *args]
    assert run_cli(schedule) == 1
    assert run_cli(schedule + ["--transfer-id", "invalid"]) == 1
    assert run_cli(["schedule", "remote", "--name", "send", *args, "--transfer-id", transfer_id]) == 1
    assert run_cli(schedule + ["--transfer-id", transfer_id]) == 0
    assert not downloads
    assert run_cli(["schedule", "tick"]) == 0
    store = HistoryStore()
    with store.connect() as db:
        assert db.execute("SELECT state FROM local_schedule").fetchone()[0] == "enabled"
        db.execute("UPDATE local_schedule SET due=0")
    stored = b"corruption"
    assert run_cli(["schedule", "tick"]) == 1
    with store.connect() as db:
        assert db.execute("SELECT state FROM local_schedule").fetchone()[0] == "paused"
    assert run_cli(["schedule", "tick"]) == 0
    assert len(downloads) == 2 and not any(path.exists() for path in downloads)
    assert {r[3] for r in activity(store) if r[1] == "Remote Check"} == {"verified", "review"}


def test_multi_volume_resume(package, tmp_path, monkeypatch):
    import remote_storage
    from history import HistoryStore
    from resumable import _lock
    from vault import parts

    run, archive = package
    row, volumes = parts(run)
    second = archive.with_name("volume-two")
    second.write_bytes(b"second")
    volumes.append((second.name, remote_storage.digest(second)))
    monkeypatch.setattr(remote_storage, "parts", lambda _: (row, volumes))
    objects = {}
    uploads = []

    def transfer(src, dst):
        if isinstance(dst, str):
            if objects and len(uploads) == 1:
                uploads.append("interrupted")
                raise RuntimeError("interrupted")
            uploads.append(dst)
            objects[dst] = src.read_bytes()
        else:
            dst.write_bytes(objects[src])

    transfer.pins = ["profile", "hosts"]
    monkeypatch.setattr(remote_storage, "client", lambda *_: transfer)
    with pytest.raises(RuntimeError):
        remote_storage.remote_copy(run, tmp_path, "lab:pool")
    store = HistoryStore()
    with store.connect() as db:
        transfer_id, count = db.execute("SELECT id,completed FROM upload_progress").fetchone()
    assert count == 1
    args = ["remote-resume", "--config", str(tmp_path), "--run", run, "--remote", "lab:pool",
            "--transfer-id", transfer_id, "--writers-stopped"]
    transfer.pins[1] = "changed"
    assert run_cli(args) == 1
    transfer.pins[1] = "hosts"
    with _lock(store.path.parent / f"upload-{transfer_id}.lock"):
        assert run_cli(args) == 1
    first = objects[uploads[0]]
    objects[uploads[0]] = b"corrupt"
    assert run_cli(args) == 1
    assert len(uploads) == 2
    objects[uploads[0]] = first
    archive.unlink()
    assert run_cli(args) == 0
    assert uploads == [f"lab:pool/{transfer_id}/000000", "interrupted", f"lab:pool/{transfer_id}/000001"]


def test_chunked_interruption(package, tmp_path, monkeypatch):
    import remote_storage
    import remote_chunks
    from history import HistoryStore
    run, archive = package
    original = archive.read_bytes()
    block = len(original) // 2 - 1
    monkeypatch.setattr(remote_chunks, "BLOCK", block)
    objects = {}
    downloads = []
    interrupt = True

    def transfer(src, dst):
        if isinstance(dst, str):
            if interrupt and len(objects) == 1:
                raise SystemExit("interrupted mid-volume")
            assert dst not in objects
            objects[dst] = src.read_bytes()
        else:
            downloads.append(src)
            dst.write_bytes(objects[src])

    transfer.pins = ["profile"]
    monkeypatch.setattr(remote_storage, "client", lambda *_: transfer)
    args = [run, tmp_path, "lab:bucket"]
    with pytest.raises(SystemExit):
        remote_storage.remote_copy(*args, chunked=True)
    with HistoryStore().connect() as db:
        transfer_id, verified = db.execute("SELECT id,completed FROM upload_progress").fetchone()
        assert verified == 0
        assert db.execute("SELECT COUNT(*) FROM remote_chunks").fetchone()[0] == 1
    interrupt = False
    key, = objects
    assert objects[key] == original[:block]
    archive.write_bytes(b"changed")
    with pytest.raises(ValueError, match="source changed"):
        remote_storage.remote_copy(*args, transfer_id=transfer_id, resume=True)
    archive.write_bytes(original)
    receipt = remote_storage.remote_copy(*args, transfer_id=transfer_id, resume=True)
    assert len(objects) == 3 and downloads.count(key) == 2
    assert receipt["checked_bytes"] == receipt["total_bytes"] == len(original)
    archive.unlink()
    out = tmp_path / "verified"
    remote_storage.remote_copy(*args, output=out, transfer_id=transfer_id)
    assert (out / archive.name).read_bytes() == original
    objects[key] = b"x" * block
    with pytest.raises(ValueError, match="chunk SHA-256"):
        remote_storage.remote_copy(*args, output=tmp_path / "damaged", transfer_id=transfer_id)
    assert not (tmp_path / "damaged").exists()
    assert objects[key] == b"x" * block


def test_scheduled_chunks(package, tmp_path, monkeypatch):
    import remote_storage
    import json
    from history import HistoryStore
    run, archive = package
    profile = tmp_path / "config"
    profile.write_text("profile")
    objects = {}

    def transfer(src, dst):
        if isinstance(dst, str):
            objects[dst] = src.read_bytes()
        else:
            dst.write_bytes(objects[src])

    transfer.pins = ["profile"]
    monkeypatch.setattr(remote_storage, "client", lambda *_: transfer)
    assert run_cli(["schedule", "remote", "--name", "blocks", "--run", run, "--config", str(profile),
                    "--remote", "lab:test", "--chunked"]) == 0
    assert run_cli(["schedule", "tick"]) == 0
    with HistoryStore().connect() as db:
        result = json.loads(db.execute("SELECT result FROM local_schedule").fetchone()[0])
    assert result["receipt"]["checked_bytes"] == archive.stat().st_size
    assert result["receipt"]["layout"] == "chunks-v1"
    assert run_cli(["schedule", "scrub", "--run", run, "--name", "bad", "--chunked"]) == 1


def test_real_chunk_boundary_crash(tmp_path, monkeypatch):
    import os
    import shutil
    import subprocess
    import sys
    from history import HistoryStore
    import remote_storage
    from vault import digest

    if os.environ.get("FORENSICPACK_LARGE_TESTS") != "1":
        pytest.skip("Opt-in 65 MiB remote checkpoint test")
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    source = tmp_path / "evidence"
    source.mkdir()
    with (source / "synthetic.bin").open("wb") as stream:
        for _ in range(65):
            stream.write(os.urandom(1024 * 1024))
    result, = engine.run_session(config_for(source, tmp_path / "archives"), callbacks())
    archive = Path(result.archive_path)
    destination = tmp_path / "objects"
    destination.mkdir()
    script = """
import os, sys, shutil, remote_storage
from pathlib import Path
def transfer(src, dst):
    if isinstance(dst, str):
        if any(folder.iterdir()):
            os._exit(73)
        shutil.copyfile(src, folder / Path(dst).name)
    else:
        shutil.copyfile(folder / Path(src).name, dst)
folder = Path(sys.argv[1])
transfer.pins = ["test"]
remote_storage.client = lambda *_: transfer
remote_storage.remote_copy(sys.argv[2], None, "lab:bucket", chunked=True)
"""
    proc = subprocess.run([sys.executable, "-c", script, str(destination), result.run_id],
                          cwd=Path(__file__).parent, timeout=90,
                          env=dict(os.environ, TMPDIR=str(tmp_path), TEMP=str(tmp_path), TMP=str(tmp_path)))
    assert proc.returncode == 73
    first, = destination.iterdir()
    assert first.stat().st_size == 64 * 1024 * 1024
    with HistoryStore().connect() as db:
        transfer_id, = db.execute("SELECT id FROM upload_progress").fetchone()

    def transfer(src, dst):
        if isinstance(dst, str):
            assert (destination / Path(dst).name) != first
            shutil.copyfile(src, destination / Path(dst).name)
        else:
            shutil.copyfile(destination / Path(src).name, dst)

    transfer.pins = ["test"]
    monkeypatch.setattr(remote_storage, "client", lambda *_: transfer)
    args = [result.run_id, None, "lab:bucket"]
    report = remote_storage.remote_copy(*args, transfer_id=transfer_id, resume=True)
    assert report["checked_bytes"] == archive.stat().st_size
    assert len(list(destination.iterdir())) == 2
    out = tmp_path / "restored"
    remote_storage.remote_copy(*args, transfer_id=transfer_id, output=out)
    assert digest(out / archive.name) == digest(archive)


def test_portable_chunk_index(package, tmp_path, monkeypatch):
    import hashlib
    import json
    import shutil
    import remote_chunks
    import remote_storage
    from chunk_recovery import export_index, recover
    from recipient_verify import main

    run, archive = package
    original = archive.read_bytes()
    monkeypatch.setattr(remote_chunks, "BLOCK", len(original) // 2 - 1)
    objects = tmp_path / "objects"
    objects.mkdir()

    def transfer(src, dst):
        if isinstance(dst, str):
            shutil.copyfile(src, objects / Path(dst).name)
        else:
            shutil.copyfile(objects / Path(src).name, dst)

    transfer.pins = ["sensitive-profile"]
    monkeypatch.setattr(remote_storage, "client", lambda *_: transfer)
    upload = remote_storage.remote_copy(run, None, "lab:bucket", chunked=True)
    index = tmp_path / "portable.json"
    with pytest.raises(ValueError):
        export_index(run, "lab:other", upload["id"], index)
    args = ["chunk-export", "--run", run, "--remote", "lab:bucket", "--transfer-id", upload["id"],
            "--output", str(index)]
    assert run_cli(args) == 0
    assert run_cli(args) == 1
    raw = index.read_bytes()
    pin = hashlib.sha256(raw).hexdigest()
    assert b"sensitive-profile" not in raw and b"lab:bucket" not in raw and str(tmp_path).encode() not in raw
    from history import HistoryStore
    manifest = tmp_path / "recipient.json"
    shutil.copyfile(HistoryStore().get(run)["manifest_path"], manifest)
    archive.unlink()
    (tmp_path / "appdata").rename(tmp_path / "disconnected")
    fresh = tmp_path / "recipient"
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(fresh))
    dest = tmp_path / "verified"
    command = ["chunk-recover", "--input", str(index), "--index-sha256", pin,
               "--chunks", str(objects), "--output", str(dest)]
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    public, signature = tmp_path / "trusted.pem", tmp_path / "manifest.sig"
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    trust = ["--trusted-public-key", str(public), "--signature", str(signature)]
    signed = command + ["--manifest", str(manifest)] + trust
    signature.write_bytes(key.sign(b"other case", ec.ECDSA(hashes.SHA256())))
    assert main(command + trust) == 1 and not dest.exists()
    assert main(signed) == 1 and not dest.exists()
    signature.write_bytes(key.sign(manifest.read_bytes(), ec.ECDSA(hashes.SHA256())))
    # A matching index and manifest digest alone cannot establish member integrity.
    altered = json.loads(manifest.read_bytes())
    altered["files"][0]["hashes"]["SHA256"] = "0" * 64
    bad_manifest = tmp_path / "wrong-member.json"
    bad_manifest.write_text(json.dumps(altered), encoding="utf-8")
    bad_map = json.loads(raw)
    bad_map["manifest_sha256"] = hashlib.sha256(bad_manifest.read_bytes()).hexdigest()
    bad_path = tmp_path / "wrong-map.json"
    bad_path.write_text(json.dumps(bad_map), encoding="utf-8")
    wrong = command.copy()
    wrong[2], wrong[4] = str(bad_path), hashlib.sha256(bad_path.read_bytes()).hexdigest()
    assert run_cli(wrong + ["--manifest", str(bad_manifest)]) == 1 and not dest.exists()
    assert main(signed) == 0
    assert (dest / archive.name).read_bytes() == original
    assert main(command) == 1
    bad = tmp_path / "bad"
    with pytest.raises(ValueError, match="independent"):
        recover(index, "0" * 64, bad, chunks=objects)
    record = json.loads(raw)
    record["volumes"][0]["name"] = "../escape"
    index.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        recover(index, hashlib.sha256(index.read_bytes()).hexdigest(), bad, chunks=objects)
    index.write_bytes(raw)
    part = objects / record["volumes"][0]["chunks"][-1]["object_id"]
    part.write_bytes(bytes(b ^ 1 for b in part.read_bytes()))
    assert run_cli(command[:-1] + [str(bad)]) == 1
    part.unlink()
    assert main(command[:-1] + [str(bad)]) == 1
    assert not bad.exists() and not fresh.exists()
    assert (dest / archive.name).read_bytes() == original


def test_case_tiering(package, tmp_path):
    from history import HistoryStore
    from lifecycle import set_policy
    from local_schedule import tick
    run, archive = package
    saved = archive.read_bytes()
    store = HistoryStore()
    set_policy("DEMO", True, "", "hold")
    args = ["schedule", "tiering", "--name", "case-tiers", "--case-id", "DEMO"]
    for tier in ("hot", "warm", "cold"):
        root = tmp_path / tier
        root.mkdir()
        (root / ".forensicpack-media").write_text(tier)
        args.extend(["--" + tier, str(root), tier])
    assert run_cli(args + ["--warm-after", "2", "--cold-after", "1"]) == 1
    assert run_cli(args + ["--warm-after", "0", "--cold-after", "1"]) == 0
    result, = tick(store)["jobs"]
    assert result["hold_or_retention"] and result["originals_retained"]
    assert [r["tier"] for r in result["results"]] == ["hot", "warm"]
    assert not list((tmp_path / "cold").glob("fp-*"))

    def again():
        with store.connect() as db:
            db.execute("UPDATE runs SET finished_utc='2020-01-01T00:00:00+00:00' WHERE run_id=?", (run,))
            db.execute("UPDATE local_schedule SET due=0")
        return tick(store)

    result, = again()["jobs"]
    assert [r["written"] for r in result["results"]] == [0, 0, 1]
    cold = Path(result["results"][-1]["path"]) / archive.name
    assert cold.read_bytes() == saved
    (tmp_path / "warm/.forensicpack-media").write_text("other")
    assert again()["status"] == "review"
    assert not again()["jobs"]
    assert archive.read_bytes() == saved == cold.read_bytes()
