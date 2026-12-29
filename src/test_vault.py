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
    with subprocess.Popen(["rclone", "serve", "sftp", str(root), "--addr", addr, "--key", str(tmp_path / "host"),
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
