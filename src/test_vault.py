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
