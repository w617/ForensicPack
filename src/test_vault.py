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
