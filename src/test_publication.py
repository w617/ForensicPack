import json
from pathlib import Path

import pytest

import core_v2
from publication import Publication, lease_for
from test_hardening_core import config_for
from test_integrity_safeguards import run
from transfer import publish_new
from utils import metadata_output_dir


def test_rebuild_metadata_failure_rolls_back(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    output = tmp_path / "out"
    item = source / "case"
    item.write_bytes(b"original")
    first = run(source, output)
    archive = Path(first.archive_path)
    previous = archive.read_bytes()
    latest = metadata_output_dir(output) / "case.manifest.json"
    prior = latest.read_bytes()
    item.write_bytes(b"next version")
    original = core_v2.write_package_sidecars

    def fail(*args, **kwargs):
        original(*args, **kwargs)
        raise OSError("Injected metadata failure")

    monkeypatch.setattr(core_v2, "write_package_sidecars", fail)
    result = run(source, output, delete_source=True)
    assert result.status == "failed"
    assert item.read_bytes() == b"next version"
    assert archive.read_bytes() == previous and latest.read_bytes() == prior
    assert not lease_for(archive).exists()


def split_setup(tmp_path):
    dest = tmp_path / "dest"
    dest.mkdir()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    base = dest / "case[1].7z"
    staged = stage / "case[1].7z.partial"
    cfg = config_for(tmp_path, dest, archive_fmt="7z", split_enabled=True, split_size_str="1")
    latest = metadata_output_dir(dest) / "case[1].manifest.json"
    latest.parent.mkdir(parents=True)
    parts = {}
    for index in ("001", "002", "003"):
        target = dest / (base.name + "." + index)
        target.write_bytes(b"old")
        parts[target.name] = "test"
        if index != "003":
            (stage / (staged.name + "." + index)).write_bytes(b"new")
    latest.write_text(json.dumps({"schema": "org.forensicpack.package-manifest/v1", "case_name": "case[1]",
                                  "archive_format": "7z", "archive_parts": parts}))
    return Publication(base, tmp_path / "case[1]", cfg, run_dir), staged, dest


def test_interrupted_split_restores_old_set(tmp_path):
    tx, staged, dest = split_setup(tmp_path)

    def fail(part, target):
        if target.suffix == ".001":
            raise OSError("Interrupted before first volume")
        publish_new(part, target)

    with pytest.raises(OSError):
        tx.start(staged, fail)
    tx.finish()
    assert len(list(dest.iterdir())) == 3
    assert all(p.read_bytes() == b"old" for p in dest.iterdir())


def test_shorter_split_preserves_unrelated_files(tmp_path):
    tx, staged, dest = split_setup(tmp_path)
    other = dest / "case[1].7z.notes"
    other.write_bytes(b"unrelated")
    tx.start(staged, publish_new)
    tx.commit()
    tx.finish()
    assert other.read_bytes() == b"unrelated"
    assert not (dest / "case[1].7z.003").exists()
    assert (dest / "case[1].7z.001").read_bytes() == b"new"


def test_interrupted_lease_blocks_resume(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "case").write_bytes(b"keep")
    output = tmp_path / "dest"
    archive = Path(run(source, output).archive_path)
    lease_for(archive).mkdir()
    with pytest.raises(ValueError, match="interrupted"):
        run(source, output, resume_enabled=True)
    assert lease_for(archive).is_dir()


def test_inspection_only_reports_pending(tmp_path, capsys):
    from cli import run_cli
    args = ["inspect-publications", "--output", str(tmp_path)]
    assert run_cli(args) == 0
    capsys.readouterr()
    pending = lease_for(tmp_path / "case.zip")
    pending.mkdir()
    prior = pending / "case.zip"
    prior.write_bytes(b"prior")
    assert run_cli(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["entries"][0]["files"][0]["size"] == 5
    assert prior.read_bytes() == b"prior"


def test_recover_after_process_exit(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    from cli import run_cli
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "history"))
    source = tmp_path / "input"
    source.mkdir()
    item = source / "case"
    item.write_bytes(b"original")
    output = tmp_path / "out"
    first = run(source, output)
    archive = Path(first.archive_path)
    original = archive.read_bytes()
    item.write_bytes(b"second")
    script = """
import os, sys
from pathlib import Path
from publication import Publication
from test_integrity_safeguards import run
Publication.protect_metadata = lambda self: os._exit(73)
run(Path(sys.argv[1]), Path(sys.argv[2]))
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    result = subprocess.run([sys.executable, "-c", script, str(source), str(output)], env=env, timeout=60)
    assert result.returncode == 73
    interrupted = archive.read_bytes()
    assert interrupted != original
    saved = lease_for(archive) / archive.name
    dest = tmp_path / "recovered"
    args = ["recover-publication", "--run", first.run_id, "--output"]
    assert run_cli(args + [str(dest)]) == 0
    assert (dest / archive.name).read_bytes() == saved.read_bytes() == original
    assert run_cli(args + [str(dest)]) == 1
    assert archive.read_bytes() == interrupted and item.read_bytes() == b"second"
    saved.write_bytes(b"damage")
    assert run_cli(args + [str(tmp_path / "bad")]) == 1
    assert not (tmp_path / "bad").exists()
