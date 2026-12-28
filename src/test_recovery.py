import os
import subprocess
import sys
from pathlib import Path

import pytest

from history import HistoryStore
from recovery import pending, restart
from test_hardening_core import callbacks


@pytest.mark.parametrize("phase", ["inventory", "hashing", "compression", "verification"])
def test_abrupt_exit_restart(tmp_path, monkeypatch, phase):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "input"
    source.mkdir()
    original = source / "case"
    original.write_bytes(b"original")
    output = tmp_path / "out"
    script = """
import os, sys, core_v2, engine
from pathlib import Path
from test_integrity_safeguards import run
name = dict(inventory="build_inventory", hashing="write_forensic_manifest",
            compression="create_archive", verification="verify_archive_member_hashes")[sys.argv[3]]
setattr(engine if name in ("build_inventory", "create_archive") else core_v2, name, lambda *args, **kwargs: os._exit(78))
run(Path(sys.argv[1]), Path(sys.argv[2]), delete_source=True)
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    result = subprocess.run([sys.executable, "-c", script, str(source), str(output), phase], env=env, timeout=60)
    assert result.returncode == 78
    point, = pending()
    run = point["run"]
    assert point["phase"] == phase
    if phase in ("inventory", "hashing"):
        assert not point["binding"]
        with pytest.raises(ValueError, match="No completed"):
            restart(run, tmp_path / "denied", callbacks())
    else:
        assert point["binding"]
        original.write_bytes(b"modified")
        failed = restart(run, tmp_path / "denied", callbacks())
        assert failed["status"] == "failed"
        assert not list((tmp_path / "denied").glob("*.zip"))
        original.write_bytes(b"original")
    report = restart(run, tmp_path / "fresh", callbacks(), accept_unbound=True)
    assert report["status"] == "success" and report["content"] == "PASS"
    assert original.read_bytes() == b"original" and pending() == [point]
    assert HistoryStore().get(report["new_run"])["source_path"] == str(original)
