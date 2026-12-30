"""Fault-injection matrix: abrupt process exit at each recovery boundary."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from history import HistoryStore
from recovery import pending, reconcile, restart
from test_hardening_core import callbacks


SCRIPT = r'''
import os, sys
import core_v2, engine, forensic_inventory, recovery
from pathlib import Path
from test_integrity_safeguards import run

boundary = sys.argv[3]

def after(module, name, code=78):
    original = getattr(module, name)
    def wrapper(*args, **kwargs):
        value = original(*args, **kwargs)
        os._exit(code)
    setattr(module, name, wrapper)

def before(module, name, code=78):
    def wrapper(*args, **kwargs):
        os._exit(code)
    setattr(module, name, wrapper)

if boundary == "mid-hashing":
    original = forensic_inventory.hash_file
    state = {"calls": 0}
    def wrapper(*args, **kwargs):
        value = original(*args, **kwargs)
        state["calls"] += 1
        if state["calls"] == 1:
            os._exit(78)
        return value
    forensic_inventory.hash_file = wrapper
elif boundary == "compression":
    before(engine, "create_archive")
elif boundary == "verification":
    before(core_v2, "verify_archive_member_hashes")
elif boundary == "publication":
    before(core_v2, "publish_new")
elif boundary == "metadata":
    before(core_v2, "write_package_sidecars")
elif boundary == "committed":
    after(recovery, "committed", 79)
else:
    raise SystemExit(2)
run(Path(sys.argv[1]), Path(sys.argv[2]), delete_source=True)
'''


def crash(tmp_path, monkeypatch, boundary):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "input"
    source.mkdir()
    original = source / "case"
    original.write_bytes(b"original")
    output = tmp_path / "out"
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    result = subprocess.run([sys.executable, "-c", SCRIPT, str(source), str(output), boundary],
                            env=env, timeout=90)
    return result.returncode, source, original, output


@pytest.mark.parametrize("boundary,phase,code", [
    ("mid-hashing", "hashing", 78),
    ("compression", "compression", 78),
    ("verification", "verification", 78),
    ("publication", "publication", 78),
    ("metadata", "metadata", 78),
    ("committed", "committed", 79),
])
def test_crash_boundaries(tmp_path, monkeypatch, boundary, phase, code):
    returncode, source, original, output = crash(tmp_path, monkeypatch, boundary)
    assert returncode == code
    point, = pending()
    run = point["run"]
    assert point["phase"] == phase
    if phase == "hashing":
        assert not point["binding"]
    elif phase in ("compression", "verification"):
        assert point["binding"]
    if phase in ("publication", "metadata"):
        with pytest.raises(ValueError, match="pre-publication"):
            restart(run, tmp_path / "denied", callbacks(), accept_unbound=True)
        with pytest.raises(ValueError, match="interrupted committed"):
            reconcile(run)
        assert pending() == [point]
        return
    if phase == "committed":
        assert reconcile(run)["status"] == "pass"
        assert not pending() and original.read_bytes() == b"original"
        return
    report = restart(run, tmp_path / "fresh", callbacks(), accept_unbound=True)
    assert report["status"] == "success" and report["content"] == "PASS"
    assert original.read_bytes() == b"original" and pending() == [point]
    assert HistoryStore().get(report["new_run"])["source_path"] == str(original)