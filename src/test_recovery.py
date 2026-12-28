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


def test_exit_after_commit(tmp_path, monkeypatch):
    from recovery import reconcile
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    source = tmp_path / "source"
    source.mkdir()
    item = source / "demo"
    item.write_bytes(b"synthetic evidence")
    script = """
import os, sys, recovery
from pathlib import Path
from test_integrity_safeguards import run
save = recovery.committed
def interrupt(*args):
    save(*args)
    os._exit(79)
recovery.committed = interrupt
run(Path(sys.argv[1]), Path(sys.argv[2]), delete_source=True)
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    result = subprocess.run([sys.executable, "-c", script, str(source), str(tmp_path / "out")], env=env, timeout=60)
    assert result.returncode == 79
    point, = pending()
    run = point["run"]
    assert point["phase"] == "committed"
    db = HistoryStore()
    archive = Path(db.get(run)["archive_path"])
    original = archive.read_bytes()
    archive.write_bytes(b"damage")
    assert reconcile(run)["status"] == "failed"
    assert pending() == [point]
    archive.write_bytes(original)
    assert reconcile(run)["status"] == "pass"
    assert not pending() and db.get(run)["status"] == "warning"
    assert item.read_bytes() == b"synthetic evidence"
    with pytest.raises(ValueError):
        reconcile(run)


def test_dashboard_restart(tmp_path, monkeypatch):
    import time
    import tkinter as tk
    from tkinter import ttk
    import recovery_dialog
    from gui import ForensicPackApp
    from test_hardening_core import config_for
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "data"))
    source = tmp_path / "input"
    source.mkdir()
    item = source / "sample"
    item.write_bytes(b"original")
    out = tmp_path / "original-output"
    store = HistoryStore()
    store.begin("interrupted", tmp_path, item, out / "sample.zip", config_for(source, out))
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        app.update()
        win = recovery_dialog.open_recovery(app.workspace)
        app.update()
        frame = win.winfo_children()[0]
        button = next(w for w in frame.winfo_children() if isinstance(w, ttk.Button))
        assert button.cget("text") == "Fresh inventory"
        monkeypatch.setattr(recovery_dialog.messagebox, "askyesno", lambda *a, **kw: False)
        button.invoke()
        assert not list(tmp_path.glob("recovered-*"))
        monkeypatch.setattr(recovery_dialog.messagebox, "askyesno", lambda *a, **kw: True)
        monkeypatch.setattr(recovery_dialog.filedialog, "askdirectory", lambda **kw: str(tmp_path))
        button.invoke()
        until = time.monotonic() + 15
        while button.cget("text") != "Close" and time.monotonic() < until:
            app.update()
            time.sleep(.02)
        assert button.cget("text") == "Close"
        assert len(list(tmp_path.glob("recovered-*/*.zip"))) == 1
        assert item.read_bytes() == b"original"
    finally:
        app.destroy()
