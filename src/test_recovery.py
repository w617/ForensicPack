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


@pytest.fixture
def tk_cleanup():
    import gc
    yield
    gc.collect()  # Finalize Tk references on the main thread.


@pytest.mark.parametrize("encrypted", [False, True])
def test_dashboard_restart(tmp_path, monkeypatch, tk_cleanup, encrypted):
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
    config = config_for(source, out)
    extension = "zip"
    if encrypted:
        from archivers import find_7zip
        if not find_7zip():
            pytest.skip("7-Zip unavailable")
        config.archive_fmt = "7z"
        config.password = "prior-synthetic"
        extension = "7z"
    store.begin("interrupted", tmp_path, item, out / f"sample.{extension}", config)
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
        if encrypted:
            answers = iter(["replacement", "mismatch", "replacement", "replacement"])
            errors = []

            def ask(*args, **kwargs):
                assert kwargs["show"] == "*"
                return next(answers)

            monkeypatch.setattr(recovery_dialog.simpledialog, "askstring", ask)
            monkeypatch.setattr(recovery_dialog.messagebox, "showerror", lambda *a, **kw: errors.append(a))
            button.invoke()
            assert errors and not list(tmp_path.glob("recovered-*"))
        button.invoke()
        until = time.monotonic() + 15
        while button.cget("text") != "Close" and time.monotonic() < until:
            app.update()
            time.sleep(.02)
        assert button.cget("text") == "Close"
        packages = list(tmp_path.glob(f"recovered-*/*.{extension}"))
        assert len(packages) == 1
        if encrypted:
            from archivers import verify_archive
            from models import CancellationToken
            assert verify_archive(packages[0], "7z", callbacks(), job_id=0, token=CancellationToken(),
                                  password="replacement")
            assert not verify_archive(packages[0], "7z", callbacks(), job_id=0, token=CancellationToken(),
                                      password="prior-synthetic")
        assert item.read_bytes() == b"original"
    finally:
        app.destroy()


@pytest.mark.parametrize("phase", ["verification", "committed"])
def test_signed_encrypted_interruption(tmp_path, monkeypatch, phase):
    import archivers
    from recovery import reconcile
    from verification_center import reverify_run
    from recovery_protection import verify_signature
    from cryptography.hazmat.primitives import serialization as pem
    from cryptography.hazmat.primitives.asymmetric import ec
    if not archivers.find_7zip():
        pytest.skip("Requires native 7-Zip")
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    source = tmp_path / "source"
    source.mkdir()
    item = source / "case"
    item.write_bytes(b"synthetic")
    keys = []
    for i in range(2):
        key = ec.generate_private_key(ec.SECP256R1())
        private, public = tmp_path / f"signer-{i}.pem", tmp_path / f"public-{i}.pem"
        private.write_bytes(key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
        public.write_bytes(key.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
        keys.append((private, public))
    private, public = keys[0]
    script = """
import os, sys, core_v2, recovery
from pathlib import Path
from test_integrity_safeguards import run
save = recovery.committed
def interrupt(*args):
    save(*args)
    os._exit(82)
if sys.argv[4] == "verification":
    core_v2.verify_archive_member_hashes = lambda *a, **k: os._exit(82)
else:
    recovery.committed = interrupt
run(Path(sys.argv[1]), Path(sys.argv[2]), archive_fmt="7z", password="fake-initial",
    signing_key_path=Path(sys.argv[3]))
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    result = subprocess.run([sys.executable, "-c", script, str(source), str(tmp_path / "out"), str(private), phase],
                            env=env, timeout=60)
    assert result.returncode == 82
    point, = pending()
    assert point["phase"] == phase
    run = point["run"]
    db = HistoryStore()
    with db.connect() as conn:
        settings = conn.execute("SELECT settings FROM recovery_points WHERE run=?", (run,)).fetchone()[0]
    assert "fake-initial" not in settings and private.name not in settings
    if phase == "verification":
        dest = tmp_path / "restored"
        with pytest.raises(ValueError):
            restart(run, dest, callbacks(), signing_key=private, trusted=public)
        with pytest.raises(ValueError):
            restart(run, dest, callbacks(), password="changed", signing_key=keys[1][0], trusted=keys[1][1])
        assert not dest.exists()
        report = restart(run, dest, callbacks(), password="changed", signing_key=private, trusted=public)
        assert report["status"] == "success", report
        new = report["new_run"]
        assert reverify_run(new, password="changed")["status"] == "pass"
        assert reverify_run(new, password="fake-initial")["status"] == "failed"
        import json
        verify_signature(db.get(new)["manifest_path"], public, json.loads(settings)["protection"]["signer"])
    else:
        with pytest.raises(ValueError):
            reconcile(run, password="fake-initial", trusted=keys[1][1])
        assert reconcile(run, password="incorrect", trusted=public)["status"] == "failed"
        sig = Path(db.get(run)["manifest_path"] + ".sig")
        saved = sig.read_bytes()
        sig.write_bytes(b"invalid")
        with pytest.raises(ValueError):
            reconcile(run, password="fake-initial", trusted=public)
        sig.write_bytes(saved)
        assert reconcile(run, password="fake-initial", trusted=public)["status"] == "pass"
    assert item.read_bytes() == b"synthetic"


def test_no_echo_fallback(monkeypatch):
    import getpass
    import warnings
    from cli import prompt_secret

    def fallback(*args):
        warnings.warn("echo on", getpass.GetPassWarning)
        return "visible"

    monkeypatch.setattr(getpass, "getpass", fallback)
    with pytest.raises(ValueError, match="private terminal"):
        prompt_secret()
    answers = iter(["different", "values"])
    monkeypatch.setattr(getpass, "getpass", lambda *_: next(answers))
    with pytest.raises(ValueError, match="confirmation mismatch"):
        prompt_secret(confirm=True)


def test_recovery_binds_exact_signed_bytes(tmp_path):
    from recovery_protection import verify_signature
    manifest = tmp_path / "manifest"
    manifest.write_bytes(b"replacement")
    with pytest.raises(ValueError, match="retained digest"):
        verify_signature(manifest, None, None, "0" * 64)
