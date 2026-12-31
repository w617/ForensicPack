"""Dedicated workflow argument builders and dialogs."""
from pathlib import Path

import pytest

from cli import build_parser
from gui_components.workflows import (build_chunk_recover_args, build_lab_snapshot_args, build_scrub_args,
                                      build_tiering_args, build_verify_delivery_args)


def parsed(args):
    return build_parser().parse_args(args)


def test_verify_delivery_args():
    base = dict(manifest="m.json", archive_dir="out", manifest_sha256="a" * 64,
                trusted_public_key="", signature="", ask_password=False)
    args = build_verify_delivery_args(base)
    assert parsed(args).manifest_sha256 == "a" * 64
    with pytest.raises(ValueError):
        build_verify_delivery_args({**base, "manifest_sha256": ""})
    with pytest.raises(ValueError):
        build_verify_delivery_args({**base, "manifest_sha256": "", "trusted_public_key": "k.pem"})
    signed = build_verify_delivery_args({**base, "manifest_sha256": "", "trusted_public_key": "k.pem",
                                         "signature": "s.sig", "ask_password": True})
    assert "--ask-password" in signed and parsed(signed).trusted_public_key == Path("k.pem")


def test_chunk_recover_args():
    base = dict(input="index.json", index_sha256="b" * 64, output="new", chunks="objects", config="",
                remote="", manifest="", trusted_public_key="", signature="", ask_password=False)
    assert parsed(build_chunk_recover_args(base)).chunks == Path("objects")
    remote = build_chunk_recover_args({**base, "chunks": "", "config": "rclone.conf", "remote": "sftp:case"})
    assert parsed(remote).remote == "sftp:case"
    with pytest.raises(ValueError):
        build_chunk_recover_args({**base, "chunks": "", "config": "", "remote": ""})
    with pytest.raises(ValueError):
        build_chunk_recover_args({**base, "ask_password": True})
    ok = build_chunk_recover_args({**base, "manifest": "m.json", "ask_password": True})
    assert parsed(ok).ask_password


def test_lab_snapshot_and_scrub_args():
    snapshot = build_lab_snapshot_args(dict(output="snap.json", admin_key="a.key", admin_public="a.pem",
                                            expected_head="head", include_reports=True))
    assert parsed(snapshot).include_reports
    scrub = build_scrub_args(dict(runs="r1\n\nr2\n"))
    assert parsed(scrub).run == ["r1", "r2"]
    with pytest.raises(ValueError):
        build_scrub_args(dict(runs="  \n"))


def test_tiering_args():
    values = dict(name="tiers", case_id="DEMO", hot="D:/hot|HOT", warm="D:/warm|WARM", cold="D:/cold|COLD",
                  warm_after="1", cold_after="30")
    args = build_tiering_args(values)
    assert args[:3] == ["schedule", "tiering", "--name"]
    assert parsed(args).warm_after == 1 and parsed(args).cold_after == 30
    with pytest.raises(ValueError):
        build_tiering_args({**values, "warm": "D:/warm"})
    with pytest.raises(ValueError):
        build_tiering_args({**values, "cold_after": "x"})


def test_workflow_dialogs_open():
    import tkinter as tk
    from gui_components import workflows
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        for opener in (workflows.verify_delivery, workflows.chunk_recover, workflows.lab_snapshot,
                       workflows.tiering, workflows.scrub):
            win = opener(root)
            root.update()
            assert win.winfo_exists()
            win.destroy()
    finally:
        root.destroy()

def test_verification_scope_and_trust_options():
    from gui_components.workflows import confirmation
    base = dict(input="index", index_sha256="b"*64, output="new", chunks="objects")
    assert "volume hashes only" in confirmation(build_chunk_recover_args(base))
    signed = dict(manifest="manifest", trusted_public_key="key", signature="sig",
                  signer_chain="cert", trust_roots="roots", crls="revocations", ask_password=True)
    for build, fields in ((build_chunk_recover_args, base),
                          (build_verify_delivery_args, dict(archive_dir="delivery", manifest_sha256=""))):
        argv = build({**fields, **signed})
        options = parsed(argv)
        assert options.signer_chain == Path("cert") and options.trust_roots == Path("roots")
        assert options.crls == Path("revocations") and options.ask_password
        assert "offline revocation lists" in confirmation(argv)
        for key in ("manifest", "signature", "trusted_public_key", "signer_chain", "trust_roots"):
            with pytest.raises(ValueError):
                build({**fields, **signed, key: ""})
    for invalid in (dict(index_sha256="invalid"), dict(config="a"), dict(remote="a:b"),
                    dict(config="a", remote="a:b"), dict(manifest="m", crls="list")):
        with pytest.raises(ValueError):
            build_chunk_recover_args({**base, **invalid})


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    import tkinter as tk
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    errors = []
    root.report_callback_exception = lambda *exc: errors.append(exc)
    try:
        yield root
        assert not errors
    finally:
        root.destroy()


def _form(window):
    from tkinter import ttk
    window.update()
    panel, = window.winfo_children()
    form, bar = panel.winfo_children()[2:4]
    submit, = [w for w in bar.winfo_children() if isinstance(w, ttk.Button)]
    return form, submit


def test_shortcuts_and_output_pickers(desktop, tmp_path, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    from operations import operations
    captured = []
    monkeypatch.setattr("operations.run_isolated", lambda win, args, *rest: captured.append(parsed(args)))
    monkeypatch.setattr("gui_components.workflows.filedialog.askdirectory", lambda **kw: str(tmp_path))
    monkeypatch.setattr("gui_components.workflows.filedialog.asksaveasfilename", lambda **kw: str(tmp_path / "new.json"))
    recovery = operations(desktop, "chunk-recover", preset=dict(input="idx", index_sha256="0"*64,
                          config="remote.conf", remote="bucket:prefix", manifest="manifest", ask_password=True))
    form, submit = _form(recovery)
    next(w for w in form.winfo_children() if isinstance(w, ttk.Button) and w.cget("text") == "Parent…").invoke()
    submit.invoke()
    assert captured[-1].output == tmp_path / "Recovered" and captured[-1].config == Path("remote.conf")
    assert captured[-1].remote == "bucket:prefix" and captured[-1].ask_password
    for include in (False, True):
        data = dict(admin_key="a.key", admin_public="a.pem", expected_head="a"*64)
        if include:
            data["include_reports"] = True
        form, submit = _form(operations(desktop, "lab-snapshot", preset=data))
        next(w for w in form.winfo_children() if isinstance(w, ttk.Button) and w.cget("text") == "Save as…").invoke()
        submit.invoke()
        assert captured[-1].include_reports is include and captured[-1].output == tmp_path / "new.json"
    form, submit = _form(operations(desktop, "scrub", preset={"run": "first"}))
    next(w for w in form.winfo_children() if isinstance(w, tk.Text)).insert("end", "\nsecond")
    submit.invoke()
    assert captured[-1].run == ["first", "second"]


def test_dedicated_navigation_and_timing(desktop, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    from operations import operations
    captured = []
    monkeypatch.setattr("operations.run_isolated", lambda win, args, *rest: captured.append(parsed(args)))
    preset = dict(action="tiering", name="manual", case_id="CASE", hot="here|A", warm="there|B",
                  cold="other|C", warm_after="2", cold_after="60", every="1200")
    selector = operations(desktop, "schedule", first_run="2030-01-01 13:45", preset=preset)
    _, open_form = _form(selector)
    assert open_form.cget("text") == "Open tiering form"
    open_form.invoke()
    open_form.invoke()
    dialog, = [w for w in desktop.winfo_children() if isinstance(w, tk.Toplevel) and w is not selector]
    _, submit = _form(dialog)
    submit.invoke()
    task, = captured
    assert task.every == 1200 and task.at_utc == "2030-01-01 13:45" and task.case_id == "CASE"
    assert task.warm_after == 2 and task.cold_after == 60
    choice = next(w for w in selector.winfo_children()[0].winfo_children() if isinstance(w, ttk.Combobox))
    choice.set("verify-delivery")
    choice.event_generate("<<ComboboxSelected>>")
    desktop.update()
    assert open_form.cget("text") == "Open form"


def test_verify_worker_and_start_failure(desktop, tmp_path, monkeypatch):
    import hashlib
    import time
    import tkinter as tk
    from tkinter import ttk
    from operations import operations
    from test_integrity_safeguards import run
    source = tmp_path / "input"
    source.mkdir()
    (source / "original").write_text("synthetic")
    archive_dir = tmp_path / "delivery"
    package = run(source, archive_dir)
    manifest = Path(package.external_manifest_json)
    preset = dict(manifest=str(manifest), archive_dir=str(archive_dir),
                  manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest())
    dialog = operations(desktop, "verify-delivery", preset=preset)
    form, submit = _form(dialog)
    monkeypatch.setattr("operations.messagebox.askyesno", lambda *args, **kw: True)
    with monkeypatch.context() as patch:
        def failed(*args):
            raise OSError("synthetic")
        patch.setattr("operations.multiprocessing.get_context", failed)
        submit.invoke()
        assert not submit.instate(["disabled"])
        assert "Review required" in submit.master.winfo_children()[0].cget("text")
    submit.invoke()
    controls = [w for w in form.winfo_children() if not isinstance(w, ttk.Label)] + [submit]
    assert all(w.instate(["disabled"]) for w in controls)
    end = time.monotonic() + 25
    while submit.instate(["disabled"]) and time.monotonic() < end:
        desktop.update()
        time.sleep(.02)
    assert all(not w.instate(["disabled"]) for w in controls)
    panel = dialog.winfo_children()[0]
    output = next(w for w in panel.winfo_children()[-1].winfo_children() if isinstance(w, tk.Text))
    assert "content_verified" in output.get("1.0", "end")
