import time
import tkinter as tk
from tkinter import ttk

import pytest

from operations import arguments, forms, operations


def test_pairs():
    watch = next(a for a in forms()["schedule"]._actions if a.dest == "watch")
    assert arguments("schedule", [(watch, "a b|c d")]) == ["schedule", "--watch", "a b", "c d"]
    with pytest.raises(ValueError):
        arguments("schedule", [(watch, "--help|test")])


def test_operations(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    monkeypatch.setattr("operations.messagebox.askyesno", lambda *args, **kw: True)
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        win = operations(root)
        panel, = win.winfo_children()
        selector, _, _, bar, _ = panel.winfo_children()
        root.update()
        for name in forms():
            selector.set(name)
            selector.event_generate("<<ComboboxSelected>>")
            root.update()
        selector.set("lab-list")
        selector.event_generate("<<ComboboxSelected>>")
        root.update()
        button = next(w for w in bar.winfo_children() if isinstance(w, ttk.Button))
        button.invoke()
        end = time.monotonic() + 20
        while button.instate(["disabled"]) and time.monotonic() < end:
            root.update()
            time.sleep(.02)
        assert "Command completed" in bar.winfo_children()[0].cget("text")
        selector.set("token-sign")
        selector.event_generate("<<ComboboxSelected>>")
        root.update()
        form = panel.winfo_children()[2]
        for child in form.winfo_children():
            if isinstance(child, ttk.Entry):
                child.insert(0, "synthetic")
        prompts = []

        def cancel(*args, **kwargs):
            prompts.append(kwargs.get("show"))
            return None

        monkeypatch.setattr("operations.simpledialog.askstring", cancel)
        button.invoke()
        assert prompts == ["*"]
        assert "Cancelled" in bar.winfo_children()[0].cget("text")
    finally:
        root.destroy()


def test_private_worker(monkeypatch):
    import multiprocessing
    from operations import secret_prompt, worker
    secret = "synthetic-credential"

    def verify(manifest, archive_dir, digest, password, **kwargs):
        assert password == secret
        return {"diagnostic": password}

    monkeypatch.setattr("case_workflow.verify_delivery", verify)
    args = ["verify-delivery", "--manifest", "input", "--archive-dir", "data", "--manifest-sha256", "0" * 64, "--ask-password"]
    assert secret_prompt(args) == "Archive password"
    assert not secret_prompt(args[:-1])
    assert secret_prompt(["token-sign"]) == "Token PIN"
    rx, tx = multiprocessing.Pipe(False)
    worker(args, tx, secret)
    code, report = rx.recv()
    rx.close()
    assert code == 0 and secret not in report and "[redacted]" in report
    assert secret not in args


def test_resume_shortcut(tmp_path, monkeypatch):
    import json
    from history import HistoryStore
    from storage_activity import monitor
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "history"))
    store = HistoryStore()
    record = {"operation": "send", "remote": "lab:bucket", "run": "demo", "id": "a" * 32}
    with store.connect() as db:
        db.execute("CREATE TABLE remote_attempts(attempt TEXT, updated TEXT, status TEXT, details TEXT)")
        db.execute("INSERT INTO remote_attempts VALUES('first','2026-01-01','review',?)", (json.dumps(record),))
        db.execute("CREATE TABLE upload_progress(id TEXT PRIMARY KEY, attempt TEXT)")
        db.execute("INSERT INTO upload_progress VALUES(?, 'first')", (record["id"],))
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        win = monitor(root)
        root.update()
        resume = next(w for frame in win.winfo_children() for w in frame.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Resume upload")
        assert resume.winfo_ismapped()
        resume.invoke()
        root.update()
        dialog = next(w for w in win.winfo_children() if isinstance(w, tk.Toplevel))
        panel, = dialog.winfo_children()
        selector, _, form, _, _ = panel.winfo_children()
        assert selector.get() == "remote-resume"
        assert [w.get() for w in form.winfo_children() if isinstance(w, ttk.Entry)] == [
            "demo", "", "lab:bucket", record["id"]]
        assert not next(w for w in form.winfo_children() if isinstance(w, ttk.Checkbutton)).instate(["selected"])
        with store.connect() as db:
            db.execute("UPDATE upload_progress SET attempt='second'")
        dialog.destroy()
        root.update()
        assert not resume.winfo_ismapped()
    finally:
        root.destroy()


def test_guided_recovery_fields():
    from storage_console import recovery_fields
    base = dict(input="index", index_sha256="0"*64, output="new", chunks="offline")
    assert recovery_fields(base) == base
    for bad in (dict(index_sha256="x"), dict(remote="sftp:case"), dict(ask_password=True),
                dict(manifest="manifest", signature="sig"), dict(config="cfg", remote="s3:prefix")):
        with pytest.raises(ValueError):
            recovery_fields({**base, **bad})


def test_health_and_wizard(tmp_path, monkeypatch):
    import json
    from cli import build_parser
    from history import HistoryStore
    from storage_console import capacity, snapshot, health, recovery_wizard
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    confirmations = []
    monkeypatch.setattr("operations.run_isolated", lambda *args: confirmations.append((args[1], args[-1])))
    store = HistoryStore()
    (tmp_path / ".forensicpack-media").write_text("LAB")
    placement = dict(media="LAB", tier="warm", run="example", path=str(tmp_path / "fp-copy"), status="verified")
    with store.connect() as db:
        db.execute("CREATE TABLE placements(run TEXT, checked TEXT, receipt TEXT)")
        db.execute("INSERT INTO placements VALUES('example','2026-01-01',?)", (json.dumps(placement),))
    counts, (record,) = snapshot(store)
    assert record["tier"] == "warm" and capacity(record)[0] <= 100
    with pytest.raises(ValueError):
        capacity({**record, "media": "WRONG"})
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")

    def widgets(parent):
        for child in parent.winfo_children():
            yield child
            yield from widgets(child)

    def click(window, label):
        next(w for w in widgets(window) if isinstance(w, ttk.Button) and w.cget("text") == label).invoke()
        root.update()

    try:
        panel = health(root)
        root.update()
        click(panel, "Verify replica")
        assert any(isinstance(w, tk.Text) and w.get("1.0", "end").strip() == "example" for w in widgets(panel))
        wizard = recovery_wizard(root)
        root.update()
        entries = [w for w in widgets(wizard) if isinstance(w, ttk.Entry)]
        for i, value in ((0, "index.json"), (1, "a"*64), (2, "objects"), (5, "manifest.json"),
                         (6, "signer.pem"), (7, "detached.sig"), (-1, str(tmp_path / "new"))):
            entries[i].insert(0, value)
        next(w for w in widgets(wizard) if isinstance(w, ttk.Checkbutton)).invoke()
        for label in ("Continue", "Back", "Continue", "Continue", "Review recovery"):
            click(wizard, label)
        assert not wizard.winfo_exists()
        assert any(isinstance(w, ttk.Entry) and w.get() == "index.json" for w in widgets(root))
        recovery = next(w for w in root.winfo_children() if isinstance(w, tk.Toplevel)
                        and any(isinstance(e, ttk.Entry) and e.get() == "index.json" for e in widgets(w)))
        recovery.geometry("900x678")
        root.update()
        panel, = recovery.winfo_children()
        assert panel.winfo_children()[-1].winfo_height() > 60
        form = panel.winfo_children()[2]
        assert 1 in {w.grid_info()["column"] for w in form.winfo_children() if isinstance(w, ttk.Entry)}
        click(recovery, "Review and run")
        (argv, review), = confirmations
        parsed = build_parser().parse_args(argv)
        assert parsed.index_sha256 == "a"*64 and parsed.ask_password is True
        assert parsed.chunks.name == "objects" and parsed.output == tmp_path / "new"
        assert parsed.manifest.name == "manifest.json" and parsed.trusted_public_key.name == "signer.pem"
        assert parsed.signature.name == "detached.sig" and "manifest signature" in review
    finally:
        root.destroy()
