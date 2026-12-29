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
