import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

import pytest

from gui_components.transfers_window import TransferSession, TransfersWindow, edit_connection


def test_password_editor_masked_and_failure_redacted(monkeypatch, tmp_path):
    import transfer_profiles
    from gui_components.transfers_window import create_password_file

    output = tmp_path / "credential.pass"
    field = tk.StringVar(master=tk.Tcl())
    secret = "synthetic-secret"
    messages = []

    def prompt(*a, **kw):
        assert kw["show"] == "*"
        return secret

    def write(path, value):
        assert path == output and value == secret
        raise ValueError(secret)

    monkeypatch.setattr("tkinter.filedialog.asksaveasfilename", lambda **kw: str(output))
    monkeypatch.setattr("tkinter.simpledialog.askstring", prompt)
    monkeypatch.setattr("tkinter.messagebox.showerror", lambda *a, **kw: messages.append(a))
    monkeypatch.setattr(transfer_profiles, "write_ftp_password", write)
    create_password_file(None, field)
    assert not field.get() and messages and secret not in str(messages)
    monkeypatch.setattr(transfer_profiles, "write_ftp_password", lambda path, value: None)
    create_password_file(None, field)
    assert field.get() == str(output)


def test_cancel_insecure_probe_and_send(monkeypatch):
    profile = dict(name="Local", host="localhost", port=2121, backend="ftp", destination="lab")
    prompts = []

    def reject(title, text, **kw):
        assert "without encryption" in text and "localhost:2121" in text
        assert kw["default"] == "no"
        prompts.append(title)
        return False

    monkeypatch.setattr("tkinter.messagebox.askyesno", reject)
    form = SimpleNamespace(app=None, connection=lambda: profile,
                           packages=SimpleNamespace(selection=lambda: ["run"]),
                           store=SimpleNamespace(get=lambda run: dict(case_name="demo", case_id="example")))
    TransfersWindow.probe(form)
    TransfersWindow.run(form, "send")
    assert len(prompts) == 2


def test_ftp_configuration_editor(monkeypatch):
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    saved = []

    def save(**kw):
        saved.append(kw)
        return kw

    monkeypatch.setattr("gui_components.transfers_window.save_profile", save)
    monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **kw: False)
    try:
        app.update()
        editor = edit_connection(app, None, lambda name: None)
        app.update()
        frame, = editor.winfo_children()
        controls = frame.winfo_children()
        protocol, mode = [w for w in controls if isinstance(w, ttk.Combobox)]
        port = frame.grid_slaves(row=5, column=1)[0]
        credential = frame.grid_slaves(row=11, column=1)[0]
        button = next(w for row in controls for w in row.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Save connection")
        assert protocol.get() == "sftp" and port.get() == "22" and not mode.winfo_ismapped()
        protocol.set("ftps")
        app.update()
        assert mode.winfo_ismapped() and mode.get() == "explicit" and port.get() == "21"
        mode.set("implicit")
        assert port.get() == "990"
        credential.insert(0, "sample.pass")
        protocol.set("ftp")
        app.update()
        assert not mode.winfo_ismapped() and port.get() == "21" and not credential.get()
        button.invoke()
        assert not saved
        monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **kw: True)
        button.invoke()
        assert saved[0]["allow_plaintext"] is True and "tls_mode" not in saved[0]
        assert saved[0]["backend"] == "ftp" and saved[0]["port"] == 21
        # Existing FTPS profiles can point to a custom port. Opening an editor must preserve it.
        profile = dict(name="Secure", backend="ftps", tls_mode="implicit", port=1990, credential="secure.pass")
        editor = edit_connection(app, profile, lambda name: None)
        app.update()
        frame, = editor.winfo_children()
        button = next(w for row in frame.winfo_children() for w in row.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Save connection")
        button.invoke()
        assert all(saved[1][key] == value for key, value in profile.items())
        assert "allow_plaintext" not in saved[1] and "known_hosts" not in saved[1]
    finally:
        app.destroy()


def test_transfer_worker_error():
    session = TransferSession()

    def fail(progress):
        progress("Uploading", 15, 50)
        raise ValueError("Readback failed")

    session.start("Send", fail)
    deadline = time.monotonic() + 5
    while session.running and time.monotonic() < deadline:
        time.sleep(.01)
    assert session.failed and "Readback failed" in session.status and session.version == 1


def test_transfer_workspace():
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    app.report_callback_exception = lambda *err: errors.append(err)
    try:
        app.geometry("780x540")
        form = TransfersWindow(app, app)
        app.update()
        assert form.test.instate(["disabled"])
        assert form.send.instate(["disabled"])
        assert form.add.winfo_viewable() and form.history.winfo_viewable() and form.packages.winfo_viewable()
        editor = edit_connection(app, None, form.refresh)
        app.update()
        assert editor.winfo_viewable()
        editor.destroy()
        form.destroy()
        assert not errors
    finally:
        app.destroy()
