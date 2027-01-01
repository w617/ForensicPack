import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

import pytest

from gui_components.transfers_window import TransferSession, TransfersWindow, connection_options, edit_connection


def test_inactive_connection_values_are_ignored():
    fields = dict(name="Archive", backend="s3", destination="vault", credential="credentials",
                  tls_mode="implicit", host="old.example", port="bad", user="old", known_hosts="old_key",
                  aws_profile="backup", region="us-east-1", endpoint="https://old.example",
                  bandwidth="bad", retries="2")
    options = connection_options(fields, set())
    assert options == dict(name="Archive", backend="s3", destination="vault", credential="credentials",
                           aws_profile="backup", region="us-east-1", bandwidth=0, retries=2)
    assert connection_options(fields, {"endpoint"})["endpoint"] == fields["endpoint"]
    for backend, port in [("ftp", 21), ("ftps", 990), ("sftp", 22)]:
        values = connection_options(dict(fields, backend=backend), set())
        assert values["port"] == port
        assert not {"endpoint", "aws_profile", "region"}.intersection(values)
        assert ("tls_mode" in values) == (backend == "ftps")
        assert ("known_hosts" in values) == (backend == "sftp")
    fields.update(backend="ftps", bandwidth="50", port="1990")
    options = connection_options(fields, {"port", "bandwidth"})
    assert options["port"] == 1990 and options["bandwidth"] == 50
    for value in ("", "1.5", "0", "1048577"):
        with pytest.raises(ValueError, match="positive"):
            connection_options(dict(fields, bandwidth=value), {"bandwidth"})
    for value in ("", "ftp", "0", "65536"):
        with pytest.raises(ValueError, match="Custom port"):
            connection_options(dict(fields, port=value), {"port"})
    with pytest.raises(ValueError, match="HTTPS"):
        connection_options(dict(fields, backend="s3", endpoint=""), {"endpoint"})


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
        protocol, mode, retries = [w for w in controls if isinstance(w, ttk.Combobox)]
        assert retries.instate(["readonly"]) and retries.get() == "2"
        toggles = {w.cget("text"): w for w in controls if isinstance(w, ttk.Checkbutton)}
        port = frame.grid_slaves(row=5, column=1)[0]
        credential = frame.grid_slaves(row=11, column=1)[0]
        known = frame.grid_slaves(row=7, column=1)[0]
        bandwidth = frame.grid_slaves(row=12, column=1)[0]
        assert port.instate(["disabled"]) and credential.instate(["readonly"]) and known.instate(["readonly"])
        assert bandwidth.instate(["disabled"]) and bandwidth.get() == "Unlimited"
        toggles["Limit speed"].invoke()
        assert bandwidth.instate(["!disabled"]) and not bandwidth.get()
        bandwidth.insert(0, "10")
        toggles["Limit speed"].invoke()
        assert bandwidth.instate(["disabled"]) and bandwidth.get() == "Unlimited"
        monkeypatch.setattr("tkinter.filedialog.askopenfilename", lambda **kw: "sample.pass")
        frame.grid_slaves(row=11, column=2)[0].invoke()
        assert credential.get() == "sample.pass"
        button = next(w for row in controls for w in row.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget("text") == "Save connection")
        assert protocol.get() == "sftp" and port.get() == "22" and not mode.winfo_ismapped()
        protocol.set("s3")
        app.update()
        endpoint = frame.grid_slaves(row=9, column=1)[0]
        assert not port.winfo_ismapped() and not toggles["Custom port"].winfo_ismapped()
        assert endpoint.instate(["disabled"]) and not credential.get()
        toggles["Custom endpoint"].invoke()
        assert endpoint.instate(["!disabled"])
        endpoint.insert(0, "https://example.test")
        toggles["Custom endpoint"].invoke()
        assert not endpoint.get() and endpoint.instate(["disabled"])
        protocol.set("ftps")
        app.update()
        assert mode.winfo_ismapped() and mode.get() == "explicit" and port.get() == "21"
        mode.set("implicit")
        assert port.get() == "990"
        toggles["Custom port"].invoke()
        assert port.instate(["!disabled"])
        port.delete(0, "end")
        port.insert(0, "1990")
        toggles["Custom port"].invoke()
        assert port.instate(["disabled"]) and port.get() == "990"
        frame.grid_slaves(row=11, column=2)[0].invoke()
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
        assert frame.grid_slaves(row=0, column=1)[0].instate(["readonly"])
        assert frame.grid_slaves(row=5, column=1)[0].instate(["!disabled"])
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
        assert form.chunks.instate(["disabled"])
        assert form.add.winfo_viewable() and form.history.winfo_viewable() and form.packages.winfo_viewable()
        editor = edit_connection(app, None, form.refresh)
        app.update()
        assert editor.winfo_viewable()
        editor.destroy()
        form.destroy()
        assert not errors
    finally:
        app.destroy()
