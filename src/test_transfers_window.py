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


def check_record(**changes):
    record = dict(name="Lab", backend="ftps", tls_mode="explicit", host="archive.example.test",
                  port=21, destination="training/incoming", remote="Lab:training/incoming",
                  fingerprint="a" * 64, bandwidth=0, retries=2, detail="Test data verified and removed.",
                  started_utc="2026-12-31T12:00:00.000+00:00", finished_utc="2026-12-31T12:00:05.000+00:00",
                  status="verified", current=True, verified=True, cleanup="removed",
                  object="Lab:training/incoming/example.bin", sha256="b" * 64, restored_sha256="b" * 64)
    record.update(changes)
    return record


def test_address_handles_unfinished_ftp_and_ignores_inactive_s3_host():
    from gui_components.transfers_window import connection_address
    assert connection_address(dict(backend="ftp", host="", port=21)) == "Host required"
    profile = dict(backend="s3", region="us-east-1", host="inactive", port=21)
    assert connection_address(profile) == "us-east-1"
    assert connection_address(dict(profile, endpoint="https://storage.example.test")) == "https://storage.example.test"


def test_destination_summary_keeps_cleanup_distinct():
    from gui_components.transfers_window import destination_summary
    from gui_components.themes import theme
    text, color = destination_summary(check_record())
    assert "SHA-256 matched" in text and "removed" in text and "12:00:05 UTC" in text
    assert color == theme.GREEN
    text, color = destination_summary(check_record(current=False))
    assert "Stale" in text and "matched" not in text and color == theme.YELLOW
    text, color = destination_summary(check_record(status="review", cleanup="review"))
    assert "matched" in text and "remaining" in text and color == theme.YELLOW
    text, color = destination_summary(check_record(status="incomplete", finished_utc=None, cleanup="review"))
    assert "Incomplete" in text and "12:00:00 UTC" in text
    text, color = destination_summary(check_record(verified=False, status="review", cleanup="not_needed"))
    assert "not verified" in text and "no cleanup needed" in text and color == theme.RED


@pytest.mark.parametrize("backend", ["ftp", "ftps", "sftp", "s3"])
def test_destination_confirmation_is_explicit_and_has_no_evidence_parameter(backend, monkeypatch):
    import destination_check
    called, prompts = [], []
    profile = check_record(backend=backend)
    profile.pop("object")
    address = "archive.example.test:21"
    if backend == "s3":
        address = "https://storage.example.test"
        profile.update(host=None, endpoint=address, region="us-east-1")

    def confirm(title, text, **kw):
        assert kw["default"] == "no" and title == "Test destination"
        assert profile["name"] in text and address in text and profile["destination"] in text
        assert "No evidence" in text and "16 KiB" in text and "SHA-256" in text and "remove" in text
        assert ("without encryption" in text) == (backend == "ftp")
        prompts.append(title)
        return len(prompts) > 1

    def run(name, pin, *, allow_plaintext, progress):
        called.append((name, pin, allow_plaintext))
        assert callable(progress)
        return check_record()

    monkeypatch.setattr("tkinter.messagebox.askyesno", confirm)
    monkeypatch.setattr(destination_check, "test_destination", run)
    session = TransferSession()
    form = SimpleNamespace(app=None, connection=lambda: profile, session=session, available=True,
                           enable=lambda: None, view_check=SimpleNamespace(configure=lambda **kw: None),
                           check_summary=SimpleNamespace(configure=lambda **kw: None))
    TransfersWindow.check_destination(form)
    assert not called and session.version == 0 and not session.running
    TransfersWindow.check_destination(form)
    limit = time.monotonic() + 3
    while session.running and time.monotonic() < limit:
        time.sleep(.01)
    assert not session.failed and session.version == 1
    assert called == [("Lab", profile["fingerprint"], backend == "ftp")]


def test_destination_results_are_bound_to_selected_profile(tmp_path, monkeypatch):
    import threading
    import destination_check
    from gui_components.transfers_window import show_destination_result
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    unlock, loading, testing, finish = (threading.Event() for _ in range(4))
    first = check_record()
    other = check_record(name="Other", remote="Other:training/recovery", fingerprint="c" * 64,
                         object="Other:training/recovery/leftover.bin", status="review", cleanup="review",
                         detail="Unable to remove the test object.")
    errors, transfers = [], []
    app.report_callback_exception = lambda *exc: errors.append(exc)

    def get_latest(name, expected):
        if name == "Lab":
            loading.set()
            unlock.wait(5)
            return first
        return other

    def run(name, expected, **kwargs):
        transfers.append(name)
        testing.set()
        finish.wait(5)
        return other

    def wait(condition):
        limit = time.monotonic() + 4
        while time.monotonic() < limit:
            app.update()
            if condition():
                break
            time.sleep(.01)
        assert not errors and condition()

    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    monkeypatch.setattr("gui_components.transfers_window.list_profiles", lambda: [first, other])
    monkeypatch.setattr("gui_components.transfers_window.rclone_executable", lambda: "synthetic")
    monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *a, **kw: True)
    monkeypatch.setattr(destination_check, "latest_check", get_latest)
    monkeypatch.setattr(destination_check, "test_destination", run)
    try:
        app.geometry("780x540")
        form = TransfersWindow(app, app)
        wait(loading.is_set)
        assert form.destination.winfo_viewable() and form.destination.instate(["!disabled"])
        form.name.set("Other")
        form.selected()
        wait(lambda: form.last_check is other)
        unlock.set()
        assert not transfers and form.view_check.instate(["!disabled"])
        assert "remaining" in form.check_summary.cget("text")
        dialog = show_destination_result(app, form.last_check)
        panel, = dialog.winfo_children()
        body = next(child for frame in panel.winfo_children() for child in frame.winfo_children()
                    if isinstance(child, tk.Text))
        assert str(body.cget("state")) == "disabled"
        assert other["object"] in body.get("1.0", "end") and first["object"] not in body.get("1.0", "end")
        dialog.destroy()
        form.destination.invoke()
        wait(testing.is_set)
        assert form.test.instate(["disabled"]) and form.destination.instate(["disabled"])
        assert form.selector.instate(["disabled"]) and form.view_check.instate(["disabled"])
        form.destroy()
        finish.set()
        wait(lambda: app.transfer_session.version == 1)
        assert app.transfer_session.failed and transfers == ["Other"]
        form = TransfersWindow(app, app)
        wait(lambda: form.last_check is other)
        assert "remaining" in form.check_summary.cget("text")
    finally:
        unlock.set()
        finish.set()
        app.destroy()
