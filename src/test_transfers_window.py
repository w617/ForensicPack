import time
import tkinter as tk

import pytest

from gui_components.transfers_window import TransferSession, TransfersWindow, edit_connection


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
