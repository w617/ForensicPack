"""Native dialog tests with synthetic invitations and no live network traffic."""
import threading
import time
import tkinter as tk

import pytest

import direct_transfer as direct
from gui_components.direct_window import DirectWindow, _Exchange
from gui_components.transfers_window import TransferSession, TransfersWindow

RUN = "d" * 32
TOKEN = "FP1:192.168.2.10:45922:" + "A" * 86
IP = "192.168.2.30"
OFFER = {"case": "Training", "run": RUN, "files": [{"size": 1024}, {"size": 4096}]}
RECEIPT = dict(id="f" * 32, run=RUN, case="Training", peer=IP, direction="receive", path="private-folder",
               bytes=5120, utc="2027-01-01T08:00:00Z", manifest_sha256="b" * 64)


@pytest.fixture
def desktop(monkeypatch):
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    app.report_callback_exception = lambda *err: errors.append(err)
    app.update()
    monkeypatch.setattr(direct, "addresses", lambda: [IP, "127.0.0.1"])
    monkeypatch.setattr(direct, "recent", lambda: [])
    try:
        yield app
    finally:
        app.destroy()
        assert not errors


def wait(app, condition):
    limit = time.monotonic() + 4
    while time.monotonic() < limit:
        app.update()
        if condition():
            return
        time.sleep(.01)
    pytest.fail("Direct transfer dialog timed out")


def test_direct_without_server_or_package(desktop, monkeypatch):
    def unavailable():
        raise ValueError("Missing rclone")

    monkeypatch.setattr("gui_components.transfers_window.rclone_executable", unavailable)
    form = TransfersWindow(desktop, desktop)
    desktop.update()
    assert not form.available and form.direct.instate(["!disabled"])
    win = form.open_direct()
    wait(desktop, lambda: win.address.get() == IP)
    assert win.mode == "Receive" and win.action.instate(["disabled"])
    win.tabs["Send"].invoke()
    desktop.update()
    assert not win.action.winfo_ismapped()
    win.tabs["Receipts"].invoke()
    wait(desktop, lambda: "No direct transfers" in win.status.cget("text"))
    win.close()
    assert not desktop.transfer_session.running


def test_direct_send_confirm_target_and_receipt(desktop, monkeypatch):
    calls, prompts = [], []

    def send(run, invitation, *, progress, cancel):
        calls.append((run, invitation, threading.current_thread()))
        progress("Sending", 1024, 5120)
        return dict(RECEIPT, direction="send", path="")

    def confirm(title, body, **options):
        assert options["default"] == "no"
        assert "192.168.2.10:45922" in body and "Training" in body and RUN in body and TOKEN not in body
        prompts.append(body)
        return len(prompts) == 2

    monkeypatch.setattr(direct, "send", send)
    monkeypatch.setattr("tkinter.messagebox.askyesno", confirm)
    win = DirectWindow(desktop, TransferSession(), RUN, "Training")
    win.secret.set("invalid")
    win.action.invoke()
    assert not prompts and not calls and "valid invitation" in win.status.cget("text")
    win.secret.set(TOKEN)
    win.action.invoke()
    assert not calls
    win.action.invoke()
    assert not win.secret.get()
    wait(desktop, lambda: win.mode == "Receipts" and win.table.selection())
    assert len(calls) == 1 and calls[0][:2] == (RUN, TOKEN) and calls[0][2] is not threading.main_thread()
    assert TOKEN not in win.session.status
    assert RECEIPT["manifest_sha256"] in win.detail.get("1.0", "end")


@pytest.mark.parametrize("accept", [True, False])
def test_direct_receive_requires_review(desktop, monkeypatch, tmp_path, accept):
    ready_seen = threading.Event()
    approved = []
    copied = []

    def receive(ip, folder, *, ready, approve, progress, cancel):
        assert ip == IP and str(folder) == str(tmp_path)
        ready(TOKEN)
        assert ready_seen.wait(3)
        approved.append(approve(IP, OFFER))
        if not approved[0]:
            raise ValueError("Declined")
        return RECEIPT

    monkeypatch.setattr(direct, "receive", receive)
    win = DirectWindow(desktop, TransferSession())
    monkeypatch.setattr(win, "clipboard_clear", lambda: None)
    monkeypatch.setattr(win, "clipboard_append", copied.append)
    win.folder.set(str(tmp_path))
    wait(desktop, lambda: win.address.get() == IP)
    win.action.invoke()
    wait(desktop, lambda: win.copy.winfo_viewable())
    try:
        win.copy.invoke()
        assert copied == [TOKEN]
        win.reveal.invoke()
        assert win.visible.cget("text") == TOKEN
        win.reveal.invoke()
        assert not win.visible.cget("text")
    finally:
        ready_seen.set()
    wait(desktop, lambda: win.action.cget("text") == "Accept package")
    assert RUN in win.review_run.cget("text")
    assert not approved and IP in win.hint.cget("text") and "2 files" in win.hint.cget("text")
    assert "5.0 KiB" in win.hint.cget("text") and "Training" in win.offer.cget("text")
    assert win.tabs["Send"].instate(["disabled"]) and win.invitation is None
    (win.action if accept else win.dismiss).invoke()
    wait(desktop, lambda: not win.exchange)
    assert approved == [accept]
    assert win.session.failed != accept
    if accept:
        wait(desktop, lambda: win.table.selection())
        assert RECEIPT["path"] in win.detail.get("1.0", "end")
    else:
        assert "Declined" in win.status.cget("text")


def test_close_while_waiting_declines(desktop, monkeypatch, tmp_path):
    decisions = []

    def receive(ip, folder, *, approve, **kwargs):
        decisions.append(approve(IP, OFFER))
        raise InterruptedError("Cancelled")

    monkeypatch.setattr(direct, "receive", receive)
    win = DirectWindow(desktop, TransferSession())
    win.folder.set(str(tmp_path))
    wait(desktop, lambda: win.address.get() == IP)
    win.action.invoke()
    wait(desktop, lambda: win.action.cget("text") == "Accept package")
    win.close()
    wait(desktop, lambda: not win.winfo_exists())
    assert decisions == [False] and not win.session.running


def test_approval_expiry_fails_closed(monkeypatch):
    attempt = _Exchange()
    attempt.decision.put(True)
    times = iter([0, 1, 121])
    monkeypatch.setattr("gui_components.direct_window.time.monotonic", lambda: next(times))
    assert not attempt.approve(IP, OFFER)


def test_consumed_invite_hidden_while_sender_checks_package(desktop, monkeypatch, tmp_path):
    consumed = threading.Event()

    def receive(ip, folder, *, ready, progress, cancel, **kwargs):
        ready(TOKEN)
        assert consumed.wait(3)
        progress("Sender checking package", 0, 0)
        assert cancel.wait(3)
        raise InterruptedError("Cancelled")

    monkeypatch.setattr(direct, "receive", receive)
    win = DirectWindow(desktop, TransferSession())
    win.folder.set(str(tmp_path))
    wait(desktop, lambda: win.address.get() == IP)
    win.action.invoke()
    wait(desktop, win.copy.winfo_viewable)
    win.reveal.invoke()
    consumed.set()
    wait(desktop, lambda: "Sender checking" in win.status.cget("text"))
    assert not win.copy.winfo_viewable() and not win.visible.cget("text") and win.invitation is None
    win.dismiss.invoke()
    wait(desktop, lambda: not win.exchange)
    assert win.action.instate(["!disabled"])
