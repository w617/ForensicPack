"""Real localhost TLS with isolated synthetic records and disposable destinations."""
import base64
import hashlib
import json
import queue
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event

import pytest

import direct_link as wire
import direct_transfer as direct
from history import HistoryStore
from test_direct_package import make_run, quiet

LOCAL = "127.0.0.1"


@contextmanager
def receiver(dest, approve=lambda *_: True, progress=quiet):
    ready = queue.Queue()
    stop = Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(direct.receive, LOCAL, dest, ready=ready.put, approve=approve,
                           progress=progress, cancel=stop)
        try:
            yield ready.get(timeout=8), task, stop
        finally:
            stop.set()


@pytest.fixture
def trial(tmp_path):
    dest = tmp_path / "incoming"
    dest.mkdir()
    return make_run(tmp_path), dest


def test_verified_one_shot_delivery_and_receipts(trial, monkeypatch):
    run, dest = trial
    seen = []
    monkeypatch.setattr(direct, "BLOCK", 256)
    with receiver(dest, lambda peer, offer: peer == LOCAL and offer["run"] == run) as (invite, task, _):
        assert direct.endpoint(invite)[0] == LOCAL
        sent = direct.send(run, invite, progress=lambda *args: seen.append(args), cancel=Event())
        received = task.result(5)
        with pytest.raises(OSError):
            with wire.connect(invite, Event()):
                pytest.fail("Invitation used twice")
    path = Path(received["path"])
    assert list(dest.iterdir()) == [path]
    assert json.loads((path / "receipt.json").read_bytes()) == received
    assert sent["id"] == received["id"] and sent["offer_sha256"] == received["offer_sha256"]
    assert sent["manifest_sha256"] == HistoryStore().get(run)["manifest_sha256"].lower()
    assert sent["files"] == received["files"] and {x["direction"] for x in direct.recent()} == {"send", "receive"}
    assert invite.encode() not in HistoryStore().path.read_bytes()
    assert any(e[0] == "Sending package" and 0 < e[1] < e[2] for e in seen)
    for item in sent["files"]:
        assert hashlib.sha256((path / item["name"]).read_bytes()).hexdigest() == item["sha256"]


def test_rejected_pin_and_token_do_not_release_case_or_consume_invite(trial, monkeypatch):
    run, dest = trial
    sent = []
    original = wire.Link.write

    def watch(link, data):
        if not link.sock.server_side:
            sent.append(len(data))
        return original(link, data)

    monkeypatch.setattr(wire.Link, "write", watch)
    with receiver(dest) as (invite, task, _):
        head, text = invite.rsplit(":", 1)
        for index in (0, 32):
            raw = bytearray(base64.urlsafe_b64decode(text + "=="))
            raw[index] ^= 1
            invalid = head + ":" + base64.urlsafe_b64encode(raw).decode().rstrip("=")
            with pytest.raises((ValueError, OSError)):
                direct.send(run, invalid, progress=quiet, cancel=Event())
            assert sent == ([] if index == 0 else [32])
            assert not list(dest.iterdir())
        direct.send(run, invite, progress=quiet, cancel=Event())
        task.result(5)


@pytest.mark.parametrize("address", ["0.0.0.0", "8.8.8.8", "224.0.0.1", "localhost", "127.01.0.1", "::1"])
def test_reject_unsupported_destinations(address):
    with pytest.raises(ValueError):
        direct.endpoint(f"FP1:{address}:54010:" + "A" * 86)
    with pytest.raises(ValueError):
        with wire.listen(address, quiet, Event()):
            pytest.fail("Unexpected listener")


def test_expired_invitation_and_cancel(trial, monkeypatch):
    _, dest = trial
    with receiver(dest) as (_, task, stop):
        stop.set()
        with pytest.raises(InterruptedError):
            task.result(3)
    monkeypatch.setattr(wire, "LIFETIME", 0)
    with receiver(dest) as (_, task, stop):
        with pytest.raises(TimeoutError, match="expired"):
            task.result(3)
    assert direct.recent() == [] and not list(dest.iterdir())


def test_decline_before_staging(trial):
    run, dest = trial
    with receiver(dest, lambda *_: False) as (invite, task, _):
        with pytest.raises(ValueError, match="declined"):
            direct.send(run, invite, progress=quiet, cancel=Event())
        with pytest.raises(ValueError, match="declined"):
            task.result(3)
    assert direct.recent() == [] and not list(dest.iterdir())


@pytest.mark.parametrize("damage", ["cancel", "modify", "disconnect", "late_check", "collision"])
def test_no_partial_delivery(trial, monkeypatch, damage):
    run, dest = trial
    cancel = Event()
    original = direct.package.verify_received

    def verify(offer, directory, *args):
        if damage == "modify":
            path = directory / "manifest.json"
            path.write_bytes(b"!" + path.read_bytes()[1:])
        if damage == "late_check":
            HistoryStore().record_verification(run, "failed", {})
        if damage == "collision":
            existing = dest / ("ForensicPack-" + "a" * 32)
            existing.mkdir()
            (existing / "keep").write_text("original")
        return original(offer, directory, *args)

    def progress(phase, done, total):
        if phase == "Sending package" and done:
            if damage == "cancel":
                cancel.set()
            if damage == "disconnect":
                raise ConnectionError("Interrupted during upload")

    monkeypatch.setattr(direct.package, "verify_received", verify)
    with receiver(dest) as (invite, task, _):
        if damage == "collision":
            monkeypatch.setattr(direct.secrets, "token_hex", lambda n: "a" * (n * 2))
        with pytest.raises((ValueError, OSError, RuntimeError)):
            direct.send(run, invite, progress=progress, cancel=cancel)
        with pytest.raises((ValueError, OSError)):
            task.result(5)
    assert direct.recent() == []
    if damage == "collision":
        existing, = dest.iterdir()
        assert (existing / "keep").read_text() == "original"
    else:
        assert not list(dest.iterdir())


def test_changed_file_after_approval_is_not_sent(trial):
    run, dest = trial
    archive = Path(HistoryStore().get(run)["archive_path"])
    sent = []

    def approve(*_):
        old = archive.with_suffix(".old")
        archive.rename(old)
        archive.write_bytes(b"!" * old.stat().st_size)
        return True

    with receiver(dest, approve) as (invite, task, _):
        with pytest.raises(ValueError, match="changed"):
            direct.send(run, invite, progress=lambda *p: sent.append(p), cancel=Event())
        with pytest.raises(OSError):
            task.result(3)
    assert max(n for phase, n, _ in sent if phase == "Sending package") == Path(
        HistoryStore().get(run)["manifest_path"]).stat().st_size
    assert direct.recent() == [] and not list(dest.iterdir())


def test_corrupt_or_excessive_metadata(trial):
    _, dest = trial
    for payload in (struct.pack("!I", wire.MAX_FRAME + 1), struct.pack("!I", 13) + b'{"a":1,"a":2}'):
        with receiver(dest) as (invite, task, _):
            with wire.connect(invite, Event()) as (link, _):
                assert link.sock.version() == "TLSv1.3"
                link.write(payload)
                with pytest.raises(ValueError):
                    task.result(3)
    assert not list(dest.iterdir())


def test_cancel_during_handshake(trial):
    _, dest = trial
    with receiver(dest) as (invite, task, stop):
        with socket.create_connection(direct.endpoint(invite), timeout=2):
            stop.set()
            with pytest.raises(InterruptedError):
                task.result(3)


def test_destination_overlap_is_rejected_before_listening(trial):
    run, _ = trial
    row = HistoryStore().get(run)
    for path in (HistoryStore().path.parent, Path(row["archive_path"]).parent, Path(row["source_path"]).parent):
        with pytest.raises(ValueError):
            direct.receive(LOCAL, path, ready=lambda _: pytest.fail("Listener opened"), approve=quiet,
                           progress=quiet, cancel=Event())


def test_lost_final_ack_requires_reconciliation(trial, monkeypatch):
    run, dest = trial
    original = wire.Link.put

    def interrupt(link, msg):
        if msg.get("state") == "published":
            raise ConnectionError("Connection lost")
        original(link, msg)

    monkeypatch.setattr(wire.Link, "put", interrupt)
    with receiver(dest) as (invite, task, _):
        with pytest.raises(RuntimeError, match="unconfirmed"):
            direct.send(run, invite, progress=quiet, cancel=Event())
        with pytest.raises(RuntimeError, match="saved"):
            task.result(3)
    receipt, = direct.recent()
    assert receipt["direction"] == "receive"
    assert (Path(receipt["path"]) / "receipt.json").is_file()
