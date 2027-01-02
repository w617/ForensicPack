"""Operator-approved, one-package delivery between two ForensicPack desktops."""
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

import direct_package as package
from direct_link import addresses, check, connect, encode, endpoint, listen
from history import HistoryStore, utc_now
from exception_log import attempt
from transfer import _identity, native_path, publish_new
from utils import application_data_dir
from vault import check_destinations

__all__ = ["addresses", "endpoint", "recent", "send", "receive"]

BLOCK = 1024 * 1024
APPROVAL_SECONDS = 120


def _table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS direct_receipts (
        transfer_id TEXT NOT NULL, direction TEXT NOT NULL, utc TEXT NOT NULL,
        receipt TEXT NOT NULL, PRIMARY KEY(transfer_id,direction))""")


def recent():
    """Newest 100 verified deliveries. No invitation or session secrets in history."""
    with HistoryStore().connect() as db:
        _table(db)
        return [json.loads(row[0]) for row in db.execute(
            "SELECT receipt FROM direct_receipts ORDER BY utc DESC,rowid DESC LIMIT 100")]


def _record(receipt):
    with HistoryStore().connect() as db:
        _table(db)
        db.execute("INSERT INTO direct_receipts VALUES (?,?,?,?)",
                   (receipt["id"], receipt["direction"], receipt["utc"], json.dumps(receipt)))


def _receipt(offer, transfer_id, peer, path=""):
    return {"schema": "org.forensicpack.direct-receipt/v1", "id": transfer_id, "case": offer["case"],
            "run": offer["run"], "peer": peer, "direction": "receive" if path else "send",
            "utc": utc_now(), "path": str(path), "bytes": _total(offer),
            "manifest_sha256": next(f["sha256"] for f in offer["files"] if f["name"] == "manifest.json"),
            "files": offer["files"], "offer_sha256": _digest(offer)}


def _total(offer):
    return sum(f["size"] for f in offer["files"])


def _digest(offer):
    return hashlib.sha256(encode(offer)).hexdigest()


def _reporter(link, progress):
    """Let the peer distinguish slow local hashing from a dead connection."""
    last = time.monotonic()

    def report(phase, done, total):
        nonlocal last
        progress(phase, done, total)
        if time.monotonic() - last >= 5:
            link.put({"state": "hashing"})
            last = time.monotonic()
    return report


def _after_hashing(link):
    while True:
        msg = link.get()
        if msg != {"state": "hashing"}:
            return msg


def _send_files(link, offer, paths, progress, cancel):
    total = _total(offer)
    done = 0
    for item, path in zip(offer["files"], paths, strict=True):
        remaining = item["size"]
        digest = hashlib.sha256()
        with package.open_checked(path, remaining, paths.identities[path]) as source:
            while remaining:
                check(cancel)
                data = source.read(min(remaining, BLOCK))
                if not data:
                    raise ValueError("Source truncated during direct transfer.")
                digest.update(data)
                link.write(data)
                remaining -= len(data)
                done += len(data)
                progress("Sending package", done, total)
            if source.read(1) or digest.hexdigest() != item["sha256"]:
                raise ValueError("Source changed during direct transfer.")


def _receive_files(link, offer, folder, progress, cancel):
    total = _total(offer)
    done = 0
    for item in offer["files"]:
        remaining = item["size"]
        with (folder / item["name"]).open("xb") as out:
            while remaining:
                check(cancel)
                data = link.read(min(remaining, BLOCK))
                out.write(data)
                remaining -= len(data)
                done += len(data)
                progress("Receiving package", done, total)
            out.flush()
            os.fsync(out.fileno())


def _directory(directory):
    if not directory or not Path(directory).is_absolute() or ".." in Path(directory).parts:
        raise ValueError("Choose an existing local destination folder.")
    root = native_path(directory)
    if root.anchor.startswith("\\\\"):
        raise ValueError("Use a local folder for direct receipt.")
    for node in (*reversed(root.parents), root):
        if not stat.S_ISDIR(_identity(node)[2]):
            raise ValueError("Destination must be a folder.")
    app = application_data_dir().resolve()
    if root == app or app in root.parents or root in app.parents:
        raise ValueError("Keep the destination separate from ForensicPack application data.")
    check_destinations(HistoryStore(), [root])
    return root


def _space(root, offer):
    from fs_compat import volume
    destination = volume(root)
    limit = destination.get("max_file_bytes")
    if destination.get("read_only"):
        raise ValueError("The receiving volume is read-only.")
    if limit and any(file["size"] > limit for file in offer["files"]):
        raise ValueError("A package file exceeds the destination filesystem limit. Choose another volume.")
    if shutil.disk_usage(root).free < _total(offer) + 8 * BLOCK:
        raise ValueError("Insufficient free space for the package and receipt.")


def send(run_id, invitation, *, progress, cancel):
    """Report success only after a matching, post-publication acknowledgement."""
    with attempt("Direct send", run_id=run_id) as event:
        return _send(run_id, invitation, event.observe(progress), cancel, event)


def _send(run_id, invitation, progress, cancel, event):
    check(cancel)
    package.check_eligible(run_id)
    progress("Connecting to receiver", 0, 0)
    with connect(invitation, cancel) as (link, peer):
        offer, paths = package.prepare(run_id, _reporter(link, progress), cancel)
        package.validate_offer(offer)
        transfer_id = secrets.token_hex(16)
        event.checkpoint("Offer", transfer_id=transfer_id)
        expected = {"id": transfer_id, "sha256": _digest(offer)}
        link.put({"id": transfer_id, "offer": offer})
        progress("Waiting for recipient approval", 0, 0)
        response = link.get(APPROVAL_SECONDS + 10)
        if response == {"state": "declined"}:
            raise ValueError("Recipient declined the package.")
        if response != dict(expected, state="accepted"):
            raise ValueError("Receiver did not confirm this package.")
        package.check_eligible(run_id)
        event.checkpoint("Sending package")
        _send_files(link, offer, paths, progress, cancel)
        link.put(dict(expected, state="finished"))
        progress("Recipient verifying saved files", 0, 0)
        if _after_hashing(link) != dict(expected, state="checked"):
            raise ValueError("Receiver did not verify the expected package.")
        package.check_eligible(run_id)
        check(cancel)
        event.checkpoint("Awaiting delivery receipt")
        try:
            link.put(dict(expected, state="publish"))
            if link.get() != dict(expected, state="published"):
                raise ValueError("Missing acknowledgement.")
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"Delivery unconfirmed. Check receipt {transfer_id} with the recipient before retrying.") from exc
        receipt = _receipt(offer, transfer_id, peer)
        try:
            _record(receipt)
        except (sqlite3.Error, OSError) as exc:
            raise RuntimeError(f"Recipient confirmed {transfer_id}. Local receipt could not be saved.") from exc
        return receipt


def receive(address, directory, *, ready, approve, progress, cancel):
    """One private listener, one affirmative decision, one no-overwrite publication."""
    with attempt("Direct receive", path=directory) as event:
        return _receive(address, directory, ready, approve, event.observe(progress), cancel, event)


def _receive(address, directory, ready, approve, progress, cancel, event):
    check(cancel)
    root = _directory(directory)
    original = _identity(root)[:2]
    with listen(address, ready, cancel) as (link, peer):
        progress("Sender checking package", 0, 0)
        request = _after_hashing(link)
        transfer_id = request.get("id")
        if (set(request) != {"id", "offer"} or not isinstance(transfer_id, str)
                or len(transfer_id) != 32 or set(transfer_id) - set("0123456789abcdef")):
            raise ValueError("Invalid direct transfer request.")
        offer = request["offer"]
        package.validate_offer(offer)
        expected = {"id": transfer_id, "sha256": _digest(offer)}
        event.checkpoint("Review incoming package", transfer_id=transfer_id, run_id=offer["run"])
        target = root / f"ForensicPack-{transfer_id}"
        if target.exists() or target.is_symlink():
            raise FileExistsError("This transfer already exists.")
        _space(root, offer)
        progress("Review incoming package", 0, 0)
        started = time.monotonic()
        if approve(peer, offer) is not True or time.monotonic() - started > APPROVAL_SECONDS:
            link.put({"state": "declined"})
            raise ValueError("Package declined or approval expired.")
        check(cancel)
        if _digest(offer) != expected["sha256"] or _identity(_directory(root))[:2] != original:
            raise ValueError("Package or destination changed during approval.")
        _space(root, offer)
        with tempfile.TemporaryDirectory(dir=root, prefix=".fp-direct-", suffix=".partial") as staging:
            folder = Path(staging) / "payload"
            folder.mkdir(mode=0o700)
            event.checkpoint("Receiving package")
            link.put(dict(expected, state="accepted"))
            _receive_files(link, offer, folder, progress, cancel)
            if link.get() != dict(expected, state="finished"):
                raise ValueError("Incomplete direct transfer.")
            event.checkpoint("Verifying copy")
            snapshot = package.verify_received(offer, folder, _reporter(link, progress), cancel)
            link.put(dict(expected, state="checked"))
            if link.get() != dict(expected, state="publish"):
                raise ValueError("Sender did not confirm publication.")
            if (_identity(_directory(root))[:2] != original
                    or len(list(folder.iterdir())) != len(snapshot)
                    or any(_identity(path) != before for path, before in snapshot.items())):
                raise ValueError("Destination changed after readback.")
            receipt = _receipt(offer, transfer_id, peer, target)
            with (folder / "receipt.json").open("xb") as out:
                out.write(encode(receipt) + b"\n")
                out.flush()
                os.fsync(out.fileno())
            check(cancel)
            event.checkpoint("Publishing verified copy")
            publish_new(folder, target)
        try:
            _record(receipt)
            link.put(dict(expected, state="published"))
        except (sqlite3.Error, OSError) as exc:
            raise RuntimeError(f"Verified package saved at {target}. Check receipt.json before retrying.") from exc
        return receipt
