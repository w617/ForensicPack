"""External mtx adapter. Never mount, write, unload, erase, or retry a cartridge move."""
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path

from history import HistoryStore, utc_now

BARCODE = r"[A-Za-z0-9_.-]{1,64}"


def inventory(text):
    header = re.search(r"Storage Changer .+?:\s*(\d+) Drives?,\s*(\d+) Slots?", text)
    if not header or not 0 < int(header[1]) <= 4096 or not 0 < int(header[2]) <= 65535:
        raise ValueError("Unsupported changer status")
    drives, slots = {}, {}
    for line in text.splitlines():
        match = re.fullmatch(r"\s*(Data Transfer|Storage) Element\s+(\d+)( IMPORT/EXPORT)?\s*:"
                             r"\s*(Empty|Full)\s*(.*)", line)
        if not match:
            continue
        target = drives if match[1] == "Data Transfer" else slots
        index = int(match[2])
        if index in target:
            raise ValueError("Duplicate changer element")
        tag = re.search(r"(?:^|:)\s*VolumeTag\s*=\s*(" + BARCODE + r")(?=\s|$|:)", match[5])
        if match[4] == "Empty" and match[5].strip():
            raise ValueError("Ambiguous empty element")
        target[index] = dict(full=match[4] == "Full", barcode=tag[1] if tag else None, portal=bool(match[3]))
    if set(drives) != set(range(int(header[1]))) or set(slots) != set(range(1, int(header[2]) + 1)):
        raise ValueError("Incomplete changer inventory")
    return {"drives": drives, "slots": slots}


def changer(device, executable):
    if os.name != "posix" or not re.fullmatch(r"/dev/(sg|sch)[0-9]+", device):
        raise ValueError("Use a dedicated local Linux /dev/sgN or /dev/schN changer")
    if not stat.S_ISCHR(Path(device).lstat().st_mode):
        raise ValueError("Expected a direct character device")
    if not executable.is_absolute() or not executable.is_file() or executable.name != "mtx":
        raise ValueError("Select the trusted system mtx executable by absolute path")

    def run(*args):
        try:
            result = subprocess.run([str(executable), "-f", device, *args], check=True, timeout=180,
                                    capture_output=True, stdin=subprocess.DEVNULL, env={"LC_ALL": "C"})
            return result.stdout.decode("ascii")
        except (subprocess.SubprocessError, UnicodeError) as exc:
            raise ValueError("Changer result unknown. Inspect the physical drive before reconciliation.") from exc
    return run


def control(action, device, run, *, slot=None, drive=None, barcode=None, confirm=False, store=None):
    from resumable import _lock
    store = store or HistoryStore()
    with _lock(store.path.parent / "tape-library.lock"):
        return _control(action, device, run, slot, drive, barcode, confirm, store)


def _control(action, device, run, slot, drive, barcode, confirm, store):
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS tape_moves(
            id TEXT PRIMARY KEY, device TEXT, drive INTEGER, slot INTEGER, barcode TEXT,
            started TEXT, checked TEXT, state TEXT)""")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM tape_moves WHERE device=? AND state='pending'", (device,)).fetchone()
        if action == "status":
            pending = dict(row) if row else None
        elif action == "reconcile":
            if not row:
                raise ValueError("No outstanding move")
            ticket, drive, slot, barcode = row["id"], row["drive"], row["slot"], row["barcode"]
        elif action == "load":
            if row:
                raise ValueError("Reconcile the previous movement first")
            if (not confirm or type(slot) is not int or slot < 1 or type(drive) is not int
                    or drive < 0 or not re.fullmatch(BARCODE, barcode or "")):
                raise ValueError("Require explicit load approval, drive, source slot and physical barcode")
            ticket = uuid.uuid4().hex
        else:
            raise ValueError("Unknown changer operation")
    if action == "status":
        return dict(inventory(run("status")), pending=pending)
    if action == "load":
        before = inventory(run("status"))
        src = before["slots"].get(slot)
        dest = before["drives"].get(drive)
        matches = sum(item["barcode"] == barcode for group in before.values() for item in group.values())
        if (not src or src["portal"] or not src["full"] or src["barcode"] != barcode
                or matches != 1 or not dest or dest["full"]):
            raise ValueError("Require unique matching cartridge in a storage slot and an empty drive")
        with store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM tape_moves WHERE device=? AND state='pending'", (device,)).fetchone():
                raise ValueError("Another movement requires reconciliation")
            db.execute("INSERT INTO tape_moves VALUES(?,?,?,?,?,?,NULL,'pending')",
                       (ticket, device, drive, slot, barcode, utc_now()))
        if inventory(run("status")) != before:
            raise ValueError("Inventory changed. Inspect and reconcile before continuing.")
        run("load", str(slot), str(drive))
    after = inventory(run("status"))
    src = after["slots"].get(slot)
    dest = after["drives"].get(drive)
    if not src or not dest:
        raise ValueError("Changer layout changed")
    if not src["full"] and dest["full"] and dest["barcode"] == barcode:
        state = "loaded"
    elif action == "reconcile" and confirm and src["full"] and src["barcode"] == barcode and not dest["full"]:
        state = "not-moved"
    else:
        raise ValueError("Load unconfirmed. Review hardware state. No automatic retry.")
    with store.connect() as db:
        if not db.execute("UPDATE tape_moves SET state=?, checked=? WHERE id=? AND state='pending'",
                          (state, utc_now(), ticket)).rowcount:
            raise ValueError("Movement record changed")
    return dict(status=state, job=ticket, barcode=barcode, drive=drive, slot=slot)
