"""One-shot, opt-in scheduling adapter for stable, explicitly marked case folders."""
import hashlib
import json
import os
import stat
import time
from pathlib import Path

from case_workflow import complete_case
from history import HistoryStore, utc_now
from transfer import _inventory
from utils import application_data_dir


def _plain(path, directory):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link or reparse point refused: {path}")
    if directory != stat.S_ISDIR(info.st_mode) or (not directory and not stat.S_ISREG(info.st_mode)):
        raise ValueError(f"Unexpected path type: {path}")
    return info


def watch_once(root, output, *, minimum_age=60, store=None, delivery=None, protection=None):
    """Process immediate NAME.ready.json markers beside NAME case directories.

    No source deletion or marker removal. A claimed source is never retried
    automatically, including interrupted jobs; review its ledger/output first.
    """
    if not 1 <= minimum_age <= 86400:
        raise ValueError("Minimum age must be 1–86400 seconds")
    root, output = Path(root).absolute(), Path(output).absolute()
    for path in (root, output):
        for node in (path, *path.parents):
            _plain(node, True)
    root, output = root.resolve(), output.resolve()
    appdata = application_data_dir().resolve()
    for first, second in ((root, output), (root, appdata), (output, appdata)):
        if first == second or first in second.parents or second in first.parents:
            raise ValueError("Watch, output and application data must be separate")
    store = store or HistoryStore()
    results = []
    for marker in sorted(root.glob("*.ready.json")):
        source_name = marker.name[:-len(".ready.json")]
        if source_name in {"", ".", ".."}:
            results.append({"source": str(marker), "status": "review", "detail": "Invalid case folder name"})
            if delivery or protection:
                break
            continue
        source = root / source_name
        claimed = False
        key = str(source)
        target = output / ("watch-" + hashlib.sha256(os.fsencode(key)).hexdigest()[:24])
        try:
            info = _plain(marker, False)
            _plain(source, True)
            if info.st_size > 16384:
                raise ValueError("Oversized ready marker")
            raw = marker.read_bytes()
            data = json.loads(raw)
            if set(data) != {"case_id"} or not isinstance(data["case_id"], str) or not data["case_id"].strip():
                raise ValueError("Ready marker must contain a nonempty case_id")
            snapshot = _inventory(source)
            cutoff = time.time() - minimum_age
            if info.st_mtime > cutoff or any(path.stat(follow_symlinks=False).st_mtime > cutoff for path in snapshot):
                results.append({"source": key, "status": "waiting_for_stability"})
                continue
            if marker.read_bytes() != raw or snapshot != _inventory(source):
                raise ValueError("Ready marker or source inventory changed")
            with store.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""CREATE TABLE IF NOT EXISTS watch_jobs (
                    source TEXT PRIMARY KEY, marker_sha256 TEXT NOT NULL, output TEXT NOT NULL,
                    status TEXT NOT NULL, updated TEXT NOT NULL, detail TEXT NOT NULL)""")
                existing = db.execute("SELECT status,marker_sha256 FROM watch_jobs WHERE source=?", (key,)).fetchone()
                if existing:
                    if (delivery or protection) and existing[1] != hashlib.sha256(raw).hexdigest():
                        raise ValueError("Marker changed on a claimed folder. Review the previous job.")
                    results.append({"source": key, "status": "already_claimed", "previous": existing[0]})
                    if (delivery or protection) and existing[0] != "ready_for_review":
                        break
                    continue
                if protection:
                    protection.capacity(snapshot)
                db.execute("INSERT INTO watch_jobs VALUES (?,?,?,?,?,?)",
                           (key, hashlib.sha256(raw).hexdigest(), str(target), "running", utc_now(), ""))
                if delivery:
                    delivery.claim(db, key, str(target))
            claimed = True
            # The deterministic new directory prevents silent retries even if
            # appdata is lost. The original marker and case are never changed.
            from drive_review import enforce, preflight
            enforce(preflight(source, target), "stop-on-critical")
            target.mkdir()
            if marker.read_bytes() != raw or snapshot != _inventory(source):
                raise ValueError("Source changed before packaging")
            if protection:
                try:
                    report = complete_case(source, target, data["case_id"].strip(), **protection.options())
                    protection.check(report)
                except Exception:
                    # Archive and credential libraries can include arguments in diagnostics.
                    raise ValueError("Protected packaging or verification failed. Inspect the local run before retrying.") from None
            else:
                report = complete_case(source, target, data["case_id"].strip())
            status, detail = "ready_for_review", report["receipt"]
            if delivery:
                if marker.read_bytes() != raw or snapshot != _inventory(source):
                    raise ValueError("Source or readiness marker changed. Upload refused.")
                delivery.send(report)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
            status, detail = "review", str(exc)
        if claimed:
            with store.connect() as db:
                db.execute("UPDATE watch_jobs SET status=?,updated=?,detail=? WHERE source=?",
                           (status, utc_now(), detail, key))
        results.append({"source": key, "status": status, "detail": detail})
        if (delivery or protection) and status == "review":
            break  # No further uploads on a failed package, changed profile or ambiguous transfer.
    return {"results": results, "scope": "Explicit readiness marker, age and inventory checks; no source retirement",
            "status": "review" if any(r["status"] == "review" or (
                r["status"] == "already_claimed" and r["previous"] != "ready_for_review") for r in results) else "pass"}
