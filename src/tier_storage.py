"""Additive placement on explicitly labelled local, NAS or mounted LTFS volumes."""
import datetime as dt
import json
import re
from pathlib import Path

from history import HistoryStore, utc_now
from transfer import _identity
from vault import parts, copy, digest


def medium(root, label):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", label or ""):
        raise ValueError("Invalid media ID")
    _identity(root)
    marker = root / ".forensicpack-media"
    if _identity(marker)[3] > 128 or marker.read_text(encoding="utf-8").strip() != label:
        raise ValueError("Wrong storage medium")
    return _identity(root)[:2], _identity(marker)


def place(run, tier, root, label, days):
    row, volumes = parts(run)
    if tier not in ("hot", "warm", "cold", "ltfs", "nas") or not 0 <= days <= 365000:
        raise ValueError("Invalid tier or minimum age")
    completed = dt.datetime.fromisoformat(row["finished_utc"].replace("Z", "+00:00"))
    if completed.tzinfo is None:
        raise ValueError("Completion time has no timezone")
    if (dt.datetime.now(dt.timezone.utc) - completed).days < days:
        return {"run": run, "status": "waiting"}
    root = Path(root).absolute()
    original = Path(row["archive_path"]).parent
    for location in (original, Path(row["source_path"]), Path(row["run_dir"])):
        if root.resolve().is_relative_to(location.resolve()):
            raise ValueError("Target must be outside source, package and records")
    identity = medium(root, label)
    target = root / ("fp-" + row["manifest_sha256"].lower())
    target.mkdir(mode=0o700, exist_ok=True)
    _identity(target)
    if {p.name for p in target.iterdir()} - {name for name, _ in volumes}:
        raise ValueError("Unexpected content on medium")
    written = 0
    for name, sha in volumes:
        if medium(root, label) != identity:
            raise ValueError("Medium changed")
        _identity(target)
        dest = target / name
        if not dest.exists():
            if digest(original / name) != sha:
                raise ValueError("Source volume failed verification")
            copy(original / name, dest, sha)
            written += 1
        elif digest(dest) != sha:
            raise ValueError("Damaged or partial target requires manual review")
    if medium(root, label) != identity:
        raise ValueError("Medium changed")
    report = {"run": run, "tier": tier, "media": label, "path": str(target),
              "status": "verified", "written": written, "volumes": len(volumes)}
    with HistoryStore().connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS placements(run TEXT, checked TEXT, receipt TEXT)")
        db.execute("INSERT INTO placements VALUES(?,?,?)", (run, utc_now(), json.dumps(report)))
    return report


def replicate(config):
    results = []
    for run in config["run"]:
        try:
            results.append(place(run, config["tier"], config["root"], config["media"], config["days"]))
        except (ValueError, OSError, RuntimeError) as exc:
            results.append({"run": run, "status": "review", "error": str(exc)})
    return {"results": results, "status": "review" if any(r["status"] == "review" for r in results) else "pass"}
