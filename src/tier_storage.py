"""Additive placement on explicitly labelled local, NAS or mounted LTFS volumes."""
import datetime as dt
import json
import re
from pathlib import Path

from history import HistoryStore, utc_now
from transfer import _identity
from vault import parts, copy, digest, isolated_destination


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
    root = isolated_destination(row, root, require_new=False)
    original = Path(row["archive_path"]).parent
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


def tier_plan(args):
    """Opt in one exact case, including future clean packages, to additive placement."""
    from transfer import native_path
    if not args.case_id or not args.case_id.strip() or args.run or args.watch:
        raise ValueError("Tiering requires one case ID, without individual runs or watch folders")
    if (args.warm_after is None or args.cold_after is None
            or not 0 <= args.warm_after < args.cold_after <= 365000):
        raise ValueError("Choose increasing warm and cold thresholds in whole days")
    targets = []
    for tier, days in (("hot", 0), ("warm", args.warm_after), ("cold", args.cold_after)):
        pair = getattr(args, tier)
        if not pair:
            raise ValueError("Supply each tier root with its media ID")
        path, label = native_path(pair[0]), pair[1]
        medium(path, label)
        for node in path.parents:
            _identity(node)
        for other in targets:
            root = Path(other["root"])
            if (label.casefold() == other["media"].casefold() or path.is_relative_to(root)
                    or root.is_relative_to(path) or path.samefile(root)):
                raise ValueError("Require distinct media IDs and non-overlapping roots")
        targets.append(dict(tier=tier, days=days, root=str(path), media=label))
    return {"case": args.case_id.strip(), "tiers": targets}


def advance(config, store, dry_run=False):
    """Recheck prior tiers on each pass. Never move, retire or prune any source."""
    import shutil
    from lifecycle import retirement_guard
    case = config["case"]
    with retirement_guard(case, store=store) as reason:
        protected = bool(reason)
    with store.connect() as db:
        runs = db.execute("""SELECT run_id, finished_utc, (SELECT status FROM verification_events v
            WHERE v.run_id=runs.run_id ORDER BY checked_utc DESC LIMIT 1) last_check
            FROM runs WHERE case_id=? AND status='success' AND content_verification='PASS'
            AND verification NOT LIKE 'IMPORTED%' ORDER BY finished_utc, run_id""", (case,)).fetchall()
    results = []
    now = dt.datetime.now(dt.timezone.utc)
    for row in runs:
        run = row["run_id"]
        try:
            if row["last_check"] not in (None, "pass"):
                raise ValueError("Review last verification before placement")
            age = (now - dt.datetime.fromisoformat(row["finished_utc"])).days
            if age < 0:
                raise ValueError("Completion date in the future")
            retained, volumes = parts(run)
            original = Path(retained["archive_path"]).parent
            for name, sha in volumes:
                if digest(original / name) != sha:
                    raise ValueError("Source volume failed verification")
            for step in config["tiers"]:
                if step["days"] > age:
                    break
                root = isolated_destination(retained, step["root"], require_new=False)
                medium(root, step["media"])
                target = root / ("fp-" + retained["manifest_sha256"].lower())
                if target.exists() or target.is_symlink():
                    _identity(target)
                needed = sum(_identity(original / name)[3] for name, _ in volumes if not (target / name).exists())
                free = shutil.disk_usage(root).free
                if free < needed:
                    raise ValueError(f"Insufficient free space on {step['media']}")
                if dry_run:
                    results.append({"run": run, "tier": step["tier"], "media": step["media"], "path": str(target),
                                    "status": "planned", "needed": needed, "free": free})
                    continue
                result = place(run, step["tier"], root, step["media"], step["days"])
                if result["status"] != "verified":
                    raise ValueError("Tier did not verify")
                results.append(result)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
            results.append({"run": run, "status": "review", "error": str(exc)})
    return {"status": "review" if any(x["status"] == "review" for x in results) else "pass",
            "case": case, "hold_or_retention": protected, "originals_retained": True,
            "dry_run": dry_run, "eligible_runs": len(runs), "results": results}


def forecast(config, store):
    """Aggregate dry-run placement needs per medium. No copies are made."""
    plan = advance(config, store, dry_run=True)
    totals = {}
    for item in plan["results"]:
        if item["status"] != "planned":
            continue
        entry = totals.setdefault(item["media"], {"tier": item["tier"], "media": item["media"],
                                                  "planned_bytes": 0, "free": item["free"], "runs": 0})
        entry["planned_bytes"] += item["needed"]
        entry["runs"] += 1
    rows = []
    for entry in totals.values():
        entry["sufficient"] = entry["free"] >= entry["planned_bytes"]
        entry["remaining"] = entry["free"] - entry["planned_bytes"]
        rows.append(entry)
    return {"case": plan["case"], "status": plan["status"], "tiers": rows, "results": plan["results"],
            "scope": "Forecast only. Free space can change; run tiering to copy and verify."}
