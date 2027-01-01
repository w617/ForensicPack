"""Additive placement on explicitly labelled local, NAS or mounted LTFS volumes."""
import datetime as dt
import json
import re
from pathlib import Path

from history import HistoryStore, utc_now
from transfer import _identity, native_path
from vault import parts, copy, digest, check_destinations


def medium(root, label):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", label or ""):
        raise ValueError("Invalid media ID")
    _identity(root)
    marker = root / ".forensicpack-media"
    if _identity(marker)[3] > 128 or marker.read_text(encoding="utf-8").strip() != label:
        raise ValueError("Wrong storage medium")
    return _identity(root)[:2], _identity(marker)


def place(run, tier, root, label, days):
    store = HistoryStore()
    check_destinations(store, [root])
    return _place(store, run, tier, root, label, days)


def _place(store, run, tier, root, label, days):
    """Copy one package after all batch roots pass the history-wide isolation check."""
    row, volumes = parts(run, store=store)
    if tier not in ("hot", "warm", "cold", "ltfs", "nas") or not 0 <= days <= 365000:
        raise ValueError("Invalid tier or minimum age")
    completed = dt.datetime.fromisoformat(row["finished_utc"].replace("Z", "+00:00"))
    if completed.tzinfo is None:
        raise ValueError("Completion time has no timezone")
    if (dt.datetime.now(dt.timezone.utc) - completed).days < days:
        return {"run": run, "status": "waiting"}
    root = native_path(root)
    for node in root.parents:
        _identity(node)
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
    with store.connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS placements(run TEXT, checked TEXT, receipt TEXT)")
        db.execute("INSERT INTO placements VALUES(?,?,?)", (run, utc_now(), json.dumps(report)))
    return report


def replicate(config):
    store = HistoryStore()
    try:
        check_destinations(store, [config["root"]])
    except (ValueError, OSError, RuntimeError) as exc:
        return {"status": "review", "results": [{"run": run, "status": "review", "error": str(exc)}
                                                for run in config["run"]]}
    results = []
    for run in config["run"]:
        try:
            results.append(_place(store, run, config["tier"], config["root"], config["media"], config["days"]))
        except (ValueError, OSError, RuntimeError) as exc:
            results.append({"run": run, "status": "review", "error": str(exc)})
    return {"results": results, "status": "review" if any(r["status"] == "review" for r in results) else "pass"}


def tier_plan(args):
    """Opt in one exact case, including future clean packages, to additive placement."""
    if not args.case_id or not args.case_id.strip() or getattr(args, "run", None) or getattr(args, "watch", None):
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
            WHERE v.run_id=runs.run_id ORDER BY checked_utc DESC, v.rowid DESC LIMIT 1) last_check
            FROM runs WHERE case_id=? AND status='success' AND content_verification='PASS'
            AND verification NOT LIKE 'IMPORTED%' ORDER BY finished_utc, run_id""", (case,)).fetchall()
    results = []
    report = {"status": "review", "case": case, "hold_or_retention": protected, "originals_retained": True,
              "dry_run": dry_run, "eligible_runs": len(runs), "results": results}
    # Reject unsafe destinations for the entire batch, including future tiers.
    # An error on a different run must never permit a write into its evidence.
    try:
        roots = [step["root"] for step in config["tiers"]]
        check_destinations(store, roots)
    except (OSError, ValueError, RuntimeError) as exc:
        results.append({"status": "review", "error": str(exc)})
        return report
    pending = []
    now = dt.datetime.now(dt.timezone.utc)
    for row in runs:
        run = row["run_id"]
        try:
            if row["last_check"] not in (None, "pass"):
                raise ValueError("Review last verification before placement")
            age = (now - dt.datetime.fromisoformat(row["finished_utc"].replace("Z", "+00:00"))).days
            if age < 0:
                raise ValueError("Completion date in the future")
            retained, volumes = parts(run, store=store)
            original = Path(retained["archive_path"]).parent
            for name, sha in volumes:
                if digest(original / name) != sha:
                    raise ValueError("Source volume failed verification")
            for step in config["tiers"]:
                if step["days"] > age:
                    break
                root = native_path(step["root"])
                for node in root.parents:
                    _identity(node)
                identity = medium(root, step["media"])
                target = root / ("fp-" + retained["manifest_sha256"].lower())
                if target.exists() or target.is_symlink():
                    _identity(target)
                    if {entry.name for entry in target.iterdir()} - {name for name, _ in volumes}:
                        raise ValueError("Unexpected content on medium")
                    for name, sha in volumes:
                        existing = target / name
                        if existing.exists() or existing.is_symlink():
                            _identity(existing)
                            # Normal placement hashes the existing file in _place.
                            if dry_run and digest(existing) != sha:
                                raise ValueError("Damaged or partial target requires manual review")
                needed = sum(_identity(original / name)[3] for name, _ in volumes if not (target / name).exists())
                free = shutil.disk_usage(root).free
                pending.append((run, step, root, identity))
                results.append({"run": run, "tier": step["tier"], "media": step["media"], "path": str(target),
                                "status": "planned", "needed": needed, "free": free})
        except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
            results.append({"run": run, "status": "review", "error": str(exc)})
    report["tiers"] = _capacity(results)
    if any(not tier["sufficient"] for tier in report["tiers"]):
        report["error"] = "Insufficient cumulative free space on one or more media"
        return report
    if any(item["status"] == "review" for item in results):
        return report
    if not dry_run and pending:
        # Hashing a large group can take hours. Include sources enrolled while
        # planning before creating even the first placement directory.
        try:
            check_destinations(store, roots)
        except (OSError, ValueError, RuntimeError) as exc:
            results.append({"status": "review", "error": str(exc)})
            return report
        for index, (run, step, root, identity) in enumerate(pending):
            try:
                if medium(root, step["media"]) != identity:
                    raise ValueError("Medium changed after planning")
                if shutil.disk_usage(root).free < results[index]["needed"]:
                    raise ValueError("Free space changed after planning")
                result = _place(store, run, step["tier"], root, step["media"], step["days"])
                if result["status"] != "verified":
                    raise ValueError("Tier did not verify")
                results[index] = result
            except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
                results[index] = {"run": run, "status": "review", "error": str(exc)}
                return report
    report["status"] = "pass"
    return report


def _capacity(results):
    totals = {}
    for item in results:
        if item["status"] != "planned":
            continue
        entry = totals.setdefault(item["media"], {"tier": item["tier"], "media": item["media"],
                                                  "planned_bytes": 0, "free": item["free"], "runs": 0})
        entry["planned_bytes"] += item["needed"]
        entry["free"] = min(entry["free"], item["free"])
        entry["runs"] += 1
    rows = []
    for entry in totals.values():
        entry["sufficient"] = entry["free"] >= entry["planned_bytes"]
        entry["remaining"] = entry["free"] - entry["planned_bytes"]
        rows.append(entry)
    return rows


def forecast(config, store):
    """Aggregate dry-run placement needs per medium. No copies are made."""
    plan = advance(config, store, dry_run=True)
    plan.setdefault("tiers", [])
    plan["scope"] = "Forecast only. Free space can change. Run tiering to copy and verify."
    return plan
