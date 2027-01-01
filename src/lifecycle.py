"""Local, non-destructive lifecycle controls and read-only catalog summaries."""
import datetime as dt
import shutil
from contextlib import contextmanager
from pathlib import Path

from history import HistoryStore, utc_now
from verification_center import load_record_manifest, validate_record_metadata, reverify_run


def _policies(db):
    db.execute("""CREATE TABLE IF NOT EXISTS case_policy (
        case_id TEXT PRIMARY KEY, hold INTEGER NOT NULL, retain_until TEXT NOT NULL,
        reason TEXT NOT NULL, updated_utc TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS case_policy_events (
        id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, hold INTEGER NOT NULL,
        retain_until TEXT NOT NULL, reason TEXT NOT NULL, updated_utc TEXT NOT NULL)""")


def set_policy(case_id, hold, retain_until, reason, *, store=None):
    case_id, reason = case_id.strip(), reason.strip()
    if not case_id or not reason or not case_id.isprintable() or not reason.isprintable():
        raise ValueError("Case ID and policy reason required")
    if retain_until:
        # Inclusive UTC date; expiration does not authorize deletion.
        retain_until = dt.date.fromisoformat(retain_until).isoformat()
    store = store or HistoryStore()
    stamp = utc_now()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _policies(db)
        db.execute("INSERT INTO case_policy VALUES (?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET "
                   "hold=excluded.hold,retain_until=excluded.retain_until,reason=excluded.reason,"
                   "updated_utc=excluded.updated_utc", (case_id, int(hold), retain_until, reason, stamp))
        db.execute("INSERT INTO case_policy_events(case_id,hold,retain_until,reason,updated_utc) VALUES (?,?,?,?,?)",
                   (case_id, int(hold), retain_until, reason, stamp))
    return {"case_id": case_id, "hold": bool(hold), "retain_until": retain_until, "reason": reason,
            "updated_utc": stamp, "scope": "Local policy; expiration is not deletion authorization"}


@contextmanager
def retirement_guard(case_id, *, store=None):
    """Hold a database write reservation across a retirement decision and action.

    Configured case holds apply to case IDs in packaging metadata. Missing case
    IDs fail closed when any active policy exists; this is not a filesystem ACL.
    """
    store = store or HistoryStore()
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _policies(db)
        rows = db.execute("SELECT case_id,hold,retain_until FROM case_policy "
                          "WHERE hold=1 OR retain_until>=?", (today,)).fetchall()
        case_id = (case_id or "").strip()
        if rows and not case_id:
            yield "Active case policies exist; source retirement requires a case ID."
        elif any(row[0].casefold() == case_id.casefold() for row in rows):
            yield "Case legal hold or retention policy prevents source retirement."
        else:
            yield None


def catalog(*, store=None, include_cross_case=False):
    """Read history records and retained manifests, not original evidence bytes."""
    store = store or HistoryStore()
    offset, entries, errors = 0, [], []
    duplicates = {}
    while True:
        rows, total = store.search(limit=200, offset=offset)
        for row in rows:
            if row["status"] != "success" or row["content_verification"] != "PASS":
                continue
            try:
                manifest = load_record_manifest(row)
                validate_record_metadata(row, manifest)
                parts = manifest["archive_parts"]
                entries.append({"run_id": row["run_id"], "case_id": row["case_id"],
                                "archive_path": row["archive_path"], "volume_count": len(parts),
                                "last_check": row["last_check"], "manifest_sha256": row["manifest_sha256"]})
                for item in manifest["files"]:
                    sha = item["hashes"]["SHA256"].upper()
                    scope = "" if include_cross_case else row["case_id"] or row["run_id"]
                    key = (scope, sha, item["size"])
                    duplicates[key] = duplicates.get(key, 0) + 1
            except (OSError, ValueError, KeyError, TypeError) as exc:
                errors.append({"run_id": row["run_id"], "error": str(exc)})
        offset += len(rows)
        if not rows or offset >= total:
            break
    return {"packages": entries, "review": errors, "duplicate_logical_bytes": sum(
        size * (count - 1) for (_, _, size), count in duplicates.items()),
        "scope": "Retained manifest inventory only; logical duplicate estimate, no deduplication or deletion",
        "cross_case": include_cross_case}


def storage_targets(targets):
    output = []
    for label, location in targets:
        if label not in {"hot", "warm", "cold", "nas"}:
            raise ValueError("Storage tier must be hot, warm, cold or nas")
        path = Path(location)
        try:
            if not path.is_dir():
                raise ValueError("Target is not an accessible directory")
            total, used, free = shutil.disk_usage(path)
            output.append({"tier": label, "path": str(path), "total": total, "used": used, "free": free})
        except (OSError, ValueError) as exc:
            output.append({"tier": label, "path": str(path), "error": str(exc)})
    return output


def scrub(run_ids, *, store=None):
    """Sequential rechecks; suitable for explicit local scheduler invocation."""
    store = store or HistoryStore()
    outcomes = []
    for run_id in dict.fromkeys(run_ids):
        try:
            result = reverify_run(run_id, store=store)
            outcomes.append({"run_id": run_id, **result})
        except (OSError, ValueError, RuntimeError) as exc:
            outcomes.append({"run_id": run_id, "status": "failed", "message": str(exc)})
    return {"results": outcomes, "status": "pass" if outcomes and all(
        row["status"] == "pass" for row in outcomes) else "review"}


def retention_report(*, store=None, within_days=0):
    """Report-only retention review. Expiry never authorizes deletion."""
    if type(within_days) is not int or not 0 <= within_days <= 3650:
        raise ValueError("Review window must be 0-3650 days")
    store = store or HistoryStore()
    today = dt.datetime.now(dt.timezone.utc).date()
    with store.connect() as db:
        _policies(db)
        # Historical policy rows have case-sensitive primary keys. Apply the same
        # conservative union as retirement_guard without rewriting those records.
        policies = {}
        for r in db.execute("SELECT case_id,hold,retain_until FROM case_policy"):
            policy = policies.setdefault(r["case_id"].casefold(), {"hold": False, "retain_until": ""})
            policy["hold"] |= bool(r["hold"])
            policy["retain_until"] = max(policy["retain_until"], r["retain_until"])
        rows = db.execute("""SELECT coalesce(nullif(case_id,''), nullif(case_name,''), 'UNASSIGNED') AS case_key,
            count(*) AS packages,
            coalesce(sum(CAST(json_extract(result_json, '$."Archive Size"') AS INTEGER)), 0) AS bytes
            FROM runs WHERE status='success' AND content_verification='PASS' GROUP BY 1""").fetchall()
    report = []
    for row in rows:
        key = row["case_key"]
        policy = policies.get(key.strip().casefold())
        entry = {"case": key, "packages": row["packages"], "archive_bytes": row["bytes"],
                 "hold": bool(policy["hold"]) if policy else None,
                 "retain_until": policy["retain_until"] if policy else None}
        if policy is None:
            entry.update(status="no-policy", days_left=None, recommendation="review")
        elif policy["hold"]:
            entry.update(status="held", days_left=None, recommendation="retain")
        elif not policy["retain_until"]:
            entry.update(status="released", days_left=None, recommendation="review")
        else:
            days = (dt.date.fromisoformat(policy["retain_until"]) - today).days
            entry["days_left"] = days
            if days < 0:
                entry.update(status="expired", recommendation="review")
            elif days <= within_days:
                entry.update(status="expiring", recommendation="review")
            else:
                entry.update(status="retained", recommendation="retain")
        report.append(entry)
    order = {"expired": 0, "expiring": 1, "held": 2, "retained": 3, "no-policy": 4, "released": 5}
    report.sort(key=lambda item: (order[item["status"]], item["days_left"] if item["days_left"] is not None else 0,
                                  item["case"]))
    return {"cases": report, "window_days": within_days, "generated_date": today.isoformat(),
            "review_cases": sum(item["recommendation"] == "review" for item in report),
            "scope": "Report only. Retention expiry is not deletion authorization; review each case before action."}
