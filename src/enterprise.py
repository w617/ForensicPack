"""Local operational review. Recorded outcomes are distinct from live media verification."""
import datetime as dt
from collections import Counter

from history import HistoryStore


def review_status(row, now, days):
    """Never allow a fresh pass to obscure an original failed or incomplete run."""
    original = (row["verification"].upper(), row["content_verification"].upper())
    latest = (row["last_check"] or "").lower()
    if row["status"] == "failed" or latest in {"failed", "fail"} or any(s.startswith("FAIL") for s in original):
        return "Failed"
    if row["status"] != "success" or latest not in {"", "pass"}:
        return "Review"
    if original != ("PASS", "PASS"):
        return "Unchecked"
    try:
        checked = dt.datetime.fromisoformat(row["last_checked"] if latest else row["finished_utc"])
        if checked.tzinfo is None or checked > now:
            return "Review"
    except (TypeError, ValueError):
        return "Review"
    return "Due" if now - checked >= dt.timedelta(days=days) else "Current"


def evidence_health(store=None, *, days=90, now=None, limit=200, offset=0, category="All"):
    """Page a stable database snapshot; count all runs without reading evidence or manifests."""
    if type(days) is not int or not 1 <= days <= 3650 or not 1 <= limit <= 500 or offset < 0:
        raise ValueError("Invalid review interval or page")
    categories = ("Failed", "Review", "Unchecked", "Due", "Current")
    if category not in ("All", *categories):
        raise ValueError("Unknown review category")
    now = now or dt.datetime.now(dt.timezone.utc)
    store = store or HistoryStore()
    counts = Counter(dict.fromkeys(categories, 0))
    rows = []
    matches = 0
    with store.connect() as db:
        db.execute("BEGIN")
        # The existing history_checks index supports the ordered lookup. Load only
        # the small scalar fields needed by this review, including one latest event.
        cursor = db.execute("""SELECT r.run_id,r.case_id,r.evidence_id,r.case_name,r.status,
            r.verification,r.content_verification,r.finished_utc,r.archive_path,
            r.manifest_sha256, v.status AS last_check,v.checked_utc AS last_checked
            FROM runs r LEFT JOIN verification_events v ON v.rowid=(
                SELECT e.rowid FROM verification_events e WHERE e.run_id=r.run_id
                ORDER BY e.checked_utc DESC,e.rowid DESC LIMIT 1)
            ORDER BY r.started_utc DESC,r.run_id DESC""")
        for record in cursor:
            row = dict(record)
            state = review_status(row, now, days)
            counts[state] += 1
            if category in ("All", state):
                if offset <= matches < offset + limit:
                    rows.append(dict(row, review=state))
                matches += 1
    return dict(counts=dict(counts), matches=matches, rows=rows, offset=offset, interval_days=days,
                checked_utc=now.isoformat(),
                scope="Recorded local outcomes only. Current means within the chosen review interval. "
                      "Archive availability, signer trust and legal hold require separate checks.")


def measured_performance(store=None, limit=100):
    """Recent per-run phase observations; unavailable metrics stay missing."""
    import json
    import math
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Choose 1–500 recent runs")
    store = store or HistoryStore()
    fields = ("Inventory Seconds", "Source Hash Seconds", "Archive Creation Seconds",
              "Verification Seconds", "Archive Hash Seconds", "Finalization Seconds",
              "Archive Creation MiB/s", "Archive Hash MiB/s", "Storage Saved Percent")
    rows = []
    with store.connect() as db:
        for record in db.execute("""SELECT run_id,case_id,case_name,status,archive_format,result_json
            FROM runs WHERE finished_utc!='' ORDER BY started_utc DESC,run_id DESC LIMIT ?""", (limit,)):
            row = dict(record)
            try:
                raw = json.loads(row.pop("result_json"))
                if not isinstance(raw, dict):
                    raw = {}
            except (ValueError, TypeError):
                raw = {}
            metrics = {}
            for field in fields:
                value = raw.get(field)
                if (type(value) in (int, float) and math.isfinite(value)
                        and (value >= 0 or field == "Storage Saved Percent")):
                    metrics[field] = value
            phases = {k: v for k, v in metrics.items() if k.endswith(" Seconds")}
            row.update(metrics=metrics, slowest=max(phases, key=phases.get) if phases else None)
            rows.append(row)
    return {"rows": rows, "limit": limit, "scope": "Recorded run measurements, affected by source mix, cache and hardware. "
            "Missing metrics are unavailable; no automatic change to verification or thread limits."}
