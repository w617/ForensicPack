"""Persistent, local schedule attempt records keyed independently of job names."""
import json

from history import HistoryStore, utc_now


def reports(name=None, limit=50, store=None, *, reviews_only=False):
    """Return the newest records, including unfinished attempts after an interruption."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Choose a report limit between 1 and 500")
    with (store or HistoryStore()).connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedule_reports'").fetchone():
            return []
        rows = db.execute("""SELECT * FROM schedule_reports WHERE (? IS NULL OR name=?)
                          AND (?=0 OR status='review') ORDER BY id DESC LIMIT ?""",
                          (name, name, reviews_only, limit))
        return [dict(row, result=json.loads(row["result"])) for row in rows]


def start(db, name):
    # Called inside the same transaction that claimed the due job.
    db.execute("""CREATE TABLE IF NOT EXISTS schedule_reports(
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, started_utc TEXT NOT NULL,
        finished_utc TEXT, status TEXT NOT NULL, result TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS schedule_report_jobs ON schedule_reports(name,id)")
    db.execute("CREATE INDEX IF NOT EXISTS schedule_report_alerts ON schedule_reports(status,id)")
    return db.execute("""INSERT INTO schedule_reports(name,started_utc,status,result)
                         VALUES(?,?,'running','{}')""", (name, utc_now())).lastrowid


def checkpoint(db, attempt, result):
    if not db.execute("UPDATE schedule_reports SET result=? WHERE id=? AND status='running'",
                      (json.dumps(result), attempt)).rowcount:
        raise ValueError("This schedule attempt is no longer active")


def finish(db, attempt, result):
    return db.execute("""UPDATE schedule_reports SET status=?,finished_utc=?,result=?
                         WHERE id=? AND status='running'""",
                      (result["status"], utc_now(), json.dumps(result), attempt)).rowcount


def interrupted(db, name):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedule_reports'").fetchone():
        return  # Existing pre-upgrade schedules do not have a corresponding attempt.
    row = db.execute("SELECT id,result FROM schedule_reports WHERE name=? AND status='running'",
                     (name,)).fetchone()
    if row:
        result = json.loads(row["result"])
        result.update(status="review", error="Interrupted. Inspect retained records before resuming.")
        for item in result.get("deliveries", []):
            if item["status"] != "verified":
                item["interrupted_at"] = item["status"]
                item["status"] = "review"
        finish(db, row["id"], result)
        db.execute("UPDATE local_schedule SET result=? WHERE name=?", (json.dumps(result), name))
