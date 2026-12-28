"""Opt-in foreground scheduler. No shell commands or background service install."""
import json
import time

from history import HistoryStore, utc_now
from lifecycle import scrub
from watch_intake import watch_once


def schedule(args):
    store = HistoryStore()
    action = args.action
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS local_schedule(
            name TEXT PRIMARY KEY, settings TEXT NOT NULL, period INTEGER NOT NULL,
            due INTEGER NOT NULL, state TEXT NOT NULL, updated TEXT NOT NULL, result TEXT NOT NULL)""")
        if action in ("watch", "scrub", "replicate"):
            if not 0 <= args.delay <= 31536000:
                raise ValueError("Delay must be 0 to 31536000 seconds")
            if not args.name or not 60 <= args.every <= 31536000:
                raise ValueError("Supply --name and a period of 60 to 31536000 seconds")
            if action == "watch":
                if not args.watch or args.run:
                    raise ValueError("Supply --watch ROOT OUTPUT only")
                config = {"watch": [str(p.absolute()) for p in args.watch]}
            else:
                if not args.run or args.watch:
                    raise ValueError("Supply one or more --run IDs only")
                for run in args.run:
                    store.get(run)
                config = {"run": args.run}
                if action == "replicate":
                    from tier_storage import medium
                    if not args.root or not args.tier or not 0 <= args.days <= 365000:
                        raise ValueError("Supply --root, --tier, --media and valid minimum age")
                    medium(args.root, args.media)
                    config.update(root=str(args.root.absolute()), tier=args.tier, media=args.media, days=args.days)
            db.execute("INSERT INTO local_schedule VALUES(?,?,?,?,?,?,?)",
                       (args.name, json.dumps(config), args.every, int(time.time()) + args.delay,
                        "enabled", utc_now(), "{}"))
        if action in ("pause", "resume", "acknowledge"):
            previous, state = {"pause": ("enabled", "paused"), "resume": ("paused", "enabled"),
                               "acknowledge": ("running", "paused")}[action]
            if not db.execute("UPDATE local_schedule SET state=?, updated=? WHERE name=? AND state=?",
                              (state, utc_now(), args.name, previous)).rowcount:
                raise ValueError("Unknown schedule or invalid transition")
        if action not in ("tick", "serve"):
            return {"schedules": [dict(r) for r in db.execute("SELECT * FROM local_schedule ORDER BY name")]}
    while True:
        report = tick(store)
        if action == "tick":
            return report
        if report["jobs"]:
            print(json.dumps(report), flush=True)
        time.sleep(15)


def tick(store):
    now = int(time.time())
    with store.connect() as db:
        rows = db.execute("SELECT * FROM local_schedule WHERE state='enabled' AND due<=? ORDER BY due",
                          (now,)).fetchall()
    jobs = []
    for row in rows:
        name = row["name"]
        with store.connect() as db:
            if not db.execute("UPDATE local_schedule SET state='running',updated=? "
                              "WHERE name=? AND state='enabled' AND due<=?", (utc_now(), name, now)).rowcount:
                continue
        try:
            config = json.loads(row["settings"])
            if "tier" in config:
                from tier_storage import replicate
                result = replicate(config)
            elif "watch" in config:
                result = watch_once(*config["watch"], store=store)
            else:
                result = scrub(config["run"], store=store)
        except (ValueError, RuntimeError, OSError, TypeError, KeyError) as exc:
            result = {"status": "review", "error": str(exc)}
        with store.connect() as db:
            db.execute("UPDATE local_schedule SET state='enabled',updated=?,due=?,result=? "
                       "WHERE name=? AND state='running'",
                       (utc_now(), int(time.time()) + row["period"], json.dumps(result), name))
        jobs.append({"name": name, **result})
    return {"jobs": jobs, "status": "review" if any(j["status"] == "review" for j in jobs) else "pass"}
