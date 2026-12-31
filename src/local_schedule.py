"""Opt-in foreground scheduler. No shell commands or background service install."""
import datetime as dt
import json
import sqlite3
import time
from pathlib import Path
from vault import digest

from history import HistoryStore, utc_now
from lifecycle import scrub
from watch_intake import watch_once


def first_due(args):
    now = int(time.time())
    when = getattr(args, "at_utc", None)
    if when:
        if args.delay:
            raise ValueError("Choose a UTC start or a delay")
        try:
            start = dt.datetime.strptime(when, "%Y-%m-%d %H:%M").replace(tzinfo=dt.timezone.utc)
        except ValueError as exc:
            raise ValueError("Use YYYY-MM-DD HH:MM in UTC") from exc
        delay = int(start.timestamp()) - now
    else:
        delay = args.delay
    if not 0 <= delay <= 31536000:
        raise ValueError("Choose a start between now and 365 days from now")
    return now + delay


def schedule(args):
    store = HistoryStore()
    action = args.action
    if args.chunked and action != "remote":
        raise ValueError("Chunking is only selectable for new remote uploads")
    with store.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS local_schedule(
            name TEXT PRIMARY KEY, settings TEXT NOT NULL, period INTEGER NOT NULL,
            due INTEGER NOT NULL, state TEXT NOT NULL, updated TEXT NOT NULL, result TEXT NOT NULL)""")
        if action in ("watch", "check-in", "tiering", "scrub", "media-check", "replicate", "remote", "remote-check", "collect"):
            due = first_due(args)
            if not args.name or not 60 <= args.every <= 31536000:
                raise ValueError("Supply --name and a period of 60 to 31536000 seconds")
            if action == "check-in":
                from lab_network import profile
                if not args.config or args.run or args.watch:
                    raise ValueError("Select a trusted lab configuration only")
                values, pins = profile(args.config)
                if ("admin" in values) != bool(args.allow_scrub):
                    raise ValueError("A managed profile and --allow-scrub must be used together")
                config = {"lab_profile": str(args.config.absolute()), "pins": pins, "allow_scrub": args.allow_scrub}
            elif action == "tiering":
                from tier_storage import tier_plan
                config = tier_plan(args)
            elif action == "collect":
                if not args.inbox or not args.keys or args.run or args.watch:
                    raise ValueError("Supply --inbox and --keys")
                config = {"inbox": str(args.inbox.absolute()), "keys": str(args.keys.absolute())}
            elif action == "watch":
                if not args.watch or args.run:
                    raise ValueError("Supply --watch ROOT OUTPUT only")
                config = {"watch": [str(p.absolute()) for p in args.watch]}
            else:
                if not args.run or args.watch:
                    raise ValueError("Supply one or more --run IDs only")
                for run in args.run:
                    store.get(run)
                config = {"run": args.run}
                if action == "scrub" and (args.root or args.media or args.tier):
                    raise ValueError("Use schedule media-check for mounted replicas")
                if action == "media-check":
                    from tier_storage import medium
                    if not args.root or not args.media:
                        raise ValueError("Supply --root and --media for replica checks")
                    medium(args.root, args.media)
                    config.update(check_root=str(args.root.absolute()), media=args.media)
                if action in ("remote", "remote-check"):
                    from remote_storage import client, validate_transfer_id
                    if action == "remote-check":
                        validate_transfer_id(args.transfer_id)
                        config.update(transfer_id=args.transfer_id)
                    elif args.transfer_id is not None:
                        raise ValueError("Use remote-check for an existing transfer")
                    if not args.config or not args.remote or len(args.run) != 1:
                        raise ValueError("Supply --config, --remote and one --run")
                    if args.chunked:
                        config["chunked"] = True
                    client(args.config, args.remote)
                    config.update(remote=args.remote, profile=str(args.config.absolute()), pin=digest(args.config))
                if action == "replicate":
                    from tier_storage import medium
                    if not args.root or not args.tier or not 0 <= args.days <= 365000:
                        raise ValueError("Supply --root, --tier, --media and valid minimum age")
                    medium(args.root, args.media)
                    config.update(root=str(args.root.absolute()), tier=args.tier, media=args.media, days=args.days)
            db.execute("INSERT INTO local_schedule VALUES(?,?,?,?,?,?,?)",
                       (args.name, json.dumps(config), args.every, due,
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
        state = "enabled"
        try:
            config = json.loads(row["settings"])
            if "lab_profile" in config:
                from lab_network import scheduled
                state = "paused"
                result = scheduled(config, store)
                if result["status"] != "review":
                    state = "enabled"
            elif "tiers" in config:
                from tier_storage import advance
                state = "paused"
                result = advance(config, store)
                if result["status"] == "pass":
                    state = "enabled"
            elif "remote" in config:
                from remote_storage import remote_copy
                state = "paused"
                profile = Path(config["profile"])
                if digest(profile) != config["pin"]:
                    raise ValueError("Remote configuration changed. Register a new schedule.")
                if "transfer_id" in config:
                    receipt = remote_copy(config["run"][0], profile, config["remote"],
                                          transfer_id=config["transfer_id"], check_only=True)
                    state = "enabled"
                else:
                    options = {"chunked": True} if config.get("chunked") else {}
                    receipt = remote_copy(config["run"][0], profile, config["remote"], **options)
                result = {"status": "pass", "receipt": receipt}
            elif "inbox" in config:
                from lab_registry import collect
                result = collect(config["inbox"], config["keys"], store=store)
            elif "check_root" in config:
                from media_inventory import check_media
                result = check_media(config["run"], config["check_root"], config["media"])
            elif "tier" in config:
                from tier_storage import replicate
                state = "paused"
                result = replicate(config)
                if result["status"] == "pass":
                    state = "enabled"
            elif "watch" in config:
                result = watch_once(*config["watch"], store=store)
            else:
                result = scrub(config["run"], store=store)
        except (ValueError, RuntimeError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
            result = {"status": "review", "error": str(exc)}
        with store.connect() as db:
            db.execute("UPDATE local_schedule SET state=?,updated=?,due=?,result=? "
                       "WHERE name=? AND state='running'",
                       (state, utc_now(), int(time.time()) + row["period"], json.dumps(result), name))
        jobs.append({"name": name, **result})
    return {"jobs": jobs, "status": "review" if any(j["status"] == "review" for j in jobs) else "pass"}
