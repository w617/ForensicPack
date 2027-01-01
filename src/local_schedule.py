"""Opt-in foreground scheduler. No shell commands or background service install."""
import calendar
import datetime as dt
import json
import sqlite3
import time
from pathlib import Path
from vault import digest

from history import HistoryStore, utc_now
from lifecycle import scrub
import schedule_history
import schedule_protection
from schedule_history import reports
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


def next_due(settings, period, after):
    """First calendar occurrence strictly after completion, skipping missed slots."""
    cadence = settings.get("cadence", "custom")
    if cadence == "custom":
        return after + period
    anchor = settings["anchor_utc"]
    if cadence in ("daily", "weekly"):
        step = 86400 if cadence == "daily" else 604800
        return anchor + max(0, (after - anchor) // step + 1) * step
    if cadence != "monthly":
        raise ValueError("Unknown schedule cadence")
    start = dt.datetime.fromtimestamp(anchor, dt.timezone.utc)
    now = dt.datetime.fromtimestamp(max(after, anchor), dt.timezone.utc)
    for offset in (0, 1):
        year, month = divmod(now.year * 12 + now.month - 1 + offset, 12)
        day = min(start.day, calendar.monthrange(year, month + 1)[1])
        candidate = int(start.replace(year=year, month=month + 1, day=day).timestamp())
        if candidate > after:
            return candidate
    raise ValueError("No next monthly occurrence")


def schedule(args):
    store = HistoryStore()
    action = args.action
    protection_files = tuple(getattr(args, key, None) for key in (
        "archive_password_file", "signing_key", "trusted_public_key"))
    if any(protection_files) and action != "watch":
        raise ValueError("Package encryption and signing options require a watch schedule.")
    upload = getattr(args, "upload_profile", None)
    plaintext = getattr(args, "allow_plaintext_ftp", False)
    if plaintext and not upload:
        raise ValueError("--allow-plaintext-ftp requires a saved FTP upload profile.")
    expected = getattr(args, "upload_fingerprint", None)
    if expected is not None and not upload:
        raise ValueError("Supply an upload profile for this fingerprint")
    cadence = getattr(args, "cadence", "custom")
    if upload is not None and (action != "watch" or not upload.strip() or args.config or args.remote):
        raise ValueError("Use one saved upload profile only with watch")
    if args.chunked and action != "remote" and not upload:
        raise ValueError("Chunking is only selectable for new remote uploads")
    if action == "reports":
        return {"reports": reports(args.name, store=store)}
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
                if upload:
                    from scheduled_delivery import destination
                    from transfer_profiles import confirm_protocol
                    profile = destination(upload, config["watch"])
                    confirm_protocol(profile, plaintext)
                    if expected is not None and expected != profile["fingerprint"]:
                        raise ValueError("Transfer profile changed before scheduling. Review its destination.")
                    config.update(upload_profile=profile["name"], fingerprint=profile["fingerprint"],
                                  upload_protocol=profile["backend"], allow_plaintext_ftp=plaintext,
                                  upload_remote=profile["remote"], chunked=args.chunked)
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
            if cadence != "custom":
                if args.every != 86400:
                    raise ValueError("Use --every with custom intervals only")
                config.update(cadence=cadence, anchor_utc=due)
            period = next_due(config, args.every, due) - due
            if any(protection_files):
                schedule_protection.register(db, args.name, config, *protection_files)
            db.execute("INSERT INTO local_schedule VALUES(?,?,?,?,?,?,?)",
                       (args.name, json.dumps(config), period, due,
                        "enabled", utc_now(), "{}"))
        if action in ("pause", "resume", "acknowledge"):
            previous, state = {"pause": ("enabled", "paused"), "resume": ("paused", "enabled"),
                               "acknowledge": ("running", "paused")}[action]
            if not db.execute("UPDATE local_schedule SET state=?, updated=? WHERE name=? AND state=?",
                              (state, utc_now(), args.name, previous)).rowcount:
                raise ValueError("Unknown schedule or invalid transition")
            if action == "acknowledge":
                schedule_history.interrupted(db, args.name)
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
            attempt = schedule_history.start(db, name)
        state = "paused"
        deliveries = []
        config = {}
        protection = None
        remote_attempt = {}
        try:
            config = json.loads(row["settings"])
            if not isinstance(config, dict):
                config = {}
                raise ValueError("Invalid schedule settings. Review this schedule.")
            with store.connect() as db:
                protection = schedule_protection.load(db, name, config)
            if protection:
                protection.options()
            else:
                state = "enabled"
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
                from remote_storage import bind_upload, remote_copy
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
                    def record_upload(db, record):
                        remote_attempt.update(transfer_id=record["id"], run_id=record["run"],
                                              remote=record["remote"], manifest_sha256=record["manifest"])
                        schedule_history.checkpoint(db, attempt, {"remote_attempt": remote_attempt})

                    with bind_upload(record_upload):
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
            elif "upload_profile" in config:
                from scheduled_delivery import watch_and_send
                state = "paused"
                settings = dict(config, protection=protection) if protection else config
                result = watch_and_send(store, settings, attempt, deliveries)
                if result["status"] == "pass":
                    state = "enabled"
            elif "watch" in config:
                options = {"protection": protection} if protection else {}
                result = watch_once(*config["watch"], store=store, **options)
                if protection and result["status"] == "pass":
                    state = "enabled"
            else:
                result = scrub(config["run"], store=store)
        except (ValueError, RuntimeError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
            result = {"status": "review", "error": str(exc)}
        if protection:
            result["protection"] = protection.summary
        if remote_attempt:
            result["remote_attempt"] = remote_attempt
        if deliveries:
            result["deliveries"] = deliveries
            for item in deliveries:
                if item["status"] != "verified":
                    item.update(interrupted_at=item["status"], status="review")
                    state, result["status"] = "paused", "review"
        finished = int(time.time())
        try:
            due = next_due(config, row["period"], max(row["due"], finished))
            period = next_due(config, row["period"], due) - due
        except (ValueError, OverflowError, OSError, AttributeError, KeyError, TypeError):
            state, due, period = "paused", row["due"], row["period"]
            result.update(status="review", error="Invalid recurrence. Check the schedule configuration.")
        with store.connect() as db:
            if not schedule_history.finish(db, attempt, result):
                jobs.append({"name": name, "status": "review", "error": "Attempt already acknowledged"})
                continue
            db.execute("UPDATE local_schedule SET state=?,updated=?,due=?,period=?,result=? "
                       "WHERE name=? AND state='running'",
                       (state, utc_now(), due, period, json.dumps(result), name))
        jobs.append({"name": name, **result})
    return {"jobs": jobs, "status": "review" if any(j["status"] == "review" for j in jobs) else "pass"}
