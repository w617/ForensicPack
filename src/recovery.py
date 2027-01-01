"""Durable phase checkpoints and conservative restarts into fresh destinations."""
import hashlib
import json
from pathlib import Path

from history import HistoryStore, utc_now
from models import JobConfig
from recovery_protection import profile, check, verify_signature
from transfer import _identity

OPTIONS = ("archive_fmt", "compress_level_label", "split_enabled", "split_size_str", "hash_algorithms",
           "case_metadata", "scan_mode", "embed_manifest_in_archive", "report_json", "report_pdf", "stream_7z")
RESTARTABLE = {"inventory", "hashing", "compression", "verification"}


def begin(db, run, item, archive, config):
    db.execute("""CREATE TABLE IF NOT EXISTS recovery_points(
        run TEXT PRIMARY KEY, parent TEXT, source TEXT, output TEXT, phase TEXT, updated TEXT,
        settings TEXT, binding TEXT, protected INTEGER, dry INTEGER)""")
    settings = {k: getattr(config, k) for k in OPTIONS}
    # A one-run warning override must never carry into a future restart.
    if config.drive_health_policy == "require-healthy":
        settings["drive_health_policy"] = "require-healthy"
    if config.protected_7z:
        settings["protected_7z"] = True
    if config.password or config.signing_key_path or config.signing_certificate_path:
        settings["protection"] = profile(config.password, config.signing_key_path, config.signing_certificate_path)
    db.execute("INSERT INTO recovery_points VALUES(?,?,?,?,?,?,?,?,?,?)",
               (run, config.recovery_parent, str(item.absolute()), str(archive.absolute().parent),
                "inventory", utc_now(), json.dumps(settings), config.recovery_binding,
                bool(config.password or config.signing_key_path or config.signing_certificate_path), config.dry_run))


def mark(store, run, phase, binding=None):
    with store.connect() as db:
        db.execute("UPDATE recovery_points SET phase=?,updated=?,binding=COALESCE(?,binding) WHERE run=?",
                   (phase, utc_now(), binding, run))


def fingerprint(records, hashes):
    if any(not hashes.get(r.path, {}).get("SHA256") for r in records):
        return None
    items = sorted((r.archive_rel, r.size, hashes[r.path]["SHA256"]) for r in records)
    return hashlib.sha256(json.dumps(items, separators=(",", ":")).encode()).hexdigest()


def pending(store=None):
    with (store or HistoryStore()).connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='recovery_points'").fetchone():
            return []
        return [dict(r) for r in db.execute("""SELECT p.run,p.parent,p.source,p.output,p.phase,p.updated,
            p.binding,p.protected,p.dry FROM recovery_points p JOIN runs r ON p.run=r.run_id
            WHERE r.status='running/incomplete' AND r.finished_utc='' ORDER BY p.updated DESC""")]


def policy_for(run, store=None):
    with (store or HistoryStore()).connect() as db:
        row = db.execute("SELECT settings FROM recovery_points WHERE run=?", (run,)).fetchone()
    return json.loads(row[0]).get("protection") if row else None


def restart(run, output, callbacks, *, accept_unbound=False, password=None, signing_key=None,
            certificate=None, trusted=None):
    from engine import run_session
    store = HistoryStore()
    point = next((p for p in pending(store) if p["run"] == run), None)
    if not point or point["phase"] not in RESTARTABLE or point["dry"]:
        raise ValueError("Requires an incomplete pre-publication job")
    if not point["binding"] and not accept_unbound:
        raise ValueError("No completed source hash checkpoint. Review inputs before accepting a fresh inventory.")
    source = Path(point["source"])
    output = output.absolute()
    if signing_key and Path(signing_key).resolve().is_relative_to(source.resolve()):
        raise ValueError("Signing key must be outside the source item")
    for root in (source, output.parent):
        for path in (root, *root.parents):
            _identity(path)
    for root in (source, Path(point["output"]), store.path.parent):
        if output.resolve().is_relative_to(root.resolve()):
            raise ValueError("Choose a new, separate output directory")
    with store.connect() as db:
        settings = json.loads(db.execute("SELECT settings FROM recovery_points WHERE run=?", (run,)).fetchone()[0])
    policy = settings.pop("protection", None)
    if point["protected"]:
        check(policy, password, signing_key, certificate, trusted)
    elif policy or any((password, signing_key, certificate, trusted)):
        raise ValueError("Unexpected recovery credentials")
    protected_7z = settings.pop("protected_7z", False)
    health_policy = settings.pop("drive_health_policy", "stop-on-critical")
    if health_policy not in ("require-healthy", "stop-on-critical"):
        raise ValueError("Invalid recovery drive health policy")
    if set(settings) != set(OPTIONS) or type(protected_7z) is not bool:
        raise ValueError("Invalid recovery settings")
    if "SHA256" not in settings["hash_algorithms"]:
        settings["hash_algorithms"].append("SHA256")
    config = JobConfig(source_dir=source.parent, output_dir=output, selected_item_names=[source.name],
                       drive_health_policy=health_policy,
                       delete_source=False, skip_existing=False, password=password, scan_error_mode="strict",
                       signing_key_path=signing_key, signing_certificate_path=certificate,
                       recovery_trusted_key=trusted, recovery_signer=policy["signer"] if policy else None,
                       recovery_parent=run, recovery_binding=point["binding"], protected_7z=protected_7z, **settings)
    from drive_review import enforce, preflight
    enforce(preflight(source, output), config.drive_health_policy)
    output.mkdir(mode=0o700)
    results = run_session(config, callbacks)
    if len(results) != 1:
        raise ValueError("Expected exactly one recovered package")
    result = results[0]
    return {"original": run, "new_run": result.run_id, "status": result.status,
            "content": result.content_verify, "archive": str(result.archive_path),
            "prior_hash_checkpoint": bool(point["binding"]), "warnings": result.warnings}


def committed(store, result, sidecars):
    """Bind retained artifacts before any optional source retirement."""
    with store.connect() as db:
        db.execute("UPDATE recovery_points SET phase='committed', updated=? WHERE run=?",
                   (utc_now(), result.run_id))
        db.execute("""UPDATE runs SET manifest_path=?, manifest_sha256=?, audit_path=?, checksum_path=?,
                       archive_path=? WHERE run_id=? AND status='running/incomplete'""",
                   (str(Path(sidecars["json_manifest"]).absolute()), sidecars["manifest_sha256"],
                    str(Path(result.audit_log_path).absolute()) if result.audit_log_path else "",
                    str(Path(sidecars["checksum"]).absolute()), str(Path(result.archive_path).absolute()), result.run_id))


def reconcile(run, *, password=None, trusted=None):
    """Never infer original completion, source disposition or signer identity."""
    from verification_center import reverify_run, load_record_manifest
    store = HistoryStore()
    point = next((p for p in pending(store) if p["run"] == run), None)
    if not point or point["phase"] != "committed":
        raise ValueError("Requires an interrupted committed run")
    row = store.get(run)
    if load_record_manifest(row).get("run_id") != run:
        raise ValueError("Manifest does not match interrupted run")
    if point["protected"]:
        policy = policy_for(run, store)
        check(policy, password, trusted=trusted, committed=True)
        if trusted:
            verify_signature(row["manifest_path"], trusted, policy["signer"], row["manifest_sha256"])
    elif password or trusted:
        raise ValueError("Unexpected recovery credentials")
    report = reverify_run(run, store=store, password=password)
    if report["status"] != "pass":
        return report
    if trusted:
        verify_signature(row["manifest_path"], trusted, policy["signer"], row["manifest_sha256"])
    warning = "Recovered after interruption. Source retirement outcome unknown. Inspect prior output and leases."
    with store.connect() as db:
        changed = db.execute("""UPDATE runs SET status='warning', finished_utc=?, verification='PASS',
            content_verification='PASS', warnings_json=? WHERE run_id=? AND status='running/incomplete'
            AND finished_utc='' AND manifest_path=? AND manifest_sha256=? AND archive_path=?""",
                             (utc_now(), json.dumps([warning]), run, row["manifest_path"], row["manifest_sha256"], row["archive_path"]))
        if changed.rowcount != 1:
            raise ValueError("History changed during recovery")
        db.execute("UPDATE recovery_points SET phase='reconciled',updated=? WHERE run=?", (utc_now(), run))
    return {**report, "warning": warning}
