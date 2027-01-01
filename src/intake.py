"""Explicit multi-location intake. Queue runs are sequential and non-destructive."""
import json
import os
import shutil
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from uuid import uuid4

from gui_state import GUI_PRESETS
from models import CancellationToken, JobCallbacks, JobCancelled, JobSkipped
from utils import archive_suffix, metadata_output_dir, application_data_dir

PRESETS = ("Current settings", "Lab Intake ZIP", "Large Evidence ZIP (Store)",
           "Smart Evidence ZIP", "Transfer 7z Split")
SCHEMA = "org.forensicpack.intake/v1"


@dataclass(frozen=True)
class IntakeItem:
    path: Path
    preset: str = "Current settings"


def checked_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link or reparse point is not eligible: {path}")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise ValueError(f"Not a regular file or directory: {path}")
    return info


def validate_items(items):
    accepted, names, identities = [], set(), set()
    for item in items:
        if item.preset not in PRESETS:
            raise ValueError(f"Unsupported intake preset: {item.preset}")
        raw = Path(item.path).expanduser().absolute()
        info = checked_stat(raw)
        path = raw.resolve(strict=True)
        if not path.name or path.name.lower().startswith(".forensicpack-retired-"):
            raise ValueError(f"Root or retained-source folder is not eligible: {path}")
        if path.name.casefold() in names:
            raise ValueError(f"Duplicate output basename: {path.name}. Use separate queues/destinations.")
        identity = (info.st_dev, info.st_ino)
        if info.st_ino and identity in identities:
            raise ValueError(f"Duplicate filesystem identity: {path}")
        for prior in accepted:
            if path == prior.path or path in prior.path.parents or prior.path in path.parents:
                raise ValueError(f"Duplicate or overlapping evidence paths: {path} / {prior.path}")
        names.add(path.name.casefold())
        if info.st_ino:
            identities.add(identity)
        accepted.append(IntakeItem(path, item.preset))
    return accepted


def item_config(base, item):
    from core_v2 import validate_config

    overrides = {}
    if item.preset == "Smart Evidence ZIP":
        overrides = {"archive_fmt": "ZIP", "compress_level_label": "Smart ZIP (mixed)",
                     "split_enabled": False, "hash_algorithms": ["SHA256"]}
    elif item.preset != "Current settings":
        preset = GUI_PRESETS[item.preset]
        allowed = {"archive_fmt", "compress_level_label", "hash_algorithms", "split_enabled",
                   "split_size_str", "embed_manifest_in_archive", "hash_threads"}
        overrides = {key: value for key, value in preset.items() if key in allowed}
    cfg = replace(base, **overrides)
    if cfg.password and cfg.archive_fmt != "7z":
        raise ValueError(f"Password protection is not available for the selected preset: {item.path.name}. Clear the password or choose 7z.")
    cfg = replace(cfg, source_dir=item.path.parent, selected_item_names=[item.path.name],
                  hash_algorithms=list(cfg.hash_algorithms), delete_source=False, skip_existing=False,
                  resume_enabled=False, dry_run=False, fail_on_collision=True, threads=1,
                  thread_strategy="fixed", verify_member_hashes=True, archive_hash_mode="always",
                  scan_error_mode="strict", report_json=True, password=cfg.password if cfg.archive_fmt == "7z" else None,
                  excluded_generated_items=[], preflight_warnings=[])
    validate_config(cfg)
    return cfg


def estimate_size(path, token=None, job_id=0):
    total = 0
    pending = [path]
    while pending:
        if token:
            token.raise_if_requested(job_id)
        current = pending.pop()
        info = checked_stat(current)
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(current) as entries:
                pending.extend(Path(entry.path) for entry in entries)
        else:
            with current.open("rb"):
                pass  # Check read access without modifying contents.
            total += info.st_size
    return total


def check_destination(items, configs, destination):
    destination = Path(destination).resolve(strict=True)
    if not destination.is_dir():
        raise ValueError("Destination must be an existing directory.")
    appdata = application_data_dir().resolve()
    existing = {path.name.casefold() for path in destination.iterdir()}
    for item, cfg in zip(items, configs):
        if destination == item.path or item.path in destination.parents:
            raise ValueError(f"Destination overlaps selected source: {item.path}")
        if item.path == appdata or item.path in appdata.parents or appdata in item.path.parents:
            raise ValueError(f"Evidence overlaps ForensicPack application data: {item.path}")
        archive = (item.path.name + archive_suffix(cfg.archive_fmt)).casefold()
        if any(name == archive or name.startswith(archive + ".") for name in existing):
            raise ValueError(f"Existing archive or partial output for {item.path.name}. Choose a fresh destination.")
    return destination


def prepare_queue(items, base, token=None):
    from engine import classify_source_items
    from archivers import find_7zip
    from verification_space import scratch_root, check_scratch_space

    items = validate_items(items)
    if not items:
        raise ValueError("Add at least one evidence item.")
    configs = [item_config(base, item) for item in items]
    destination = check_destination(items, configs, base.output_dir)
    # Review every selected volume before the intake scan starts opening files.
    from drive_review import enforce, export_report, preflight, source_volumes
    sources = source_volumes([item.path for item in items], base.source_dir, selected=True)
    condition = preflight(sources, destination)
    enforce(condition, base.drive_health_policy)
    sizes = []
    for index, (item, cfg) in enumerate(zip(items, configs)):
        eligible, _ = classify_source_items(cfg.source_dir, cfg)
        if item.path not in eligible:
            raise ValueError(f"Generated or ineligible input: {item.path}")
        size = estimate_size(item.path, token, index)
        sizes.append(size)
        if cfg.archive_fmt == "7z":
            if not find_7zip():
                raise ValueError("7-Zip executable not found.")
            check_scratch_space(scratch_root(cfg), size)
    required = sum(int(size * 1.10) + 64 * 1048576 for size in sizes)
    free = shutil.disk_usage(destination).free
    if free < required:
        raise ValueError(f"Insufficient space: estimated {required:,} bytes; available {free:,}.")
    return {"items": items, "configs": configs, "sizes": sizes, "required": required, "free": free,
            "drive_condition": export_report(condition, include_history=False)}


def save_queue(path, items, destination):
    # Deliberately exclude passwords, case metadata and other session credentials.
    payload = {"schema": SCHEMA, "destination": str(destination),
               "items": [{"path": str(item.path), "preset": item.preset} for item in items]}
    with Path(path).open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def load_queue(path):
    with Path(path).open(encoding="utf-8") as handle:
        payload = json.load(handle)
    if payload.get("schema") != SCHEMA or not isinstance(payload.get("items"), list):
        raise ValueError("Unsupported queue file.")
    if len(payload["items"]) > 10000:
        raise ValueError("Queue exceeds 10,000 entries.")
    items = [IntakeItem(Path(entry["path"]), entry["preset"]) for entry in payload["items"]]
    if any(not item.path.is_absolute() for item in items):
        raise ValueError("Saved source paths must be absolute.")
    return validate_items(items), str(payload.get("destination", ""))


def run_queue(items, base, token, notify):
    """Recheck preflight and invoke the existing package engine per item."""
    from engine import run_session

    plan = prepare_queue(items, base, token)
    results = []
    for index, (item, cfg) in enumerate(zip(plan["items"], plan["configs"])):
        if token.state_for(index):
            results.append({"path": str(item.path), "status": "cancelled"})
            notify("state", index, "cancelled")
            continue
        notify("state", index, "running")
        try:
            # Check for races/outputs created since preflight before each job.
            check_destination([item], [cfg], cfg.output_dir)
            cb = JobCallbacks(
                lambda msg, _colour=None: notify("log", index, msg),
                lambda fraction: None, lambda fraction: None,
                lambda msg: notify("status", index, msg),
                item_progress_cb=lambda _job, fraction, phase: notify("progress", index, (fraction, phase)),
                item_failure_cb=lambda _job, reason: notify("log", index, reason),
            )
            # The current job uses index zero in its isolated engine session.
            outcome = run_session(cfg, cb, token)
            if len(outcome) != 1:
                raise RuntimeError("Expected exactly one explicit item result.")
            row = outcome[0].to_report_row()
            row.update(path=str(item.path), preset=item.preset, status=outcome[0].status)
            results.append(row)
            notify("state", index, outcome[0].status)
        except (JobCancelled, JobSkipped):
            results.append({"path": str(item.path), "status": "cancelled"})
            notify("state", index, "cancelled")
        except (OSError, RuntimeError, ValueError) as exc:
            results.append({"path": str(item.path), "status": "failed", "error": str(exc)})
            notify("log", index, str(exc))
            notify("state", index, "failed")
    folder = metadata_output_dir(base.output_dir) / "Intake"
    folder.mkdir(parents=True, exist_ok=True)
    report = folder / f"queue-{uuid4().hex}.json"
    with report.open("x", encoding="utf-8") as handle:
        json.dump({"schema": SCHEMA, "source_retention": True, "items": results}, handle, indent=2)
    return str(report)
