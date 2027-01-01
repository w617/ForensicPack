"""Read-only drive condition reviews. Collection never creates a report or database.

Only a normal packaging session can retain a sample in its existing local job
history. Identity keys are private to this module and removed on export.
"""
import hashlib
import json
import os
import sqlite3
import stat
from collections import Counter
from contextlib import closing
from pathlib import Path

import drive_health
import drive_mapping
from history import utc_now
from utils import application_data_dir
from version import APP_VERSION

SCOPE = ("Read-only OS and SMART indicators at the time shown. Write blockers, USB bridges, permissions "
         "and network storage may hide telemetry. An unknown result confirms neither health nor write "
         "protection. This check cannot certify a drive or verify evidence integrity.")
STATUSES = ("healthy", "unknown", "warning", "critical")
POLICIES = ("stop-on-critical", "warn", "require-healthy")
HISTORY_LIMIT = 32
ERROR_COUNTERS = {
    "reallocated_sectors": "Reallocated sectors",
    "pending_sectors": "Pending sectors",
    "uncorrectable_sectors": "Uncorrectable sectors",
    "media_errors": "Media errors",
    "read_errors_uncorrected": "Uncorrected read errors",
    "write_errors_uncorrected": "Uncorrected write errors",
    "crc_errors": "Interface CRC errors",
}
METRICS = (*ERROR_COUNTERS, "power_on_hours", "power_cycles", "temperature_c", "wear_percent",
           "available_spare_percent", "spare_threshold_percent", "critical_warning", "error_log_entries",
           "unsafe_shutdowns", "total_bytes_written", "total_bytes_read")
TREND_FIELDS = {**ERROR_COUNTERS, "wear_percent": "Wear (%)", "temperature_c": "Temperature (°C)",
                "power_on_hours": "Power-on hours", "total_bytes_written": "Bytes written",
                "available_spare_percent": "Available spare (%)"}


class DriveHealthStop(ValueError):
    """Preflight policy stopped the session before packaging."""


def _number(row, field):
    value = row.get(field)
    return value if type(value) is int and (field == "temperature_c" or value >= 0) else None


def assess(row):
    """Use explicit failure flags for critical stops. Treat counters as review signals."""
    critical, warnings = [], []
    if row.get("predict_failure") is True:
        critical.append("Drive reports predicted failure")
    if row.get("ata_threshold_failed") is True:
        critical.append("ATA pre-failure threshold reached")
    if row.get("health") == "Unhealthy":
        critical.append("Operating system reports an unhealthy drive")
    if _number(row, "critical_warning"):
        critical.append(f"NVMe critical warning 0x{row['critical_warning']:02x}")
    for flag, reason in (("ata_threshold_history", "Past attribute threshold violation"),
                         ("device_error_log", "Drive reports logged errors"),
                         ("self_test_errors", "Drive reports errors in its existing self-test log")):
        if row.get(flag) is True:
            warnings.append(reason)
    if row.get("health") == "Warning":
        warnings.append("Operating system reports a warning")
    for state in str(row.get("operational") or "").split(","):
        state = state.strip()
        if state in ("Predictive Failure", "Non-Recoverable Error"):
            critical.append("Operating system reports " + state)
        elif state in ("Degraded", "Stressed", "Error", "Lost Communication", "No Contact"):
            warnings.append("Operating status is " + state)
    for field, label in ERROR_COUNTERS.items():
        if _number(row, field):
            warnings.append(f"{label} {row[field]:,}")
    # Review thresholds are application heuristics, not manufacturer failure limits.
    if (_number(row, "temperature_c") or 0) >= 60:
        warnings.append(f"Elevated temperature {row['temperature_c']} °C")
    if (_number(row, "wear_percent") or 0) >= 90:
        warnings.append(f"Reported endurance used {row['wear_percent']}%")
    spare, limit = (_number(row, k) for k in ("available_spare_percent", "spare_threshold_percent"))
    if spare is not None and limit is not None and spare < limit:
        warnings.append(f"Available spare {spare}% is below the device threshold of {limit}%")
    if critical or warnings:
        return ("critical" if critical else "warning"), critical + warnings
    if row.get("predict_failure") is False:
        return "healthy", ["No failure reported by the available drive status check"]
    if row.get("health") == "Healthy":
        return "unknown", ["Operating system reports healthy. Drive failure status unavailable"]
    return "unknown", ["No usable health verdict. Write blockers or bridges can hide drive telemetry"]


def _identity(row):
    # A transient disk index alone must never associate two different media.
    serial = str(row.get("serial") or "").strip().casefold()
    if (len(serial) < 4 or len(set(serial)) == 1 or
            serial in {"unknown", "none", "n/a", "unsupported", "not available", "default string"}):
        return None
    model = str(row.get("product") or "").strip().casefold()
    size = _number(row, "size")
    # A bridge may identify the enclosure rather than the media inside it.
    if not model or not size or (row.get("bus") == "usb" and not row.get("smart_serial")):
        return None
    return hashlib.sha256(json.dumps([model, size, serial]).encode()).hexdigest()


def _prior_samples(keys, checked_at):
    """Do not instantiate HistoryStore here. Even its constructor writes to disk."""
    db_path = (application_data_dir() / "history.db").absolute()
    if not keys or not db_path.is_file():
        return {}
    # A read-only SQLite connection to a WAL database can create shared-memory
    # files. The application history normally uses rollback journals.
    if any(Path(str(db_path) + suffix).exists() for suffix in ("-wal", "-journal")):
        raise sqlite3.OperationalError("Busy history")
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
        conn.execute("PRAGMA query_only=ON")
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='drive_samples'").fetchone():
            return {}
        records = {}
        for key in keys:
            samples = []
            for stamp, state, raw in conn.execute(
                """SELECT checked_at, status, metrics FROM drive_samples
                   WHERE identity=? AND checked_at<? ORDER BY checked_at DESC LIMIT ?""",
                (key, checked_at, HISTORY_LIMIT)
            ):
                entry = json.loads(raw)
                if not isinstance(entry, dict) or state not in STATUSES or not isinstance(stamp, str):
                    continue
                samples.append({"checked_at": stamp, "status": state,
                                **{k: v for k in METRICS if (v := _number(entry, k)) is not None}})
            records[key] = samples[::-1]
        return records


def retain_samples(connection, report):
    """Append numeric observations in the packaging history transaction only."""
    samples = []
    for row in report["drives"]:
        if row.get("_identity"):
            metrics = {k: v for k in METRICS if (v := _number(row, k)) is not None}
            samples.append((row["_identity"], report["checked_at"], row["status"], json.dumps(metrics)))
    if not samples:
        return
    connection.execute("""CREATE TABLE IF NOT EXISTS drive_samples (
        identity TEXT NOT NULL, checked_at TEXT NOT NULL, status TEXT NOT NULL,
        metrics TEXT NOT NULL, PRIMARY KEY (identity, checked_at))""")
    for sample in samples:
        connection.execute("INSERT OR IGNORE INTO drive_samples VALUES (?,?,?,?)", sample)
        connection.execute("""DELETE FROM drive_samples WHERE identity=? AND checked_at NOT IN (
            SELECT checked_at FROM drive_samples WHERE identity=? ORDER BY checked_at DESC LIMIT ?)""",
                           (sample[0], sample[0], HISTORY_LIMIT))


def _changes(row):
    if not row["history"]:
        return []
    last = row["history"][-1]
    changes = []
    if last["status"] != row["status"]:
        changes.append(f"Status {last['status']} → {row['status']}")
    for key, label in TREND_FIELDS.items():
        old, new = _number(last, key), _number(row, key)
        if old is not None and new is not None and old != new:
            changes.append(f"{label} {old:,} → {new:,} ({new - old:+,})")
    return changes


def _collect(targets=None):
    checked_at = utc_now()
    warnings = []
    try:
        if targets is None:
            rows = drive_health.drives()
        else:
            ids = {key for key in targets if key}
            rows = drive_health.drives(ids=ids) if ids else []
    except (OSError, RuntimeError, ValueError, AttributeError):
        rows = []
        warnings.append("Drive telemetry could not be collected. Review local device access.")
    if targets is not None:
        inventory = {r["id"]: r for r in rows}
        rows = []
        for disk, roles in targets.items():
            if disk is None:
                for role in roles:
                    rows.append({"id": "unknown:" + role, "name": "Unresolved " + role,
                                 "roles": [role], "smart_note": "No unambiguous local disk mapping"})
            else:
                rows.append({**inventory.get(disk, {"id": disk, "name": disk,
                             "smart_note": "Mapped disk unavailable during collection"}), "roles": roles})
    rows = [dict(row) for row in rows]
    keys = Counter(_identity(row) for row in rows)
    unique = {key for key, count in keys.items() if key and count == 1}
    try:
        prior = _prior_samples(unique, checked_at)
    except (OSError, sqlite3.Error, ValueError, TypeError):
        prior = {}
        warnings.append("Local drive history is unavailable. Current readings are shown without trends.")
    for row in rows:
        row.setdefault("roles", [])
        key = _identity(row)
        if key in unique:
            row["_identity"] = key
        else:
            row["history_note"] = "No unique drive identity available for comparison."
        row["history"] = prior.get(key, [])
        row["status"], row["reasons"] = assess(row)
        if row["id"].startswith("unknown:"):
            row["reasons"] = ["No unambiguous local disk mapping. Network or virtual storage may hide the device"]
        row["changes"] = _changes(row)
        if row["status"] != "healthy":
            warnings.append(summary_line(row))
        if len(row["roles"]) > 1:
            warnings.append("Source and destination map to the same OS disk. A second copy here is not independent.")
    counts = Counter(row["status"] for row in rows)
    status = next((s for s in reversed(STATUSES) if counts[s]), "unknown")
    if not rows:
        warnings.append("No local drives were identified.")
    return {"schema": "org.forensicpack.drive-condition/v1", "version": APP_VERSION,
            "checked_at": checked_at, "status": status, "summary": {s: counts[s] for s in STATUSES},
            "count": len(rows), "drives": rows, "warnings": warnings, "scope": SCOPE}


def snapshot():
    """On-demand inventory only. Packaging must use targeted preflight instead."""
    return _collect()


def preflight(source, destination):
    """Check only mapped source volumes and destination. Never create a missing output."""
    targets = {}
    sources = source if isinstance(source, (list, tuple)) else [source]
    for path in sources or [None]:
        disk = drive_mapping.drive_id(path, allow_missing=False) if path else None
        targets[disk] = ["source"]
    targets.setdefault(drive_mapping.drive_id(destination), []).append("destination")
    return _collect(targets)


def source_volumes(items, source, selected):
    """One representative per top-level source volume, including mounted items."""
    representatives = {}
    if not selected or not items:
        representatives[source.stat().st_dev] = source
    for item in items:
        try:
            # Do not follow a link to a volume outside the selected evidence.
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode):
                representatives[None] = None
                continue
            if getattr(info, "st_file_attributes", 0) & 0x400:
                # A Windows mounted volume can have a different volume ID to
                # its parent. Other reparse points are not ordinary evidence.
                if not os.path.ismount(item):
                    representatives[None] = None
                    continue
                info = item.stat()
            representatives.setdefault(info.st_dev, item)
        except OSError:
            representatives[None] = None
    return list(representatives.values())


def summary_line(row):
    label = " + ".join(row["roles"]) or "drive"
    return f"{label.capitalize()} ({row['id']}) {row['status'].upper()} - " + ". ".join(row["reasons"])


def export_report(report, *, include_history=True):
    """Omit hardware serials, local matching keys and optionally previous readings."""
    excluded = {"serial", "smart_serial", "_identity"}
    if not include_history:
        excluded.update(("history", "changes"))
    return {**report, "drives": [{k: v for k, v in row.items() if k not in excluded} for row in report["drives"]]}


def enforce(report, policy, delete_source=False):
    if policy not in POLICIES:
        raise ValueError("Unrecognized drive health policy")
    status = report["status"]
    if (policy == "require-healthy" and status != "healthy"
            or policy == "stop-on-critical" and status == "critical"
            or delete_source and status in ("warning", "critical")):
        details = "\n".join(report["warnings"])
        raise DriveHealthStop("Drive health review required before packaging. Review the drive and preserve "
                              "the source.\n" + details)
