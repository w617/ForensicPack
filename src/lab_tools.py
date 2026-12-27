"""Opt-in storage diagnostics and manifest-anchored archive replication."""
import hashlib
import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path

from hashing import hash_file
from history import HistoryStore, utc_now
from models import CancellationToken, JobCancelled
from verification_center import load_record_manifest, validate_record_metadata, _part_name
from utils import application_data_dir


def _identity(path):
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return str(path)


def benchmark_storage(folder: Path, mib: int = 64, *, token=None):
    """Bounded synthetic write/fsync, sequential read, and SHA256 read benchmark."""
    token = token or CancellationToken()
    folder = Path(folder).resolve(strict=True)
    if not folder.is_dir() or not 1 <= mib <= 512:
        raise ValueError("Choose an existing scratch directory and a size of 1–512 MiB.")
    total = mib * 1048576
    if shutil.disk_usage(folder).free < total + 64 * 1048576:
        raise ValueError("Insufficient free scratch space for benchmark.")
    block = os.urandom(min(total, 4 * 1048576))
    times = {}
    with tempfile.TemporaryDirectory(prefix="ForensicPack_benchmark_", dir=folder) as work:
        path = Path(work) / "synthetic.bin"
        started = time.monotonic()
        with path.open("xb") as handle:
            for offset in range(0, total, len(block)):
                token.raise_if_requested(0)
                handle.write(block[:min(len(block), total - offset)])
            handle.flush()
            os.fsync(handle.fileno())
        times["write_fsync"] = time.monotonic() - started
        started = time.monotonic()
        with path.open("rb") as handle:
            while handle.read(4 * 1048576):
                token.raise_if_requested(0)
        times["read"] = time.monotonic() - started
        started = time.monotonic()
        digest = hash_file(path, ["SHA256"], job_id=0, token=token)["SHA256"]
        times["sha256_read"] = time.monotonic() - started
    result = {"schema": "org.forensicpack.storage-benchmark/v1", "status": "pass",
              "checked_utc": utc_now(), "folder": str(folder), "bytes": total,
              "seconds": times, "mib_per_second": {key: round(mib / max(value, 1e-9), 2)
                                                   for key, value in times.items()},
              "sha256": digest,
              "limitations": "Synthetic repeated block; read results may reflect OS cache. Not a raw disk or compression benchmark. Use writable scratch storage only."}
    path = application_data_dir() / "Benchmarks" / f"{uuid.uuid4().hex}.json"
    result["report_path"] = _write_json(path, result)
    return result


def replicate_run(run_id: str, destinations: list[Path], *, archive_dir=None, token=None, store=None, resume=False):
    """Copy exact manifest volumes into new per-attempt folders, never replace existing files."""
    store = store or HistoryStore()
    token = token or CancellationToken()
    row = store.get(run_id)
    payload = load_record_manifest(row)
    validate_record_metadata(row, payload)
    if row["status"] not in {"success", "warning"} or payload.get("content_verification") != "PASS":
        raise ValueError("Replication requires a completed package with passing member verification.")
    parts = payload.get("archive_parts", {})
    if not parts or not destinations:
        raise ValueError("Archive volumes and at least one destination are required.")
    root = Path(archive_dir or Path(row["archive_path"]).parent).resolve(strict=True)
    if any(p.name.startswith((".fp-transfer-", ".fp-publish-", ".fp-stage-")) and p.name.endswith(".partial")
           for p in (root, *root.parents)):
        raise ValueError("A staging folder cannot be used as a delivery source")
    names = [_part_name(name) for name in sorted(parts)]
    if names[0].endswith(".001"):
        actual = {p.name for p in root.iterdir() if p.name.startswith(names[0][:-3]) and p.is_file()}
        if actual != set(names):
            raise ValueError("Missing or unexpected archive volumes.")
    sources = {name: root / name for name in names}
    if any(path.is_symlink() or not path.is_file() for path in sources.values()):
        raise ValueError("Archive volumes must be existing regular, non-symlink files.")
    snapshots = {name: _identity(path) for name, path in sources.items()}
    total = sum(value[2] for value in snapshots.values())
    targets = list(dict.fromkeys(Path(path).resolve(strict=True) for path in destinations))
    evidence_root = Path(row["source_path"]).resolve()
    records_root = Path(row["run_dir"]).resolve()
    for target in targets:
        if (not target.is_dir() or target == root or target == evidence_root or evidence_root in target.parents
                or target == records_root or records_root in target.parents):
            raise ValueError(f"Choose a separate delivery directory outside source evidence and retained records: {target}")
    attempt = uuid.uuid4().hex
    report = {"schema": "org.forensicpack.replication/v1", "run_id": run_id,
              "checked_utc": utc_now(), "archive_dir": str(root), "bytes_per_destination": total,
              "original_status": row["status"], "original_scan_issues": len(payload.get("scan_issues", [])),
              "scope": "Copied volume SHA256 values match the retained manifest; original source was not re-examined.",
              "destinations": []}
    for target in targets:
        if token.state_for(0):
            report["destinations"].append({"destination": str(target), "status": "cancelled"})
            continue
        entry = {"destination": str(target), "status": "failed", "volumes": {}}
        report["destinations"].append(entry)
        stage = None
        try:
            if resume:
                from resumable import resume_delivery
                resume_delivery(target, sources, parts, row, token, entry)
                continue
            if shutil.disk_usage(target).free < total:
                raise ValueError("Insufficient free space.")
            stage = Path(tempfile.mkdtemp(prefix=f"ForensicPack_{attempt}_partial_", dir=target))
            for name, source in sources.items():
                token.raise_if_requested(0)
                if _identity(source) != snapshots[name]:
                    raise ValueError(f"Archive changed before copying: {name}")
                digest = hashlib.sha256()
                with source.open("rb") as src, (stage / name).open("xb") as dst:
                    while True:
                        token.raise_if_requested(0)
                        block = src.read(4 * 1048576)
                        if not block:
                            break
                        digest.update(block)
                        dst.write(block)
                    dst.flush()
                    os.fsync(dst.fileno())
                expected = parts[name].upper()
                if digest.hexdigest().upper() != expected or _identity(source) != snapshots[name]:
                    raise ValueError(f"Source archive SHA256 mismatch or mutation: {name}")
                actual = hash_file(stage / name, ["SHA256"], job_id=0, token=token)["SHA256"]
                if actual != expected:
                    raise ValueError(f"Destination archive SHA256 mismatch: {name}")
                entry["volumes"][name] = actual
            token.raise_if_requested(0)
            if any(_identity(path) != snapshots[name] for name, path in sources.items()):
                raise ValueError("Source archive set changed during replication.")
            # Unique final path; publish the whole verified set together.
            final = target / f"ForensicPack_{attempt}_{uuid.uuid4().hex}"
            if final.exists():
                raise FileExistsError(final)
            stage.rename(final)
            stage = None
            entry.update(status="pass", archive_dir=str(final))
        except JobCancelled:
            entry.update(status="cancelled", message="Replication cancelled.")
        except (OSError, ValueError, RuntimeError) as exc:
            entry["message"] = str(exc)
        finally:
            if stage is not None:
                try:
                    shutil.rmtree(stage)
                except OSError as exc:
                    entry["cleanup_warning"] = f"Incomplete folder retained: {stage}: {exc}"
    report["status"] = ("pass" if all(e["status"] == "pass" for e in report["destinations"])
                        else "cancelled" if token.state_for(0) else "failed")
    path = records_root / "Replication" / f"{attempt}.json"
    report["report_path"] = _write_json(path, report)
    return report
