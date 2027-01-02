import datetime as dt
import hashlib
import json
import os
import shutil
import uuid
from pathlib import Path

from hashing import hash_file
from models import CancellationToken, FileRecord, JobCallbacks, JobConfig, ProgressEvent, ScanIssue
from utils import metadata_output_dir, split_output_parts
from version import APP_NAME, APP_VERSION


def _canonical_json(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_manifest(manifest_path: Path, key_path: Path, signature_path: Path) -> None:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    except ImportError as exc:
        raise RuntimeError("Manifest signing requires the 'cryptography' package.") from exc

    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    data = manifest_path.read_bytes()
    if isinstance(private_key, rsa.RSAPrivateKey):
        signature = private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        signature = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    else:
        raise RuntimeError(f"Unsupported signing key type: {type(private_key).__name__}")
    signature_path.write_bytes(signature)


def _checksum_name(target: Path, checksum_dir: Path) -> str:
    try:
        relative = os.path.relpath(target, checksum_dir)
    except ValueError:
        relative = str(target)
    return Path(relative).as_posix()


def create_run_metadata_dir(output_dir: Path, item_name: str) -> Path:
    """Preserve legacy records and allocate an exclusive per-job workspace."""
    root = metadata_output_dir(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    latest = root / f"{item_name}.manifest.json"
    try:
        already_versioned = bool(json.loads(latest.read_text(encoding="utf-8")).get("run_id"))
    except (OSError, ValueError, AttributeError):
        already_versioned = False
    if not already_versioned:
        legacy = [root / f"{item_name}{suffix}" for suffix in (
            ".manifest.txt", ".manifest.json", ".audit.jsonl", ".sha256",
            ".manifest.json.sig", ".certificate.pem",
        )]
        existing = [path for path in legacy if path.is_file()]
        if existing:
            history = root / "History" / uuid.uuid4().hex
            history.mkdir(parents=True, exist_ok=False)
            for path in existing:
                shutil.copy2(path, history / path.name)
    run = root / "Runs" / uuid.uuid4().hex
    run.mkdir(parents=True, exist_ok=False)
    return run


def archive_identity(path: Path) -> tuple[int, int, int, int, int]:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def hash_archive_parts(
    base_archive: Path, config: JobConfig, job_id: int | None = None,
    token: CancellationToken | None = None, callbacks: JobCallbacks | None = None,
) -> tuple[dict[Path, dict[str, str]], dict[Path, tuple[int, int, int, int, int]]]:
    """Read each volume once; always retain the package SHA256."""
    parts = split_output_parts(base_archive, config)
    if not parts:
        raise RuntimeError("No finalized archive volumes found.")
    snapshots = {part: archive_identity(part) for part in parts}
    total = max(1, sum(identity[2] for identity in snapshots.values()))
    done = 0
    hashes = {}

    def progress(count: int) -> None:
        nonlocal done
        done += count
        if callbacks is not None and job_id is not None:
            callbacks.emit_progress(ProgressEvent(job_id, "archive_hash", done, total, "Hashing archive volumes"))

    for part in parts:
        algorithms = ["SHA256"]
        if part == parts[0] and config.archive_hash_mode == "always":
            algorithms = list(dict.fromkeys([*config.hash_algorithms, "SHA256"]))
        hashes[part] = hash_file(part, algorithms, job_id=job_id, token=token, progress_cb=progress)
    validate_archive_snapshot(base_archive, config, snapshots)
    return hashes, snapshots


def validate_archive_snapshot(
    base_archive: Path, config: JobConfig,
    snapshots: dict[Path, tuple[int, int, int, int, int]],
) -> None:
    if set(split_output_parts(base_archive, config)) != set(snapshots):
        raise RuntimeError("Archive volume set changed during finalization.")
    if any(archive_identity(path) != identity for path, identity in snapshots.items()):
        raise RuntimeError("Archive changed during finalization; source must be retained.")


def write_package_sidecars(
    item_path: Path,
    base_archive: Path,
    text_manifest_source: Path,
    records: list[FileRecord],
    file_hashes: dict[Path, dict[str, str]],
    scan_issues: list[ScanIssue],
    config: JobConfig,
    content_verify: str,
    audit_log_path: Path | None,
    audit_final_hash: str,
    metadata_dir: Path | None = None,
    archive_hashes: dict[Path, dict[str, str]] | None = None,
    archive_snapshots: dict[Path, tuple[int, int, int, int, int]] | None = None,
) -> dict[str, str]:
    metadata_dir = metadata_dir or metadata_output_dir(config.output_dir)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    stem = metadata_dir / item_path.name
    text_manifest_path = stem.with_name(f"{stem.name}.manifest.txt")
    json_manifest_path = stem.with_name(f"{stem.name}.manifest.json")
    checksum_path = stem.with_name(f"{stem.name}.sha256")
    signature_path = stem.with_name(f"{stem.name}.manifest.json.sig")
    certificate_copy = stem.with_name(f"{stem.name}.certificate.pem")

    if config.retain_manifests:
        shutil.copy2(text_manifest_source, text_manifest_path)

    if archive_hashes is None or archive_snapshots is None:
        archive_hashes, archive_snapshots = hash_archive_parts(base_archive, config)
    validate_archive_snapshot(base_archive, config, archive_snapshots)
    if set(archive_hashes) != set(archive_snapshots):
        raise RuntimeError("Archive hash coverage is incomplete.")
    archive_parts = list(archive_hashes)
    archive_part_hashes = {part.name: archive_hashes[part]["SHA256"] for part in archive_parts}
    files_payload = [
        record.to_manifest_dict(file_hashes.get(record.path, {})) for record in records
    ]
    payload: dict[str, object] = {
        "schema": "org.forensicpack.package-manifest/v1",
        "run_id": metadata_dir.name if metadata_dir.parent.name == "Runs" else "",
        "tool": {"name": APP_NAME, "version": APP_VERSION},
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        "case_name": item_path.name,
        "source_item": str(item_path),
        "archive_format": config.archive_fmt,
        **({"archive_encryption": "7z-aes256-headers"} if config.protected_7z else {}),
        "compression_setting": config.compress_level_label,
        "archive_parts": archive_part_hashes,
        "content_verification": content_verify,
        "embedded_manifest": [text_manifest_source.name, hash_file(text_manifest_source, ["SHA256"])["SHA256"]]
        if config.embed_manifest_in_archive else None,
        "hash_algorithms": config.hash_algorithms,
        "case_metadata": config.case_metadata or {},
        "files": files_payload,
        "directories": getattr(records, "directories", []),
        "filesystems": getattr(records, "filesystems", {}),
        "compatibility_findings": getattr(records, "findings", []),
        "excluded_generated_items": config.excluded_generated_items,
        "inventory_complete": not scan_issues,
        "scan_issues": [issue.to_dict() for issue in scan_issues],
        "audit": {
            "path": str(audit_log_path) if audit_log_path else "",
            "final_chain_hash": audit_final_hash,
        },
        "limitations": [
            "This package is an evidence archive, not a bit-for-bit forensic image.",
            "Archive formats may not preserve all source filesystem metadata or alternate data streams.",
        ],
    }
    json_manifest_path.write_bytes(_canonical_json(payload) + b"\n")

    checksum_targets = [*archive_parts]
    if text_manifest_path.exists():
        checksum_targets.append(text_manifest_path)
    checksum_targets.append(json_manifest_path)
    if audit_log_path and audit_log_path.exists():
        checksum_targets.append(audit_log_path)
    target_hashes = [
        (archive_hashes[target]["SHA256"] if target in archive_hashes else hash_file(target, ["SHA256"])["SHA256"], target)
        for target in checksum_targets
    ]
    validate_archive_snapshot(base_archive, config, archive_snapshots)
    checksum_path.write_text(
        "\n".join(f"{digest} *{_checksum_name(target, checksum_path.parent)}" for digest, target in target_hashes) + "\n",
        encoding="utf-8",
    )

    signature_value = ""
    if config.signing_key_path:
        _sign_manifest(json_manifest_path, config.signing_key_path, signature_path)
        signature_value = str(signature_path)
        if config.signing_certificate_path:
            shutil.copy2(config.signing_certificate_path, certificate_copy)

    # Compatibility copies expose the latest successful run. The run originals
    # are never overwritten, and database/report paths point to those originals.
    latest_dir = metadata_output_dir(config.output_dir)
    if metadata_dir != latest_dir:
        for path in (text_manifest_path, json_manifest_path, audit_log_path, signature_path, certificate_copy):
            if path and path.is_file():
                temporary = latest_dir / f".{uuid.uuid4().hex}.tmp"
                shutil.copy2(path, temporary)
                temporary.replace(latest_dir / path.name)
        latest_checksum = latest_dir / checksum_path.name
        latest_checksum.write_text(
            "\n".join(f"{digest} *{_checksum_name(target, latest_dir)}" for digest, target in target_hashes) + "\n",
            encoding="utf-8",
        )

    return {
        "text_manifest": str(text_manifest_path) if text_manifest_path.exists() else "",
        "json_manifest": str(json_manifest_path),
        "checksum": str(checksum_path),
        "signature": signature_value,
        "certificate": str(certificate_copy) if certificate_copy.exists() else "",
        "manifest_sha256": hashlib.sha256(json_manifest_path.read_bytes()).hexdigest().upper(),
    }


def verify_checksum_file(checksum_path: Path, package_dir: Path | None = None) -> tuple[bool, list[str]]:
    root = package_dir or checksum_path.parent
    issues: list[str] = []
    try:
        lines = checksum_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return False, [str(exc)]
    for line in lines:
        if not line.strip():
            continue
        try:
            expected, filename = line.split(maxsplit=1)
        except ValueError:
            issues.append(f"Malformed checksum line: {line}")
            continue
        filename = filename.lstrip(" *")
        target = root / filename
        if not target.is_file():
            issues.append(f"Missing checksum target: {filename}")
            continue
        actual = hash_file(target, ["SHA256"])["SHA256"]
        if actual.upper() != expected.upper():
            issues.append(f"SHA256 mismatch: {filename}")
    return not issues, issues
