import datetime as dt
import shutil
import tempfile
from transfer import publish_new
from publication import Publication, lease_for
import pack_guard
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Literal

from archivers import create_archive, verify_archive
from audit import AuditLogger
from history import HistoryStore
from content_verification import verify_archive_member_hashes
from forensic_inventory import build_forensic_inventory, write_forensic_manifest
from hashing import hash_file
from models import (
    CancellationToken,
    JobCallbacks,
    JobCancelled,
    JobConfig,
    JobResult,
    JobSkipped,
    ProgressEvent,
    RuntimeState,
    summarize_job_results,
)
from safety import classify_source_items, output_collisions, preflight_session
from sidecars import (create_run_metadata_dir, hash_archive_parts, validate_archive_snapshot,
                      verify_checksum_file, write_package_sidecars)
from package_validation import resume_validation_error, source_snapshot_error
from source_retirement import retire_verified_source
from state_db import StateStore, open_state_store
from utils import (
    ARCHIVE_FORMATS,
    ARCHIVE_HASH_MODES,
    SCAN_MODES,
    SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL,
    THREAD_STRATEGIES,
    archive_suffix,
    cleanup_partial_outputs,
    expected_archive_path,
    is_relative_to,
    metadata_output_dir,
    normalize_hash_algorithms,
    output_size_bytes,
    resolve_state_db_path,
    safe_resolve,
    select_worker_count,
    session_profile_key,
    split_entry_path,
    split_output_parts,
    system_info,
)
from version import APP_NAME, APP_VERSION


def _now_iso() -> str:
    return dt.datetime.now().isoformat(timespec="seconds")


def _default_result(item_path: Path, config: JobConfig) -> JobResult:
    return JobResult(
        case_name=item_path.name,
        format=config.archive_fmt,
        start_time=_now_iso(),
        end_time="",
        file_count=0,
        source_size=0,
        archive_path="",
        archive_size=0,
        verify="FAILED",
        status="failed",
    )


def _result_from_resume_row(row: sqlite3.Row, config: JobConfig) -> JobResult:
    warnings = ["Resume revalidated the saved manifest, every archive volume, and current source SHA256 values."]
    if row["warning_text"]:
        warnings.insert(0, row["warning_text"])
    return JobResult(
        case_name=row["case_name"],
        format=config.archive_fmt,
        start_time=row["updated_at"],
        end_time=row["updated_at"],
        file_count=row["file_count"] or "Skipped",
        source_size=row["source_size"] or "Skipped",
        archive_path=row["archive_path"] or "",
        archive_size=row["archive_size"] or 0,
        verify="SKIPPED (Resume Preserved)",
        status="skipped",
        warnings=warnings,
        manifest_path=row["manifest_path"] or "",
        external_manifest_json=row["manifest_json_path"] or "",
        content_verify="PASS",
        run_id=Path(row["manifest_json_path"]).parent.name if row["manifest_json_path"] else "",
    )


def validate_config(config: JobConfig) -> None:
    if not config.source_dir.is_dir():
        raise ValueError(f"Source directory not found: {config.source_dir}")
    if config.protected_7z and (not config.password or not config.stream_7z or config.skip_existing
                                or config.resume_enabled):
        raise ValueError("Protected packaging requires a new encrypted archive and streaming verification")
    if config.stream_7z:
        if config.archive_fmt != "7z" or config.split_enabled or not config.verify_member_hashes or config.delete_source:
            raise ValueError("Streaming requires single-volume 7z, member verification and source retention")
        from importlib.util import find_spec
        if find_spec("py7zr") is None:
            raise ValueError("Streaming requires the optional requirements-7z.txt packages")
    if config.archive_fmt not in ARCHIVE_FORMATS:
        raise ValueError(f"Unsupported archive format: {config.archive_fmt}")
    if config.compress_level_label in (SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL) and config.archive_fmt != "ZIP":
        raise ValueError("Smart or Adaptive ZIP compression is only supported for ZIP archives.")
    config.hash_algorithms = normalize_hash_algorithms(config.hash_algorithms)
    if config.verify_member_hashes and "SHA256" not in config.hash_algorithms:
        config.hash_algorithms.append("SHA256")
    if config.password and config.archive_fmt in {"ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST"}:
        raise ValueError(f"Password protection is only supported for 7z archives, not {config.archive_fmt}.")
    if config.scan_mode not in SCAN_MODES:
        raise ValueError(f"Unsupported scan mode: {config.scan_mode}")
    if config.scan_error_mode not in {"strict", "best-effort"}:
        raise ValueError(f"Unsupported scan error mode: {config.scan_error_mode}")
    if config.archive_hash_mode not in ARCHIVE_HASH_MODES:
        raise ValueError(f"Unsupported archive hash mode: {config.archive_hash_mode}")
    if config.thread_strategy not in THREAD_STRATEGIES:
        raise ValueError(f"Unsupported thread strategy: {config.thread_strategy}")
    if config.progress_interval_ms < 0:
        raise ValueError("Progress interval must be >= 0.")
    if config.split_enabled and config.split_size_str:
        try:
            split_value = float(config.split_size_str)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid split size: {config.split_size_str!r}.") from exc
        if not (0.1 <= split_value <= 100_000):
            raise ValueError(f"Split size {split_value} GB is out of range [0.1, 100000].")

    source = safe_resolve(config.source_dir)
    output = safe_resolve(config.output_dir)
    if source != output:
        if is_relative_to(output, source):
            raise ValueError("Output directory cannot be inside source directory.")
        if is_relative_to(source, output):
            raise ValueError("Source directory cannot be inside output directory.")
    if config.signing_key_path and not config.signing_key_path.is_file():
        raise ValueError(f"Signing key not found: {config.signing_key_path}")
    if config.signing_certificate_path and not config.signing_certificate_path.is_file():
        raise ValueError(f"Signing certificate not found: {config.signing_certificate_path}")
    if config.seven_zip_path and not config.seven_zip_path.is_file():
        raise ValueError(f"Configured 7-Zip executable not found: {config.seven_zip_path}")


def report_paths(output_dir: Path) -> tuple[Path, Path, Path, Path]:
    metadata_dir = metadata_output_dir(output_dir)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    stem = metadata_dir / f"ForensicPack_Report_{stamp}"
    return (
        stem.with_suffix(".txt"),
        stem.with_suffix(".csv"),
        stem.with_suffix(".json"),
        stem.with_suffix(".pdf"),
    )


def write_reports(paths: tuple[Path, Path, Path, Path], results: list[JobResult], config: JobConfig) -> None:
    from reporting import write_report_csv, write_report_json, write_report_pdf, write_report_txt

    txt_path, csv_path, json_path, pdf_path = paths
    info = system_info()
    write_report_txt(txt_path, results, config, info)
    write_report_csv(csv_path, results, config)
    if config.report_json:
        write_report_json(json_path, results, config, info)
    if config.report_pdf:
        write_report_pdf(pdf_path, results, config, info)


def _process_single_item(
    job_id: int,
    item_path: Path,
    config: JobConfig,
    token: CancellationToken,
    runtime: RuntimeState,
    callbacks: JobCallbacks,
    session_key: str | None = None,
    state_store: StateStore | None = None,
) -> JobResult:
    monotonic_start = time.monotonic()
    result = _default_result(item_path, config)
    result.start_time = _now_iso()
    terminal_state: str | None = None

    metadata_dir = metadata_output_dir(config.output_dir)
    metadata_dir.mkdir(parents=True, exist_ok=True)
    expected_archive = expected_archive_path(item_path, config.output_dir, config.archive_fmt)
    existing_verify_path = split_entry_path(expected_archive, config)
    if lease_for(expected_archive).exists():
        raise ValueError(f"Concurrent or interrupted publication requires review: {lease_for(expected_archive)}")
    if config.skip_existing and not config.resume_enabled and existing_verify_path.exists():
        if verify_archive(existing_verify_path, config.archive_fmt, callbacks, job_id=job_id, token=token,
                          **({"password": config.password} if config.password else {})):
            result.end_time = _now_iso()
            result.file_count = "Skipped"
            result.source_size = "Skipped"
            result.archive_path = str(existing_verify_path)
            result.archive_size = output_size_bytes(expected_archive, config)
            result.content_verify = "NOT CHECKED (STRUCTURE ONLY)"
            result.verify = "SKIPPED (Verified Existing)"
            result.status = "skipped"
            result.warnings.append("Existing archive passed structure checks only. Source comparison skipped by policy.")
            callbacks.log_cb(f"[SKIPPED] {item_path}: {result.warnings[0]}", "#d29922")
            if callbacks.item_status_cb:
                callbacks.item_status_cb(job_id, "skipped")
            return result

    if callbacks.item_status_cb:
        callbacks.item_status_cb(job_id, "running")
    callbacks.log_cb(f"  [START] {item_path.name}", "#58a6ff")

    metadata_dir = create_run_metadata_dir(config.output_dir, item_path.name)
    result.run_id = metadata_dir.name
    history = HistoryStore()
    history.begin(result.run_id, metadata_dir, item_path, existing_verify_path, config)
    final_manifest_name = f"{item_path.name}.manifest.txt"
    temp_manifest = metadata_dir / f"tmp_{job_id}_{item_path.name}_manifest.txt"
    temp_archive = config.output_dir / f"{item_path.name}{archive_suffix(config.archive_fmt)}.partial"
    owns_partial = False
    staging = None
    publication = None
    temp_verify_path = split_entry_path(temp_archive, config)
    final_verify_path = split_entry_path(expected_archive, config)
    item_audit_path = metadata_dir / f"{item_path.name}.audit.jsonl"
    audit = AuditLogger(item_audit_path, enabled=config.audit_log)
    result.audit_log_path = str(item_audit_path) if config.audit_log else ""

    phase = "Inventory"
    try:
        from recovery import mark, fingerprint, committed
        publication = Publication(expected_archive, item_path, config, metadata_dir)
        audit.record("job_started", run_id=metadata_dir.name, source=str(item_path), output=str(expected_archive), format=config.archive_fmt)
        if config.drive_condition:
            audit.record("drive_condition", **config.drive_condition)
        token.raise_if_requested(job_id)
        phase_started = time.monotonic()
        records, _total_size, scan_issues = build_forensic_inventory(
            item_path,
            job_id,
            token,
            callbacks,
            scan_mode=config.scan_mode,
            scan_error_mode=config.scan_error_mode,
        )
        result.scan_issues = scan_issues
        phase = "Filesystem compatibility"
        destination = pack_guard.review(records, item_path, config, result, callbacks, _total_size, temp_manifest.name)
        audit.record("compatibility_checked", volumes=getattr(records, "filesystems", {}),
                     findings=getattr(records, "findings", []), excluded=config.excluded_generated_items)
        pack_guard.unchanged(records, config, item_path, token, job_id)
        phase = "Source hashing"
        mark(history, result.run_id, "hashing")
        audit.record("inventory_completed", file_count=len(records), scan_issue_count=len(scan_issues))

        result.phase_seconds["inventory"] = time.monotonic() - phase_started
        callbacks.log_cb(f"  [PHASE] {item_path.name}: inventory {result.phase_seconds['inventory']:.1f}s", "#8b949e")
        phase_started = time.monotonic()
        file_count, source_size, file_hashes = write_forensic_manifest(
            item_path,
            temp_manifest,
            records,
            config.hash_algorithms,
            config.case_metadata,
            job_id,
            token,
            callbacks,
            config.hash_threads,
            scan_issues,
        )
        pack_guard.unchanged(records, config, item_path, token, job_id)
        binding = fingerprint(records, file_hashes) if not scan_issues else None
        if config.recovery_parent:
            if not binding or (config.recovery_binding and config.recovery_binding != binding):
                raise ValueError("Source differs from the interrupted job checkpoint")
            audit.record("restarted_from", parent=config.recovery_parent, prior_hash=bool(config.recovery_binding))
        mark(history, result.run_id, "compression", binding)
        result.file_count = file_count
        result.source_size = source_size
        audit.record("source_hashed", algorithms=config.hash_algorithms, bytes=source_size)

        if state_store and session_key:
            state_store.update_job(
                session_key,
                item_path,
                "manifested",
                verify="IN_PROGRESS",
                manifest_path=str(metadata_dir / final_manifest_name),
                file_count=file_count,
                source_size=source_size,
            )

        result.phase_seconds["source_hash"] = time.monotonic() - phase_started
        if config.dry_run:
            retained = metadata_dir / final_manifest_name
            if config.retain_manifests:
                shutil.copy2(temp_manifest, retained)
                result.manifest_path = str(retained)
            result.verify = "DRY-RUN"
            result.status = "warning" if scan_issues or result.warnings else "success"
            if result.warnings:
                result.verify = "DRY-RUN WITH WARNINGS"
            if scan_issues:
                result.verify = "DRY-RUN WITH WARNINGS"
                result.warnings.append(f"{len(scan_issues)} path(s) could not be fully inventoried.")
            terminal_state = "warning" if result.status == "warning" else "done"
            audit.record("dry_run_completed", status=result.status)
            return result

        callbacks.log_cb(f"  [PHASE] {item_path.name}: source hashing {result.phase_seconds['source_hash']:.1f}s", "#8b949e")
        phase_started = time.monotonic()
        token.raise_if_requested(job_id)
        phase = "Archive creation"
        # A retained partial from a previous attempt must not be overwritten
        # or removed by this job. Exclusive destination access remains required.
        if temp_archive.exists() or temp_archive.is_symlink() or any(temp_archive.parent.glob(temp_archive.name + ".*")):
            raise ValueError(f"Existing partial archive retained for review: {temp_archive}")
        staging = tempfile.TemporaryDirectory(dir=config.output_dir, prefix=".fp-stage-", suffix=".partial")
        temp_archive = Path(staging.name) / temp_archive.name
        temp_verify_path = split_entry_path(temp_archive, config)
        owns_partial = True
        create_archive(
            job_id,
            item_path,
            records,
            temp_manifest,
            config,
            token,
            runtime,
            callbacks,
            temp_archive,
        )
        pack_guard.check_volumes(temp_archive, config, destination)
        phase = "Member verification"
        mark(history, result.run_id, "verification")
        audit.record("archive_created", temporary_archive=str(temp_verify_path))
        callbacks.emit_progress(ProgressEvent(job_id, "verify", 0, 1, f"Verifying {item_path.name}"))
        elapsed = max(time.monotonic() - phase_started, 0.001)
        result.phase_seconds["archive"] = elapsed
        callbacks.log_cb(f"  [PHASE] {item_path.name}: archive creation {elapsed:.1f}s ({source_size / elapsed / 1048576:.1f} MiB/s)", "#8b949e")
        phase_started = time.monotonic()
        combined_zip = config.archive_fmt == "ZIP" and config.verify_member_hashes
        # The in-process protected reader validates the encrypted header, structure,
        # inventory and hashes together. Never pass its password to a subprocess.
        if not combined_zip and not config.protected_7z:
            if not verify_archive(temp_verify_path, config.archive_fmt, callbacks, job_id=job_id, token=token,
                                  **({"password": config.password} if config.password else {})):
                raise RuntimeError("Archive structural verification failed.")
            audit.record("archive_structure_verified")

        if config.verify_member_hashes:
            member_ok, member_detail, member_count = verify_archive_member_hashes(
                temp_verify_path,
                records,
                file_hashes,
                config,
                token,
                callbacks,
                job_id,
                algorithm="SHA256",
                embedded=(temp_manifest.name, hash_file(temp_manifest, ["SHA256"])["SHA256"])
                if config.embed_manifest_in_archive else None,
            )
            # A true return with no actual member checks must never become PASS.
            if member_ok and (not records or member_count != len(records)):
                member_ok = False
                member_detail = "Member verification did not cover the complete source inventory."
            result.archive_member_count = member_count
            result.content_verify = "PASS" if member_ok else f"FAILED: {member_detail}"
            audit.record("archive_member_hashes_verified", passed=member_ok, detail=member_detail)
            if not member_ok:
                raise RuntimeError(f"Archive member hash verification failed: {member_detail}")
            if combined_zip:
                callbacks.log_cb("  ZIP integrity and member SHA256 checks: PASSED", "#3fb950")
                audit.record("archive_structure_verified", method="combined_zip_crc_and_sha256")
            elif config.protected_7z:
                audit.record("archive_structure_verified", method="encrypted_7z_header_and_member_sha256")
        else:
            result.content_verify = "SKIPPED BY POLICY"
            result.warnings.append("Archive member hash verification was disabled.")

        result.phase_seconds["verify"] = time.monotonic() - phase_started
        callbacks.log_cb(f"  [PHASE] {item_path.name}: verification {result.phase_seconds['verify']:.1f}s", "#8b949e")
        token.raise_if_requested(job_id)
        phase = "Publication"
        if not config.delete_source:
            pack_guard.unchanged(records, config, item_path, token, job_id)
        mark(history, result.run_id, "publication")
        publication.start(temp_archive, publish_new)
        owns_partial = False
        if publication.old:
            audit.record("previous_archive_preservation_planned", directory=str(publication.preserved),
                         volumes=[p.name for p in publication.old])
        phase = "Archive hashing"
        if state_store and session_key:
            state_store.replace_parts(session_key, item_path, split_output_parts(expected_archive, config))
        result.archive_path = str(final_verify_path)
        result.archive_size = output_size_bytes(expected_archive, config)

        phase_started = time.monotonic()
        callbacks.log_cb(f"  Hashing finalized archive volumes: {item_path.name}", "#8b949e")
        archive_hashes, archive_snapshots = hash_archive_parts(expected_archive, config, job_id, token, callbacks)
        elapsed = max(time.monotonic() - phase_started, 0.001)
        result.phase_seconds["archive_hash"] = elapsed
        phase_started = time.monotonic()
        callbacks.log_cb(f"  [PHASE] {item_path.name}: archive hashing {elapsed:.1f}s ({result.archive_size / elapsed / 1048576:.1f} MiB/s)", "#8b949e")
        if config.archive_hash_mode == "always" and config.hash_algorithms:
            result.hashes = {algorithm: archive_hashes[final_verify_path][algorithm] for algorithm in config.hash_algorithms}
        elif config.archive_hash_mode == "always":
            result.warnings.append("Archive hash skipped: no hash algorithms selected.")
        else:
            result.warnings.append("Archive hash skipped by policy.")
        audit.record("archive_finalized", archive=str(final_verify_path), size=result.archive_size, hashes=result.hashes)

        deletion_block = None
        if config.delete_source:
            if scan_issues or result.warnings:
                deletion_block = "Packaging has unresolved scan issues or warnings."
            elif result.content_verify != "PASS" or result.archive_member_count != len(records) or not records:
                deletion_block = "Complete archived-member SHA256 verification is required."
            elif runtime.retirement_halted:
                deletion_block = "Source retirement halted after an earlier failure in this session."
            audit.record("source_deletion_check", allowed=deletion_block is None, reason=deletion_block or "",
                         scope="Initial prerequisites; final source revalidation recorded separately.")
            if deletion_block:
                result.warnings.append(f"Source retained: {deletion_block}")

        audit.record("package_completed", scan_issue_count=len(scan_issues))
        phase = "Package metadata"
        mark(history, result.run_id, "metadata")
        publication.protect_metadata()
        sidecars = write_package_sidecars(
            item_path,
            expected_archive,
            temp_manifest,
            records,
            file_hashes,
            scan_issues,
            config,
            result.content_verify,
            item_audit_path if config.audit_log else None,
            audit.final_hash,
            metadata_dir=metadata_dir,
            archive_hashes=archive_hashes,
            archive_snapshots=archive_snapshots,
        )
        validate_archive_snapshot(expected_archive, config, archive_snapshots)
        token.raise_if_requested(job_id)
        if config.recovery_signer:
            from recovery_protection import verify_signature
            verify_signature(sidecars["json_manifest"], config.recovery_trusted_key, config.recovery_signer)
        phase = "Publication"
        if not config.delete_source:
            pack_guard.unchanged(records, config, item_path, token, job_id)
        publication.commit()
        if publication.old:
            result.previous_archive_dir = str(publication.preserved)
            callbacks.log_cb(f"[PRESERVE] Previous archive: {publication.preserved}", "#58a6ff")
        committed(history, result, sidecars)
        result.manifest_path = sidecars["text_manifest"]
        result.external_manifest_json = sidecars["json_manifest"]
        result.checksum_path = sidecars["checksum"]
        result.signature_path = sidecars["signature"]

        result.verify = "PASS"
        result.status = "success"
        if scan_issues or result.warnings:
            result.verify = "PASS WITH WARNINGS"
            result.status = "warning"
        if scan_issues:
            result.verify = "PARTIAL (SCAN OMISSIONS)"
            result.warnings.append(f"{len(scan_issues)} path(s) could not be fully inventoried. See manifest.")

        result.phase_seconds["finalization"] = time.monotonic() - phase_started
        if config.delete_source and deletion_block:
            result.verify = "PARTIAL (SOURCE RETAINED)" if scan_issues else "PASS WITH WARNINGS (SOURCE RETAINED)"
            result.status = "warning"
            result.retirement = {"status": "blocked", "error": deletion_block}
        if config.delete_source and not deletion_block:
            retirement_started = time.monotonic()
            with runtime.retirement_lock:
                if runtime.retirement_halted:
                    result.retirement = {"status": "blocked", "error": "Source retirement halted after an earlier failure in this session."}
                else:
                    callbacks.emit_progress(ProgressEvent(job_id, "delete", 0, 1, f"Checking source retirement: {item_path.name}"))

                    def validate_retirement():
                        reason = source_snapshot_error(
                            item_path, [record.to_manifest_dict(file_hashes.get(record.path, {})) for record in records],
                            token, callbacks, job_id, getattr(records, "directories", None),
                        )
                        if reason:
                            return reason
                        validate_archive_snapshot(expected_archive, config, archive_snapshots)
                        return None

                    # Hold the policy write reservation through the optional retirement operation.
                    from lifecycle import retirement_guard
                    try:
                        with retirement_guard((config.case_metadata or {}).get("Case ID", "")) as policy_block:
                            if policy_block:
                                result.retirement = {"status": "blocked", "error": policy_block}
                            else:
                                result.retirement = retire_verified_source(
                                    item_path, records, metadata_dir / "source-retirement.jsonl",
                                    token, job_id, validate_retirement,
                                )
                    except (OSError, ValueError, sqlite3.Error) as exc:
                        result.retirement = {"status": "blocked", "error": f"Policy unavailable: {exc}"}
                    if result.retirement["status"] != "complete":
                        runtime.retirement_halted = True
                        callbacks.log_cb("  [SAFETY] Further source retirement halted for this session; packaging may continue.", "#d29922")
                if result.retirement["status"] == "complete":
                    callbacks.emit_progress(ProgressEvent(job_id, "delete", 1, 1, f"Source retirement complete: {item_path.name}"))
                else:
                    partial = result.retirement["status"] == "partial"
                    result.verify = "PASS WITH WARNINGS (SOURCE PARTLY REMOVED)" if partial else "PASS WITH WARNINGS (SOURCE RETAINED)"
                    result.status = "warning"
                    result.warnings.append(
                        f"Archive verified; source retirement {result.retirement['status']}; "
                        f"{result.retirement.get('removed_files', 0)} file(s) removed. "
                        f"Path: {result.retirement.get('failed_path', str(item_path))}. {result.retirement.get('error', '')}"
                    )
            result.phase_seconds["retirement"] = time.monotonic() - retirement_started

        slowest = max(result.phase_seconds, key=lambda phase: result.phase_seconds[phase])
        callbacks.log_cb(f"  [PERF] {item_path.name}: slowest measured phase {slowest} "
                         f"({result.phase_seconds[slowest]:.1f}s; not a hardware diagnosis)", "#8b949e")
        for warning in result.warnings:
            callbacks.log_cb(f"  [WARN] {item_path.name}: {warning}", "#d29922")
        terminal_state = "warning" if result.status == "warning" else "done"
        if result.warnings and callbacks.item_failure_cb:
            callbacks.item_failure_cb(job_id, " | ".join(result.warnings))
        callbacks.emit_progress(ProgressEvent(job_id, "done", 1, 1, f"Completed {item_path.name}"))
        callbacks.log_cb(
            f"  [DONE] {item_path.name} ({result.verify})",
            "#d29922" if result.status == "warning" else "#3fb950",
        )
        if state_store and session_key:
            state_store.update_job(
                session_key,
                item_path,
                "completed",
                verify=result.verify,
                archive_path=result.archive_path,
                manifest_path=result.manifest_path,
                manifest_json_path=result.external_manifest_json,
                manifest_sha256=sidecars["manifest_sha256"],
                file_count=file_count,
                source_size=source_size,
                archive_size=result.archive_size,
                warning_text=" | ".join(result.warnings),
            )
        return result
    except JobSkipped:
        runtime.kill_process(job_id)
        if owns_partial:
            cleanup_partial_outputs(temp_archive)
        terminal_state = "skipped"
        result.verify = "SKIPPED"
        result.status = "skipped"
        result.warnings.append("Job skipped by operator.")
        audit.record("job_skipped")
        return result
    except JobCancelled:
        runtime.kill_process(job_id)
        if owns_partial:
            cleanup_partial_outputs(temp_archive)
        terminal_state = "cancelled"
        result.verify = "CANCELLED"
        result.status = "cancelled"
        result.warnings.append("Job cancelled by operator.")
        audit.record("job_cancelled")
        return result
    except (OSError, RuntimeError, ValueError, EOFError, sqlite3.Error) as exc:
        if not pack_guard.event(callbacks, phase, exc, getattr(exc, "filename", None) or item_path,
                                result.run_id, private=bool(config.password)):
            result.warnings.append("Exception history unavailable. Review the audit log.")
        runtime.kill_process(job_id)
        if owns_partial:
            cleanup_partial_outputs(temp_archive)
        terminal_state = "error"
        result.verify = "FAILED"
        result.status = "failed"
        result.warnings.append(str(exc))
        audit.record("job_failed", error_type=type(exc).__name__, error=str(exc))
        callbacks.log_cb(f"  [ERROR] {item_path.name}: {exc}", "#f85149")
        if callbacks.item_failure_cb:
            callbacks.item_failure_cb(job_id, str(exc))
        if state_store and session_key:
            state_store.update_job(
                session_key,
                item_path,
                "failed",
                verify=result.verify,
                warning_text=" | ".join(result.warnings),
                error_text=str(exc),
            )
        return result
    finally:
        if publication is not None:
            try:
                publication.finish()
            except (OSError, ValueError) as exc:
                pack_guard.event(callbacks, "Publication recovery", exc, publication.lease, result.run_id, severity="critical")
                result.warnings.append(f"Publication recovery required at {publication.lease}: {exc}")
                result.status = "failed"
                result.verify = "FAILED (PUBLICATION REVIEW REQUIRED)"
                terminal_state = "error"
        if staging is not None:
            try:
                staging.cleanup()
            except OSError as exc:
                pack_guard.event(callbacks, "Staging cleanup", exc, temp_archive, result.run_id)
                result.warnings.append(f"Staging cleanup failed: {exc}")
                if result.status == "success":
                    result.status = "warning"
                    result.verify = "PASS WITH WARNINGS"
                    terminal_state = "warning"
        if temp_manifest.exists():
            try:
                temp_manifest.unlink()
            except OSError as exc:
                pack_guard.event(callbacks, "Manifest cleanup", exc, temp_manifest, result.run_id)
                result.warnings.append(f"Manifest cleanup failed: {exc}")
                if result.status == "success":
                    result.status, result.verify, terminal_state = "warning", "PASS WITH WARNINGS", "warning"
        result.end_time = _now_iso()
        result.elapsed_seconds = time.monotonic() - monotonic_start
        try:
            history.finish(result)
        except (OSError, sqlite3.Error) as exc:
            if result.status == "success":
                result.status = "warning"
                result.verify = "PASS WITH WARNINGS (HISTORY INCOMPLETE)"
                terminal_state = "warning"
            pack_guard.event(callbacks, "Job history", exc, item_path, result.run_id)
            result.warnings.append(f"Could not update job history: {exc}")
            callbacks.log_cb(f"  [WARN] Could not update job history: {exc}", "#d29922")
        token.clear_skip(job_id)
        if callbacks.item_status_cb and terminal_state:
            callbacks.item_status_cb(job_id, terminal_state)


def run_session(config: JobConfig, callbacks: JobCallbacks, token: CancellationToken | None = None) -> list[JobResult]:
    try:
        pack_guard.check_storage(config)
    except (OSError, ValueError) as exc:
        # Opening the history store here could itself alter a selected source.
        exc._fp_recorded = True
        callbacks.log_cb(f"[BLOCKED] {exc} Local history was not opened.", "#f85149")
        raise
    try:
        return _run_session(config, callbacks, token)
    except Exception as exc:
        from drive_review import DriveHealthStop
        if isinstance(exc, DriveHealthStop):
            pack_guard.event(callbacks, "Drive health", exc, config.source_dir, code="DRIVE_STOP",
                             state="blocked", severity="critical",
                             action="Review the source and destination in Drive Health Center.")
        else:
            pack_guard.event(callbacks, "Packaging session", exc, getattr(exc, "filename", None) or config.source_dir,
                             private=bool(config.password))
        raise


def _run_session(
    config: JobConfig, callbacks: JobCallbacks, token: CancellationToken | None = None
) -> list[JobResult]:
    validate_config(config)
    token = token or CancellationToken()
    runtime = RuntimeState()
    callbacks.progress_interval_ms = config.progress_interval_ms
    callbacks.reset_progress()
    config.drive_condition = {}
    config.preflight_warnings = []

    # Workers own their partial outputs. Cancellation is cooperative and child
    # runners kill/reap their own processes before job-scoped cleanup.
    items, excluded = classify_source_items(config.source_dir, config)
    items, excluded = pack_guard.select(items, excluded, config, callbacks)
    # Resolve the actual selected volumes before output creation, recursive
    # space estimation, resume validation, hashing or archive workers.
    from drive_review import enforce, export_report, preflight, source_volumes, summary_line
    callbacks.status_cb("Checking source and destination drive health ...")
    sources = source_volumes(items, config.source_dir, config.selected_item_names is not None)
    review = preflight(sources, config.output_dir)
    config.drive_condition = export_report(review, include_history=False)
    config.drive_condition["policy"] = config.drive_health_policy
    config.preflight_warnings = list(review["warnings"])
    for row in review["drives"]:
        if row["status"] == "healthy":
            callbacks.log_cb("  [DRIVE] " + summary_line(row), "#8b949e")
    for warning in review["warnings"]:
        callbacks.log_cb("  [DRIVE] " + warning, "#f85149" if review["status"] == "critical" else "#d29922")
    enforce(review, config.drive_health_policy, config.delete_source)
    config.output_dir.mkdir(parents=True, exist_ok=True)
    metadata_output_dir(config.output_dir).mkdir(parents=True, exist_ok=True)
    for item in items:
        lease = lease_for(expected_archive_path(item, config.output_dir, config.archive_fmt))
        if lease.exists():
            raise ValueError(f"Concurrent or interrupted publication requires review: {lease}")
    collisions = output_collisions(items, config, excluded)
    if collisions:
        raise ValueError("Output collision(s) detected:\n" + "\n".join(collisions))
    session_warnings = preflight_session(items, config, log_cb=callbacks.log_cb)
    config.preflight_warnings.extend(session_warnings)

    if config.excluded_generated_items:
        callbacks.log_cb(
            "  Excluded generated outputs: " + ", ".join(config.excluded_generated_items), "#8b949e"
        )
    for warning in session_warnings:
        callbacks.log_cb(f"  [WARN] {warning}", "#d29922")
    if not items:
        pack_guard.event(callbacks, "Selection", "No eligible source items found.", config.source_dir)
        callbacks.log_cb("[ERROR] No eligible source items found.", "#f85149")
        return []

    state_store = open_state_store(resolve_state_db_path(config))
    session_key = session_profile_key(config)
    for item in items:
        try:
            state_store.upsert_discovered(session_key, item, config)
        except OSError as exc:
            pack_guard.event(callbacks, "Discovery", exc, item)
            callbacks.log_cb(f"  [WARN] Could not persist discovery state for {item}: {exc}", "#d29922")
    if callbacks.queue_cb:
        callbacks.queue_cb([item.name for item in items])

    results: dict[int, JobResult] = {}
    completed_prior = state_store.completed_items(session_key) if config.resume_enabled else {}
    if config.resume_enabled:
        from state_db import _item_key

        for index, item in enumerate(items):
            row = completed_prior.get(_item_key(item))
            if row is not None:
                try:
                    reason = resume_validation_error(row, item, config, token, callbacks, index)
                except (JobCancelled, JobSkipped):
                    state_store.close()
                    raise
                if reason is None:
                    results[index] = _result_from_resume_row(row, config)
                    pack_guard.event(callbacks, "Resume", "Revalidated prior package and source.", item,
                                     results[index].run_id, severity="info", state="verified", code="RESUMED",
                                     action="Review the prior package manifest.")
                    if callbacks.item_status_cb:
                        callbacks.item_status_cb(index, "skipped")
                else:
                    pack_guard.event(callbacks, "Resume", reason, item,
                                     severity="warning", state="rebuilding", code="REBUILD")
                    callbacks.log_cb(f"  [RESUME] Rebuilding {item.name}: {reason}", "#d29922")
    config.resume_used = bool(results)
    pending = [(index, item) for index, item in enumerate(items) if index not in results]
    from storage_topology import assess
    inputs = [item for _, item in pending]
    topology = None
    if pending and (config.thread_strategy == "auto" or token.performance is not None):
        topology = assess(inputs, config.output_dir)
        callbacks.log_cb(f"  Storage topology: {topology} (OS view of top-level paths)", "#8b949e")
    worker_count = select_worker_count(config, inputs, topology=topology) if pending else 1

    callbacks.log_cb(f"\n{'=' * 60}", "#58a6ff")
    callbacks.log_cb(f"  {APP_NAME} v{APP_VERSION} - Session started", "#f0f6fc")
    performance = token.performance
    if performance is not None:
        from dataclasses import replace
        from verification_space import scratch_root

        # Treat both configured workers and conservative volume detection as
        # ceilings. 7z sessions that need extraction scratch run one at a time.
        storage_cap = select_worker_count(replace(config, thread_strategy="auto"),
                                          inputs, topology=topology)
        scratch = scratch_root(config) if config.archive_fmt == "7z" and config.verify_member_hashes and not config.stream_7z and not config.dry_run else None
        worker_count = min(worker_count, storage_cap, 1 if scratch is not None else worker_count)
        performance.configure_session(worker_count, config.hash_threads, config.output_dir, scratch)
        callbacks.log_cb(f"  [PERFORMANCE] {performance.mode}; hard job cap {worker_count}; global hash budget; storage-aware live limits.", "#bc8cff")
    callbacks.log_cb(f"  Parallel Threads: {worker_count} ({config.thread_strategy})", "#bc8cff")
    if config.thread_strategy == "auto":
        callbacks.log_cb("  Auto concurrency: one job unless the OS reports separate disks; underlying hardware may be shared.", "#8b949e")
    callbacks.log_cb(f"  Scan Error Mode: {config.scan_error_mode}", "#8b949e")
    callbacks.log_cb(f"  Member Hash Verification: {'Yes' if config.verify_member_hashes else 'No'}", "#8b949e")
    callbacks.log_cb(f"{'=' * 60}\n", "#58a6ff")

    completed = len(results)
    callbacks.progress_overall_cb(completed / len(items))
    try:
        from performance import limited_results

        def run_pending(entry):
            from contextlib import nullcontext

            index, item = entry
            state = token.state_for(index)
            if state in {"cancel", "skip"}:
                result = _default_result(item, config)
                result.start_time = result.end_time = _now_iso()
                result.status = "cancelled" if state == "cancel" else "skipped"
                result.verify = result.status.upper()
                result.warnings.append("Not started: operator " + state + " request.")
                if callbacks.item_status_cb:
                    callbacks.item_status_cb(index, result.status)
                token.clear_skip(index)
                return index, result
            try:
                with performance.job_slot() if performance else nullcontext():
                    result = _process_single_item(index, item, config, token, runtime, callbacks,
                                                  session_key, state_store)
            except (JobCancelled, JobSkipped) as exc:
                # Early skip-existing verification can be cancelled before the
                # job's normal audit/partial cleanup scope has been created.
                result = _default_result(item, config)
                result.start_time = result.end_time = _now_iso()
                result.status = "cancelled" if isinstance(exc, JobCancelled) else "skipped"
                result.verify = result.status.upper()
                result.warnings.append("Operator interrupted early verification.")
                if callbacks.item_status_cb:
                    callbacks.item_status_cb(index, result.status)
                token.clear_skip(index)
            return index, result

        capacity = performance.capacity("jobs", worker_count, len(pending)) if performance else worker_count

        def current_limit():
            # Drain cancellation quickly without starting extra archive work.
            if token.state_for(-1) == "cancel":
                return capacity
            return performance.limit("jobs", worker_count, len(pending)) if performance else worker_count

        for index, result in limited_results(pending, run_pending, current_limit, capacity):
            if result.status in {"skipped", "cancelled", "warning"}:
                pack_guard.event(callbacks, "Packaging", " | ".join(result.warnings) or result.verify,
                                 items[index], result.run_id, severity="warning", code=result.status.upper(),
                                 state="partial" if result.scan_issues else result.status,
                                 action="Review the job report and original evidence before relying on this package.")
            results[index] = result
            completed += 1
            callbacks.progress_overall_cb(completed / len(items))

        ordered = [results[index] for index in sorted(results)]
        paths = report_paths(config.output_dir)
        callbacks.status_cb("Writing session report ...")
        write_reports(paths, ordered, config)
        history = HistoryStore()
        history.attach_reports([result.run_id for result in ordered], paths)
        if not config.dry_run:
            from drive_review import retain_samples
            try:
                with history.connect() as conn:
                    retain_samples(conn, review)
            except sqlite3.Error:
                callbacks.log_cb("  [WARN] Drive history unavailable. Current readings remain in the report.", "#d29922")
        if callbacks.report_path_cb:
            callbacks.report_path_cb(paths[0])
        summary = summarize_job_results(ordered)
        callbacks.progress_overall_cb(1.0)
        callbacks.status_cb("Complete")
        callbacks.log_cb(
            f"  Summary: {summary['success']} success, {summary['warning']} warning, "
            f"{summary['failed']} failed, {summary['skipped']} skipped, {summary['cancelled']} cancelled",
            "#c9d1d9",
        )
        return ordered
    finally:
        # Executor context has joined running jobs. Do not glob-delete partials
        # belonging to previous runs, other sessions or unrelated user files.
        state_store.close()


def _archive_format_for_path(path: Path) -> str | None:
    name = path.name.lower()
    if name.endswith(".zip"):
        return "ZIP"
    if name.endswith(".tar.gz"):
        return "TAR.GZ"
    if name.endswith(".tar.zst"):
        return "TAR.ZST"
    if name.endswith(".tar.bz2"):
        return "TAR.BZ2"
    if name.endswith(".7z") or name.endswith(".7z.001"):
        return "7z"
    return None


def _discover_verify_targets(input_path: Path) -> list[tuple[Path, str]]:
    from preservation import checked_path
    from transfer import _inventory
    # Path.rglob can suppress unreadable subdirectories. Use checked traversal
    # and never follow a symlink or reparse point while discovering packages.
    entries = _inventory(checked_path(input_path))
    return [(p, fmt) for p in sorted(entries, key=lambda value: str(value).casefold())
            if (fmt := _archive_format_for_path(p)) and p.is_file()]


def run_verify_session(
    verify_input: Path,
    output_dir: Path,
    callbacks: JobCallbacks,
    hash_algorithms: list[str] | None = None,
    report_json: bool = False,
    report_pdf: bool = False,
    *,
    token: CancellationToken | None = None,
) -> list[JobResult]:
    verify_input = Path(verify_input)
    output_dir = Path(output_dir)
    from utils import application_data_dir
    if application_data_dir().resolve().is_relative_to(verify_input.resolve()):
        raise ValueError("Keep application history outside the verification source.")
    try:
        targets = _discover_verify_targets(verify_input)
    except (OSError, ValueError) as exc:
        pack_guard.event(callbacks, "Verification inventory", exc, getattr(exc, "filename", None) or verify_input)
        raise
    if not output_dir.exists() and output_dir.resolve().is_relative_to(verify_input.resolve()):
        raise ValueError("Choose a reporting location outside the verification source.")
    output_dir.mkdir(parents=True, exist_ok=True)
    metadata_output_dir(output_dir).mkdir(parents=True, exist_ok=True)
    algorithms = normalize_hash_algorithms(hash_algorithms or ["SHA256"])
    if not targets:
        callbacks.log_cb("[ERROR] No supported archives found for verification.", "#f85149")
        return []
    if callbacks.queue_cb:
        callbacks.queue_cb([path.name for path, _ in targets])
    if token is None:
        token = CancellationToken()

    def verify_item(index: int, path: Path, fmt: str) -> JobResult:
        start = _now_iso()
        try:
            token.raise_if_requested(index)
            return check(index, path, fmt, start)
        except (JobSkipped, JobCancelled) as exc:
            status = "skipped" if isinstance(exc, JobSkipped) else "cancelled"
            if callbacks.item_status_cb:
                callbacks.item_status_cb(index, status)
            token.clear_skip(index)
            end = _now_iso()
            return JobResult(
                case_name=path.name, format=fmt, start_time=start, end_time=end,
                file_count="N/A", source_size="N/A", archive_path=str(path), archive_size="N/A",
                verify=status.upper(), status=status, warnings=["Operator interrupted verification."],
                elapsed_seconds=(dt.datetime.fromisoformat(end) - dt.datetime.fromisoformat(start)).total_seconds(),
                manifest_path="N/A",
            )

    def check(index: int, path: Path, fmt: str, start: str) -> JobResult:
        if callbacks.item_status_cb:
            callbacks.item_status_cb(index, "running")
        token.raise_if_requested(index)
        base = path.with_suffix("") if path.name.lower().endswith(".7z.001") else path
        pending = lease_for(base).exists() or any(
            p.name.startswith((".fp-publish-", ".fp-transfer-", ".fp-stage-")) and p.name.endswith(".partial") for p in path.parents)
        passed = not pending and verify_archive(path, fmt, callbacks, job_id=index, token=token)
        result = JobResult(
            case_name=path.name,
            format=fmt,
            start_time=start,
            end_time=_now_iso(),
            file_count="N/A",
            source_size="N/A",
            archive_path=str(path),
            archive_size=path.stat().st_size if path.exists() else 0,
            verify="PASS" if passed else "FAILED",
            status="success" if passed else "failed",
            manifest_path="N/A",
        )
        if passed:
            token.raise_if_requested(index)
            result.hashes = hash_file(path, algorithms, job_id=index, token=token)
            token.raise_if_requested(index)
            source_name = path.name
            for suffix in (".7z.001", ".tar.zst", ".tar.bz2", ".tar.gz", ".zip", ".7z"):
                if source_name.lower().endswith(suffix):
                    source_name = source_name[: -len(suffix)]
                    break
            checksum_candidates = [
                path.parent / f"{source_name}.sha256",
                metadata_output_dir(path.parent) / f"{source_name}.sha256",
            ]
            checksum = next((candidate for candidate in checksum_candidates if candidate.is_file()), None)
            if checksum is not None:
                checksum_ok, issues = verify_checksum_file(checksum)
                if not checksum_ok:
                    result.status = "failed"
                    result.verify = "FAILED (CHECKSUM SIDECAR)"
                    result.warnings.extend(issues)
                else:
                    result.warnings.append("Package checksum sidecar verified.")
            if result.status == "success":
                token.raise_if_requested(index)
        else:
            result.warnings.append("Archive structural verification failed.")
        result.end_time = _now_iso()
        result.elapsed_seconds = (
            dt.datetime.fromisoformat(result.end_time) - dt.datetime.fromisoformat(result.start_time)
        ).total_seconds()
        if callbacks.item_status_cb:
            callbacks.item_status_cb(index, "done" if result.status == "success" else "error")
        return result

    ordered: dict[int, JobResult] = {}
    with ThreadPoolExecutor(max_workers=min(max(1, len(targets)), 4)) as executor:
        futures = {
            executor.submit(verify_item, index, path, fmt): index
            for index, (path, fmt) in enumerate(targets)
        }
        done_count = 0
        for future in as_completed(futures):
            index = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                pack_guard.event(callbacks, "Verification", exc, targets[index][0])
                raise
            if result.status != "success":
                pack_guard.event(callbacks, "Verification", " | ".join(result.warnings) or result.verify,
                                 result.archive_path, state=result.status,
                                 severity="error" if result.status == "failed" else "warning")
            ordered[index] = result
            done_count += 1
            callbacks.progress_overall_cb(done_count / len(targets))
    results = [ordered[index] for index in sorted(ordered)]
    config = JobConfig(
        source_dir=verify_input if verify_input.is_dir() else verify_input.parent,
        output_dir=output_dir,
        archive_fmt="MIXED",
        compress_level_label="N/A",
        split_enabled=False,
        split_size_str="",
        hash_algorithms=algorithms,
        password=None,
        delete_source=False,
        skip_existing=False,
        report_json=report_json,
        report_pdf=report_pdf,
        verify_member_hashes=False,
        preflight_space_check=False,
    )
    paths = report_paths(output_dir)
    write_reports(paths, results, config)
    if callbacks.report_path_cb:
        callbacks.report_path_cb(paths[0])
    return results


def process_cases(
    source_dir: str,
    output_dir: str,
    archive_fmt: str,
    compress_level_label: str,
    split_enabled: bool,
    split_size_str: str,
    hash_algorithms: list,
    password: str,
    delete_source: bool,
    skip_existing: bool = False,
    progress_overall_cb: Callable[[float], None] = lambda _fraction: None,
    progress_case_cb: Callable[[float], None] = lambda _fraction: None,
    log_cb: Callable[[str, str | None], None] = lambda _message, _colour=None: None,
    status_cb: Callable[[str], None] = lambda _text: None,
    cancel_flag: threading.Event | None = None,
    skip_current_flag: threading.Event | None = None,
    queue_cb: Callable[[list[str]], None] | None = None,
    item_status_cb: Callable[[int, str], None] | None = None,
    case_metadata: dict | None = None,
    threads: int = 1,
    item_progress_cb: Callable[[int, float, str], None] | None = None,
    item_failure_cb: Callable[[int, str], None] | None = None,
    scan_mode: Literal["deterministic", "fast"] = "deterministic",
    archive_hash_mode: Literal["always", "skip"] = "always",
    thread_strategy: Literal["fixed", "auto"] = "fixed",
    progress_interval_ms: int = 200,
    resume_enabled: bool = False,
    dry_run: bool = False,
    state_db_path: str | None = None,
    report_json: bool = False,
    embed_manifest_in_archive: bool = True,
) -> list[dict[str, object]]:
    config = JobConfig(
        source_dir=Path(source_dir),
        output_dir=Path(output_dir),
        archive_fmt=archive_fmt,
        compress_level_label=compress_level_label,
        split_enabled=split_enabled,
        split_size_str=split_size_str,
        hash_algorithms=list(hash_algorithms),
        password=password.strip() or None,
        delete_source=delete_source,
        skip_existing=skip_existing,
        case_metadata=case_metadata,
        threads=threads,
        scan_mode=scan_mode,
        archive_hash_mode=archive_hash_mode,
        thread_strategy=thread_strategy,
        progress_interval_ms=progress_interval_ms,
        resume_enabled=resume_enabled,
        dry_run=dry_run,
        state_db_path=Path(state_db_path) if state_db_path else None,
        report_json=report_json,
        embed_manifest_in_archive=embed_manifest_in_archive,
    )
    token = CancellationToken()
    callbacks = JobCallbacks(
        log_cb=log_cb,
        progress_overall_cb=progress_overall_cb,
        progress_case_cb=progress_case_cb,
        status_cb=status_cb,
        queue_cb=queue_cb,
        item_status_cb=item_status_cb,
        item_progress_cb=item_progress_cb,
        item_failure_cb=item_failure_cb,
    )
    results = run_session(config, callbacks, token)
    return [result.to_report_row() for result in results]
