import argparse
import json
import os
import signal
import sqlite3
from pathlib import Path

from engine import (
    ARCHIVE_FORMATS,
    ARCHIVE_HASH_MODES,
    COMPRESSION_LEVELS,
    SCAN_MODES,
    THREAD_STRATEGIES,
    CancellationToken,
    JobCallbacks,
    JobConfig,
    normalize_hash_algorithms,
    run_session,
    run_verify_session,
)
from transfer import copy_with_verification


def _console_callbacks() -> JobCallbacks:
    return JobCallbacks(
        log_cb=lambda message, _colour=None: print(message),
        progress_overall_cb=lambda _fraction: None,
        progress_case_cb=lambda _fraction: None,
        status_cb=lambda message: print(message),
    )


def prompt_secret(confirm=False, *, prompt="Archive password: "):
    import getpass
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            secret = getpass.getpass(prompt)
            if not secret or (confirm and secret != getpass.getpass("Confirm archive password: ")):
                raise ValueError("Missing password or confirmation mismatch")
            return secret
        except (EOFError, getpass.GetPassWarning) as exc:
            raise ValueError("A private terminal is required for password entry") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="forensicpack.py", description="ForensicPack DFIR archiver")
    sub = parser.add_subparsers(dest="command")
    from release_integrity import arguments as release_arguments
    for op in ("sign-release", "check-release"):
        bundle = sub.add_parser(op, help="Sign or verify an existing native bundle checksum")
        release_arguments(bundle)
        if op == "sign-release":
            bundle.add_argument("--signing-key", type=Path, required=True)
    token = sub.add_parser("token-sign", help="Sign a retained manifest with a provisioned RSA PKCS#11 token")
    token.add_argument("--run", required=True)
    token.add_argument("--token-label", required=True)
    token.add_argument("--key-label", required=True)
    token.add_argument("--trusted-public-key", type=Path, required=True)
    token.add_argument("--output", type=Path, required=True)
    sub.add_parser("gui", help="Launch the GUI")
    engine = sub.add_parser("transfer-engine", help="Check the local rclone executable without connecting")
    engine.add_argument("--require-bundled", action="store_true", help="Require a working, packaged rclone")
    engine.add_argument("--expected-version", help="Require an exact release, for example v1.76.1")

    pack = sub.add_parser("pack", help="Run a headless evidence packaging session")
    pack.add_argument("--stream-7z", action="store_true", help="Hash 7z members without disk extraction (single volume)")
    pack.add_argument("--strict-result", action="store_true", help="Require verified member hashes and no warnings")
    pack.add_argument("--source", required=True, type=Path)
    pack.add_argument("--output", required=True, type=Path)
    pack.add_argument(
        "--format",
        required=True,
        choices=["7z", "ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST", "zip", "tar.gz", "tar.bz2", "tar.zst"],
    )
    pack.add_argument("--compression", default="Normal (5)", choices=list(COMPRESSION_LEVELS))
    pack.add_argument("--hash", dest="hashes", action="append", default=[])
    pack.add_argument("--threads", type=int, default=min(4, os.cpu_count() or 1))
    pack.add_argument("--hash-threads", type=int, default=4)
    secrets = pack.add_mutually_exclusive_group()
    secrets.add_argument("--password", default="", help="Legacy option visible in process arguments")
    secrets.add_argument("--ask-password", action="store_true", help="Prompt securely for 7-Zip encryption")
    pack.add_argument("--delete-source", action="store_true")
    pack.add_argument("--skip-existing", action="store_true")
    pack.add_argument("--split-size", default="")
    pack.add_argument("--split", action="store_true")
    pack.add_argument("--resume", action="store_true")
    pack.add_argument("--dry-run", action="store_true")
    pack.add_argument("--scan-mode", default="deterministic", choices=SCAN_MODES)
    pack.add_argument("--scan-errors", default="strict", choices=["strict", "best-effort"])
    pack.add_argument("--archive-hash-mode", default="always", choices=ARCHIVE_HASH_MODES)
    pack.add_argument("--thread-strategy", default="fixed", choices=THREAD_STRATEGIES)
    pack.add_argument("--progress-interval-ms", type=int, default=200)
    pack.add_argument("--state-db", type=Path, default=None)
    pack.add_argument("--report-json", action="store_true")
    pack.add_argument("--report-pdf", action="store_true")
    pack.add_argument("--no-embed-manifest", action="store_true")
    pack.add_argument("--no-retain-manifests", action="store_true")
    pack.add_argument("--no-member-hash-verify", action="store_true")
    pack.add_argument("--include-generated-outputs", action="store_true")
    pack.add_argument("--allow-output-collision", action="store_true", help=argparse.SUPPRESS)
    pack.add_argument("--no-preflight", action="store_true", help="Skip the space estimate only")
    from drive_review import POLICIES
    pack.add_argument("--drive-health-policy", choices=POLICIES, default="stop-on-critical",
                      help="Always check drives. Stop on critical flags by default, warn only, or require healthy status")
    pack.add_argument("--no-audit-log", action="store_true")
    pack.add_argument("--verify-temp-dir", type=Path, default=None, help="Temporary folder for 7z verification readback.")
    pack.add_argument("--7zip-path", type=Path, default=None)
    pack.add_argument("--signing-key", type=Path, default=None, help="PEM private key for manifest signing.")
    pack.add_argument("--signing-certificate", type=Path, default=None)
    pack.add_argument("--agency-logo", type=Path, default=None)
    pack.add_argument("--examiner", default="")
    pack.add_argument("--case-id", default="")
    pack.add_argument("--evidence-id", default="")
    pack.add_argument("--notes", default="")

    verify = sub.add_parser("verify", help="Verify existing archives and package checksums")
    verify.add_argument("--input", required=True, type=Path)
    verify.add_argument("--output", type=Path, default=None)
    verify.add_argument("--hash", dest="hashes", action="append", default=["SHA256"])
    verify.add_argument("--report-json", action="store_true")
    verify.add_argument("--report-pdf", action="store_true")

    transfer = sub.add_parser("transfer-verify", help="Copy evidence and verify destination hashes")
    transfer.add_argument("--source", required=True, type=Path)
    transfer.add_argument("--destination", required=True, type=Path)
    transfer.add_argument("--hash", dest="hashes", action="append", default=["SHA256"])
    transfer.add_argument("--report", type=Path, default=None, help="Optional JSON transfer report path.")
    history = sub.add_parser("history", help="Search retained job history")
    history.add_argument("--query", default="")
    history.add_argument("--status", default="All")
    history.add_argument("--offset", type=int, default=0)
    history.add_argument("--import-existing", action="store_true")
    reverify = sub.add_parser("reverify", help="Reverify a retained run without its original source")
    reverify.add_argument("--run", required=True)
    reverify.add_argument("--archive-dir", type=Path)
    reverify.add_argument("--verify-temp-dir", type=Path)
    reverify.add_argument("--ask-password", action="store_true")
    records = sub.add_parser("export-records", help="Export selected verification records, excluding evidence archives")
    records.add_argument("--run", action="append", required=True)
    records.add_argument("--output", type=Path, required=True)
    benchmark = sub.add_parser("benchmark", help="Run a bounded synthetic scratch storage benchmark")
    benchmark.add_argument("--folder", type=Path, required=True)
    benchmark.add_argument("--mib", type=int, default=64)
    replicate = sub.add_parser("replicate", help="Copy a retained archive set to verified delivery folders")
    replicate.add_argument("--resume", action="store_true", help="Keep partial volumes and recheck them on restart")
    replicate.add_argument("--run", required=True)
    replicate.add_argument("--archive-dir", type=Path)
    replicate.add_argument("--destination", type=Path, action="append", required=True)
    check = sub.add_parser("verify-records", help="Verify record bundle hashes and optional relocated archive hashes")
    check.add_argument("--input", type=Path, required=True)
    check.add_argument("--archive-dir", type=Path)
    close = sub.add_parser("complete-case", help="Package one stable case for examiner review")
    close.add_argument("--source", type=Path, required=True)
    close.add_argument("--output", type=Path, required=True)
    close.add_argument("--case-id", required=True)
    close.add_argument("--destination", type=Path, action="append", default=[])
    close.add_argument("--signing-key", type=Path)
    delivery = sub.add_parser("verify-delivery", help="Verify ZIP/TAR/7z against an independently trusted manifest digest")
    delivery.add_argument("--manifest", type=Path, required=True)
    delivery.add_argument("--archive-dir", type=Path, required=True)
    delivery.add_argument("--ask-password", action="store_true")
    delivery.add_argument("--manifest-sha256", help="Independently trusted manifest SHA-256")
    delivery.add_argument("--trusted-public-key", type=Path, help="Independently provisioned PEM public key")
    delivery.add_argument("--signer-chain", type=Path, help="PEM signing certificate followed by intermediates")
    delivery.add_argument("--trust-roots", type=Path, help="Independent PEM trust anchors")
    delivery.add_argument("--crls", type=Path, help="Require offline CRLs for the chain")
    delivery.add_argument("--signature", type=Path, help="Detached manifest signature")
    custody = sub.add_parser("record-signed-custody", help="Append a signed, manifest-bound operator attestation")
    custody.add_argument("--run", required=True)
    custody.add_argument("--sender", required=True)
    custody.add_argument("--recipient", required=True)
    custody.add_argument("--purpose", required=True)
    custody.add_argument("--signing-key", type=Path, required=True)
    custody.add_argument("--trusted-public-key", type=Path, required=True)
    export = sub.add_parser("export-signed-custody", help="Export verified signed custody events")
    export.add_argument("--run", required=True)
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--trusted-public-key", type=Path, required=True)
    verify = sub.add_parser("verify-signed-custody", help="Verify an exported chain offline")
    verify.add_argument("--input", type=Path, required=True)
    verify.add_argument("--trusted-public-key", type=Path, required=True)
    verify.add_argument("--expected-head", help="Separately retained head digest to detect truncation")
    policy = sub.add_parser("set-case-policy", help="Set explicit local case hold/retention policy")
    policy.add_argument("--case-id", required=True)
    policy.add_argument("--hold", choices=["on", "off"], required=True)
    policy.add_argument("--retain-until", default="", help="Inclusive UTC date YYYY-MM-DD")
    policy.add_argument("--reason", required=True)
    for op, description in (
        ("media-inventory", "Compare mounted package directories with retained placements"),
        ("media-check", "Verify replica volume digests without changing the copy"),
        ("media-restore", "Recover a verified replica to a new directory"),
    ):
        media = sub.add_parser(op, help=description)
        media.add_argument("--root", type=Path, required=True)
        media.add_argument("--media", required=True)
        if op == "media-check":
            media.add_argument("--run", action="append", required=True)
        if op == "media-restore":
            media.add_argument("--run", required=True)
            media.add_argument("--output", type=Path, required=True)
    catalog = sub.add_parser("storage-catalog", help="Catalog retained packages and logical duplicate estimates")
    catalog.add_argument("--cross-case", action="store_true", help="Explicitly include cross-case duplicate estimates")
    catalog.add_argument("--target", action="append", nargs=2, metavar=("TIER", "PATH"), default=[])
    watch = sub.add_parser("watch-once", help="Package explicitly marked stable cases once; no automatic retry")
    watch.add_argument("--watch-root", type=Path, required=True)
    watch.add_argument("--output-root", type=Path, required=True)
    watch.add_argument("--minimum-age", type=int, default=60)
    for operation in ("par2-create", "par2-recover"):
        parity_parser = sub.add_parser(operation, help="Optional external PAR2 on isolated copies")
        parity_parser.add_argument("--run", required=True)
        parity_parser.add_argument("--parity", type=Path, required=True)
        if operation == "par2-recover":
            parity_parser.add_argument("--output", type=Path, required=True)
            parity_parser.add_argument("--index-sha256", required=True)
            parity_parser.add_argument("--damaged", type=Path)
    from chunk_recovery import recovery_arguments
    index = sub.add_parser("chunk-export", help="Export a portable index for a verified chunk upload")
    index.add_argument("--run", required=True)
    index.add_argument("--remote", required=True)
    index.add_argument("--transfer-id", required=True)
    index.add_argument("--output", type=Path, required=True)
    recovery_arguments(sub.add_parser("chunk-recover", help="Recover archive volumes without sender history"))
    managed = sub.add_parser("transfer", help="Use a saved SFTP, S3, FTPS or FTP connection")
    managed.add_argument("action", choices=["test", "test-destination", "test-history", "send", "check", "restore", "resume"],
                         help="test lists only. test-destination writes, verifies and removes a 16 KiB synthetic object. "
                              "test-history displays local results.")
    managed.add_argument("--connection", required=True, help="Name saved in Transfers")
    managed.add_argument("--run")
    managed.add_argument("--transfer-id")
    managed.add_argument("--output", type=Path)
    managed.add_argument("--chunked", action="store_true")
    managed.add_argument("--writers-stopped", action="store_true")
    managed.add_argument("--allow-plaintext-ftp", action="store_true",
                         help="Allow this operation to use unencrypted FTP, exposing credentials and data")
    for operation in ("remote-send", "remote-restore", "remote-check", "remote-resume"):
        remote = sub.add_parser(operation, help="Verified rclone SFTP/S3 archive transfer")
        remote.add_argument("--run", required=True)
        remote.add_argument("--config", type=Path, required=True)
        remote.add_argument("--remote", required=True)
        if operation == "remote-send":
            remote.add_argument("--chunked", action="store_true",
                                help="64 MiB checkpoints. Keep the sender database for recovery.")
        if operation == "remote-resume":
            remote.add_argument("--writers-stopped", action="store_true", required=True,
                                help="Confirm all prior writers and rclone processes have stopped")
        if operation == "remote-restore":
            remote.add_argument("--output", type=Path, required=True)
        if operation != "remote-send":
            remote.add_argument("--transfer-id", required=True)
    for operation in ("vault-store", "vault-restore"):
        v = sub.add_parser(operation, help="Verified secondary archive storage using retained history")
        v.add_argument("--run", required=True)
        v.add_argument("--vault", type=Path, required=True)
        v.add_argument("--cross-case", action="store_true", help="Use shared object pool")
        if operation == "vault-restore":
            v.add_argument("--output", type=Path, required=True)
    review = sub.add_parser("fs-review", help="Review names and filesystem limits without writing to either volume")
    review.add_argument("--source", type=Path, required=True)
    review.add_argument("--destination", type=Path, required=True)
    review.add_argument("--report", type=Path, help="New JSON file outside evidence")
    capture = sub.add_parser("metadata-capture", help="Write and verify a separate filesystem metadata companion")
    capture.add_argument("--source", type=Path, required=True)
    capture.add_argument("--output", type=Path, required=True)
    for operation, title in (("metadata-verify", "Verify filesystem metadata"),
                              ("mapped-verify", "Verify mapped ZIP and original names"),
                              ("mapped-restore", "Restore exact original names into a new directory")):
        subcommand = sub.add_parser(operation, help=title)
        subcommand.add_argument("--input", type=Path, required=True)
        subcommand.add_argument("--index-sha256", required=True)
        if operation == "mapped-restore":
            subcommand.add_argument("--output", type=Path, required=True)
    exceptions = sub.add_parser("exceptions-export", help="Export exception history to a new JSON or CSV file")
    exceptions.add_argument("--output", type=Path, required=True)
    exceptions.add_argument("--search", default="")
    retry = sub.add_parser("retry-file", help="Retry a logged read failure in a new verified ZIP job")
    retry.add_argument("--event-id", required=True)
    retry.add_argument("--output", type=Path, required=True)
    ntfs = sub.add_parser("ntfs-capture", help="Windows NTFS owner, group, DACL and alternate streams")
    ntfs.add_argument("--source", type=Path, required=True)
    ntfs.add_argument("--output", type=Path, required=True)
    restore = sub.add_parser("ntfs-restore", help="Build a new NTFS copy from ordinary data and a pinned companion")
    restore.add_argument("--source", type=Path, required=True)
    restore.add_argument("--input", type=Path, required=True)
    restore.add_argument("--index-sha256", required=True)
    restore.add_argument("--output", type=Path, required=True)
    restore.add_argument("--security-reference", type=Path, help="Opt in to matching live owner, group and DACL")
    check = sub.add_parser("ntfs-verify", help="Verify a companion against an independent index digest")
    check.add_argument("--input", type=Path, required=True)
    check.add_argument("--index-sha256", required=True)
    from lab_snapshot import arguments as snapshot_args
    snapshot_args(sub.add_parser("lab-verify-snapshot", help="Replay an exported policy without modifying local trust"))
    snapshot = sub.add_parser("lab-snapshot", help="Sign a policy export with optional fleet audit records")
    snapshot.add_argument("--output", type=Path, required=True)
    snapshot.add_argument("--admin-key", type=Path, required=True)
    snapshot.add_argument("--admin-public", type=Path, required=True)
    snapshot.add_argument("--expected-head", required=True)
    snapshot.add_argument("--include-reports", action="store_true", help="Include sensitive signed reports and assignment records")
    directory = sub.add_parser("lab-directory", help="Preview Windows group SID policy without writing the registry")
    directory.add_argument("--group", nargs=2, action="append", required=True, metavar=("ROLE", "DOMAIN_GROUP"))
    sub.add_parser("lab-fleet", help="Enrolled contacts and latest 500 integrity requests")
    for op in ("lab-serve", "lab-sync"):
        net = sub.add_parser(op, help="Opt-in mutual TLS transport for managed labs")
        net.add_argument("--host", required=True, help="Explicit listener address or trusted server hostname")
        net.add_argument("--port", type=int, default=9743)
        net.add_argument("--ca", type=Path, required=True, help="Independent lab TLS CA")
        net.add_argument("--cert", type=Path, required=True)
        net.add_argument("--tls-key", type=Path, required=True)
        if op == "lab-serve":
            net.add_argument("--keys", type=Path, required=True, help="Trusted STATION.crt and STATION.pem directory")
        else:
            net.add_argument("--station", required=True)
            net.add_argument("--report", type=Path, help="Optional signed lab-export report")
            net.add_argument("--admin-public", type=Path, help="Opt in to one signed integrity assignment")
            net.add_argument("--station-key", type=Path)
            net.add_argument("--station-public", type=Path)
    succession = sub.add_parser("lab-succession", help="Enroll an offline recovery key or replace the lab administrator")
    succession.add_argument("action", choices=["reserve", "rotate-admin", "recover-admin"])
    succession.add_argument("--signing-key", type=Path, required=True, help="Current admin key or reserved key for recovery")
    succession.add_argument("--successor-public", type=Path, required=True, help="New reserve or new administrator PEM")
    succession.add_argument("--successor-key", type=Path, help="New administrator private key for acceptance")
    succession.add_argument("--expected-head", required=True)
    succession.add_argument("--reason", required=True)
    policy = sub.add_parser("lab-policy", help="Manage the local registry authority and station signing keys")
    policy.add_argument("action", choices=["status", "initialize", "enroll", "rotate", "revoke"])
    policy.add_argument("--admin-key", type=Path)
    policy.add_argument("--admin-public", type=Path)
    policy.add_argument("--station")
    policy.add_argument("--station-key", type=Path, help="Workstation public key")
    policy.add_argument("--reason", default="")
    policy.add_argument("--expected-head")
    for operation in ("lab-assign", "lab-queue", "lab-check"):
        job = sub.add_parser(operation, help="Issue or accept one signed, 24-hour integrity check")
        job.add_argument("--station", required=True)
        job.add_argument("--admin-public", type=Path, required=True, help="Independently trusted administrator PEM")
        if operation in ("lab-assign", "lab-queue"):
            job.add_argument("--run", required=True)
            job.add_argument("--admin-key", type=Path, required=True)
            if operation == "lab-assign":
                job.add_argument("--output", type=Path, required=True)
        else:
            job.add_argument("--input", type=Path, required=True)
            job.add_argument("--station-key", type=Path, required=True, help="Station private PEM")
            job.add_argument("--station-public", type=Path, required=True)
    sub.add_parser("lab-list", help="Latest accepted workstation reports per run")
    for operation in ("lab-export", "lab-import"):
        lab = sub.add_parser(operation, help="Offline signed workstation rollup")
        lab.add_argument("--station", required=True)
        lab.add_argument("--trusted-public-key", type=Path, required=True)
        if operation == "lab-export":
            lab.add_argument("--run", action="append", required=True)
            lab.add_argument("--signing-key", type=Path, required=True)
            lab.add_argument("--output", type=Path, required=True)
        else:
            lab.add_argument("--input", type=Path, required=True)
    tape = sub.add_parser("tape-library", help="External mtx inventory or one explicit barcode-checked load")
    tape.add_argument("action", choices=["status", "load", "reconcile"])
    tape.add_argument("--device", required=True)
    tape.add_argument("--mtx", type=Path, required=True, help="Absolute path to a trusted system mtx")
    tape.add_argument("--drive", type=int)
    tape.add_argument("--slot", type=int)
    tape.add_argument("--barcode")
    tape.add_argument("--exclusive-control", action="store_true", help="Confirm all other writers and movers stopped")
    service = sub.add_parser("scheduler-service", help="Review, query or register a per-user native scheduler")
    service.add_argument("action", choices=["plan", "status", "register"])
    service.add_argument("--apply", action="store_true", help="Register and enable due jobs for the current user")
    timer = sub.add_parser("schedule", help="Local recurring jobs. Stop all runners before acknowledging a crash")
    timer.add_argument("action", choices=["watch", "check-in", "tiering", "scrub", "media-check", "replicate", "remote", "remote-check", "collect", "list", "reports", "pause", "resume", "acknowledge", "tick", "serve"])
    timer.add_argument("--case-id", help="Include current and future verified runs with this exact case ID")
    for tier in ("hot", "warm", "cold"):
        timer.add_argument("--" + tier, nargs=2, metavar=("ROOT", "MEDIA"))
    timer.add_argument("--warm-after", type=int, help="Days since completion")
    timer.add_argument("--cold-after", type=int, help="Days since completion")
    timer.add_argument("--tier", choices=["hot", "warm", "cold", "ltfs", "nas"])
    timer.add_argument("--allow-scrub", action="store_true", help="Authorize one signed lab check per scheduled contact")
    timer.add_argument("--config", type=Path, help="Remote profile. Remote schedules pause after each attempt.")
    timer.add_argument("--chunked", action="store_true", help="Use 64 MiB checkpoints for a new remote upload")
    timer.add_argument("--transfer-id", help="Existing remote transfer to verify without uploading")
    timer.add_argument("--remote", help="SFTP or S3 profile:prefix")
    timer.add_argument("--inbox", type=Path, help="Managed lab STATION.SEQUENCE.json directory")
    timer.add_argument("--keys", type=Path, help="Independent STATION.pem public keys")
    timer.add_argument("--root", type=Path)
    timer.add_argument("--media")
    timer.add_argument("--days", type=int, default=0, help="Minimum age since package completion")
    timer.add_argument("--name")
    timer.add_argument("--cadence", choices=["custom", "daily", "weekly", "monthly"], default="custom",
                       help="Calendar jobs keep the first UTC time. Short months use their last day.")
    timer.add_argument("--every", type=int, default=86400, help="Seconds after each completion")
    timer.add_argument("--at-utc", help="First run in UTC, YYYY-MM-DD HH:MM")
    timer.add_argument("--delay", type=int, default=0, help="Seconds before first run")
    timer.add_argument("--watch", type=Path, nargs=2, metavar=("ROOT", "OUTPUT"))
    timer.add_argument("--archive-password-file", type=Path, help="Watch only. Protect 7z data and names with an external UTF-8 password file.")
    timer.add_argument("--signing-key", type=Path, help="Watch only. PEM private key for the detached manifest signature.")
    timer.add_argument("--trusted-public-key", type=Path, help="Watch only. Independently trusted PEM public key to verify every signature.")
    timer.add_argument("--upload-profile", help="Send verified new watched packages to this saved profile. "
                       "Failures pause for review. No automatic resubmission.")
    timer.add_argument("--upload-fingerprint", help="Require the exact transfer profile reviewed before scheduling")
    timer.add_argument("--allow-plaintext-ftp", action="store_true",
                       help="Allow unencrypted FTP on every run of this watch job, exposing credentials and data")
    timer.add_argument("--run", action="append")
    scrub = sub.add_parser("scrub", help="Sequential local integrity checks of selected retained runs")
    scrub.add_argument("--run", action="append", required=True)
    sub.add_parser("recovery-list", help="Show active or interrupted job checkpoints")
    reconcile = sub.add_parser("reconcile-job", help="Reverify a committed package after an interruption")
    reconcile.add_argument("--run", required=True)
    reconcile.add_argument("--writers-stopped", action="store_true", required=True)
    restart = sub.add_parser("restart-job", help="Restart an interrupted item with fresh verified packaging")
    restart.add_argument("--run", required=True)
    restart.add_argument("--output", type=Path, required=True)
    restart.add_argument("--writers-stopped", action="store_true", required=True)
    restart.add_argument("--accept-fresh-inventory", action="store_true")
    for operation in (restart, reconcile):
        operation.add_argument("--ask-password", action="store_true")
        operation.add_argument("--trusted-public-key", type=Path)
    restart.add_argument("--signing-key", type=Path)
    restart.add_argument("--certificate", type=Path)
    recover = sub.add_parser("recover-publication", help="Copy a retained generation from an interrupted publication")
    recover.add_argument("--run", required=True)
    recover.add_argument("--output", type=Path, required=True)
    recovery = sub.add_parser("inspect-publications", help="List pending output transactions without changing files")
    recovery.add_argument("--output", type=Path, required=True)
    health = sub.add_parser("evidence-health", help="Review recorded evidence verification ages")
    health.add_argument("--days", type=int, default=90)
    health.add_argument("--category", choices=["All", "Failed", "Review", "Unchecked", "Due", "Current"], default="All")
    health.add_argument("--offset", type=int, default=0)
    performance = sub.add_parser("performance-review", help="Review historical measured packaging performance")
    performance.add_argument("--limit", type=int, default=100)
    sub.add_parser("validate-installation", help="Run isolated synthetic evidence checks and save a validation report")
    profile = sub.add_parser("profile-zip", help="Estimate Adaptive ZIP payload size without packaging")
    profile.add_argument("--source", type=Path, required=True)
    health_cmd = sub.add_parser("drive-health", help="Read-only drive condition and prior packaging observations")
    health_cmd.add_argument("--source", type=Path, help="Inspect the source path and its output instead of all drives")
    health_cmd.add_argument("--output", type=Path, help="Packaging destination to inspect. No folders are created")
    health_cmd.add_argument("--current-only", action="store_true", help="Omit previous observations from JSON")
    health_cmd.add_argument("--strict", action="store_true", help="Return 2 unless every drive reports healthy")
    retention = sub.add_parser("retention-report", help="Report-only retention and hold review")
    retention.add_argument("--within-days", type=int, default=0, help="Include cases expiring within this many days")
    forecast = sub.add_parser("tier-forecast", help="Dry-run tier placement needs without copying")
    forecast.add_argument("--case-id", required=True)
    for tier in ("hot", "warm", "cold"):
        forecast.add_argument("--" + tier, nargs=2, metavar=("ROOT", "MEDIA"), required=True)
    forecast.add_argument("--warm-after", type=int, required=True)
    forecast.add_argument("--cold-after", type=int, required=True)
    storage = sub.add_parser("storage-plan", help="Inspect storage concurrency without writing files")
    storage.add_argument("--source", type=Path, action="append", required=True)
    storage.add_argument("--output", type=Path, required=True)
    return parser


def normalize_format(value: str) -> str:
    return {"zip": "ZIP", "tar.gz": "TAR.GZ", "tar.bz2": "TAR.BZ2", "tar.zst": "TAR.ZST"}.get(value, value)


def run_cli(argv: list[str] | None = None, *, secret_reader=None) -> int:
    read_secret = secret_reader or prompt_secret
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command in {"fs-review", "metadata-capture", "metadata-verify", "mapped-verify",
                         "mapped-restore", "exceptions-export", "retry-file"}:
        import exception_log
        import fs_compat
        import metadata_bundle
        import portable_export
        import safe_retry
        try:
            if args.command == "fs-review":
                data = fs_compat.scan(args.source, args.destination)
                if args.report:
                    fs_compat.export_report(data, args.report)
                print(json.dumps(data, ensure_ascii=True))
                return int(not data["complete"] or any(i["severity"] == "error" for i in data["findings"]))
            if args.command == "metadata-capture":
                data = metadata_bundle.capture(args.source, args.output)
            elif args.command == "metadata-verify":
                data = metadata_bundle.verify(args.input, args.index_sha256)
            elif args.command == "mapped-verify":
                data = portable_export.verify(args.input, args.index_sha256)
            elif args.command == "mapped-restore":
                data = portable_export.restore(args.input, args.index_sha256, args.output)
            elif args.command == "retry-file":
                data = {"run_id": safe_retry.retry_file(args.event_id, args.output)}
            else:
                data = {"export": str(exception_log.export(args.output, query=args.search))}
            print(json.dumps(data, default=str))
            return 0
        except (ValueError, TypeError, OSError, RuntimeError, KeyError, sqlite3.Error) as exc:
            print(json.dumps({"error": str(exc)}))
            return 1

    if args.command == "transfer-engine":
        import subprocess
        import sys
        from remote_storage import rclone_executable
        try:
            bundled = bool(getattr(sys, "frozen", False))
            if args.require_bundled and not bundled:
                raise ValueError("Run this check from the packaged application")
            executable = rclone_executable()
            if bundled and not Path(executable).with_name("rclone-LICENSE.txt").is_file():
                raise ValueError("Packaged rclone license is missing")
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
            process = subprocess.run([executable, "version"], env=env, stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=30, check=True)
            first = process.stdout.decode("utf-8", "replace").partition("\n")[0].strip()
            if not first.startswith("rclone v") or (args.expected_version and first != "rclone " + args.expected_version):
                raise ValueError("Unexpected rclone release")
            print(json.dumps({"engine": first, "bundled": bundled}))
            return 0
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "tape-library":
        from tape_library import changer, control
        try:
            if args.action != "status" and not args.exclusive_control:
                raise ValueError("Confirm physical access and exclusive control before moving or reconciling")
            result = control(args.action, args.device, changer(args.device, args.mtx), slot=args.slot,
                             drive=args.drive, barcode=args.barcode, confirm=args.exclusive_control)
            print(json.dumps(result, indent=2))
            return 0
        except (ValueError, OSError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "scheduler-service":
        import subprocess
        from scheduler_service import control
        try:
            result = control(args.action, apply=args.apply)
            print(json.dumps(result, indent=2))
            return 1 if result.get("status") == "review" else 0
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in ("sign-release", "check-release"):
        from release_integrity import release
        try:
            print(json.dumps(release(args.archive, args.trusted_public_key, getattr(args, "signing_key", None)), indent=2))
            return 0
        except (ValueError, OSError, RuntimeError, TypeError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "token-sign":
        from token_signing import sign_retained
        try:
            report = sign_retained(args.run, args.token_label, args.key_label, args.trusted_public_key,
                                   args.output, lambda: read_secret(prompt="Token PIN: "))
            print(json.dumps(report, indent=2))
            return 0
        except (RuntimeError, ValueError, OSError, TypeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"record-signed-custody", "export-signed-custody", "verify-signed-custody"}:
        from signed_custody import record_signed, export_signed, verify_export
        try:
            if args.command == "record-signed-custody":
                report = record_signed(args.run, args.sender, args.recipient, args.purpose,
                                       args.signing_key, args.trusted_public_key)
            elif args.command == "export-signed-custody":
                report = export_signed(args.run, args.output, args.trusted_public_key)
            else:
                report = verify_export(args.input, args.trusted_public_key, args.expected_head)
            print(json.dumps(report, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"ntfs-capture", "ntfs-verify", "ntfs-restore"}:
        from ntfs_capture import capture, verify
        try:
            if args.command == "ntfs-restore":
                from ntfs_restore import restore
                report = restore(args.source, args.input, args.index_sha256, args.output, args.security_reference)
            elif args.command == "ntfs-capture":
                report = capture(args.source, args.output)
            else:
                report = verify(args.input, args.index_sha256)
            print(json.dumps(report, indent=2))
            return 0
        except (ValueError, TypeError, OSError, RuntimeError, KeyError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"lab-directory", "lab-serve", "lab-sync", "lab-fleet", "lab-queue", "lab-snapshot", "lab-verify-snapshot"}:
        import lab_network
        try:
            if args.command == "lab-directory":
                from lab_roles import directory_preview
                report = directory_preview(args.group)
            elif args.command == "lab-snapshot":
                from lab_snapshot import export_snapshot
                report = export_snapshot(args.output, args.admin_key, args.admin_public, args.expected_head,
                                         args.include_reports)
            elif args.command == "lab-verify-snapshot":
                from lab_snapshot import check
                report = check(args)
            elif args.command == "lab-fleet":
                report = lab_network.fleet()
            elif args.command == "lab-queue":
                report = lab_network.enqueue(args.station, args.run, args.admin_key, args.admin_public)
            else:
                if not 1 <= args.port <= 65535:
                    raise ValueError("Invalid lab port")
                context = lab_network.tls(args.ca, args.cert, args.tls_key, args.command == "lab-serve")
                if args.command == "lab-serve":
                    with lab_network.listener(args.host, args.port, context, args.keys) as server:
                        server.serve_forever()
                    return 0
                report = lab_network.sync(args.host, args.port, context, args.station, report=args.report,
                                          admin=args.admin_public, private=args.station_key, public=args.station_public)
            print(json.dumps(report, indent=2))
            return 1 if report.get("status") == "review" else 0
        except (OSError, ValueError, KeyError, AttributeError, RuntimeError, TypeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"lab-succession", "lab-assign", "lab-check", "lab-list", "lab-import", "lab-export", "lab-policy"}:
        from lab_registry import export_report, ingest, register
        try:
            if args.command == "lab-succession":
                from lab_policy import succession
                report = succession(args.action, args.signing_key, args.successor_public,
                                    args.expected_head, args.reason, args.successor_key)
            elif args.command == "lab-assign":
                from lab_assignment import issue
                report = issue(args.station, args.run, args.admin_key, args.admin_public, args.output)
            elif args.command == "lab-check":
                from lab_assignment import execute
                report = execute(args.station, args.input, args.admin_public, args.station_key, args.station_public)
                print(json.dumps(report, indent=2))
                return 0 if report["status"] == "pass" else 1
            elif args.command == "lab-policy":
                from lab_policy import change, status
                if args.action == "status":
                    report = status(expected_head=args.expected_head)
                elif not args.admin_key or not args.admin_public or args.expected_head:
                    raise ValueError("Supply administrator key pair. --expected-head is for status only.")
                else:
                    report = change(args.action, args.admin_key, args.admin_public, args.reason,
                                    args.station, args.station_key)
            elif args.command == "lab-list":
                report = register()
            elif args.command == "lab-import":
                report = ingest(args.station, args.input, args.trusted_public_key)
            else:
                report = export_report(args.station, args.run, args.signing_key, args.trusted_public_key, args.output)
            print(json.dumps(report, indent=2))
            return 0
        except (ValueError, TypeError, OSError, RuntimeError, KeyError, sqlite3.Error, RecursionError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"par2-create", "par2-recover"}:
        import subprocess
        from parity import parity
        try:
            report = parity(args.run, args.parity, getattr(args, "output", None),
                            getattr(args, "index_sha256", None), getattr(args, "damaged", None))
            print(json.dumps(report, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, KeyError, sqlite3.Error, subprocess.CalledProcessError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"media-inventory", "media-check", "media-restore"}:
        from media_inventory import inventory, check_media, restore
        try:
            if args.command == "media-inventory":
                report = inventory(args.root, args.media)
            elif args.command == "media-check":
                report = check_media(args.run, args.root, args.media)
            else:
                report = restore(args.run, args.root, args.media, args.output)
            print(json.dumps(report, indent=2))
            return 1 if report["status"] == "review" else 0
        except (ValueError, TypeError, KeyError, OSError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"chunk-export", "chunk-recover"}:
        from chunk_recovery import export_index, recover_args
        try:
            report = (export_index(args.run, args.remote, args.transfer_id, args.output)
                      if args.command == "chunk-export" else recover_args(args, read_secret))
            print(json.dumps(report, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, EOFError, RecursionError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {"transfer", "remote-send", "remote-restore", "remote-check", "remote-resume", "schedule", "vault-store", "vault-restore", "set-case-policy", "storage-catalog", "scrub", "watch-once"}:
        from lifecycle import set_policy, catalog, storage_targets, scrub
        try:
            if args.command == "transfer":
                from transfer_profiles import transfer_command
                report = transfer_command(args)
            elif args.command.startswith("remote-"):
                from remote_storage import remote_copy
                report = remote_copy(args.run, args.config, args.remote, getattr(args, "output", None),
                                     getattr(args, "transfer_id", None), check_only=args.command == "remote-check",
                                     resume=args.command == "remote-resume", chunked=getattr(args, "chunked", False))
            elif args.command == "schedule":
                from local_schedule import schedule
                report = schedule(args)
            elif args.command.startswith("vault-"):
                from vault import vault
                report = vault(args.run, args.vault, args.cross_case, getattr(args, "output", None))
            elif args.command == "set-case-policy":
                report = set_policy(args.case_id, args.hold == "on", args.retain_until, args.reason)
            elif args.command == "storage-catalog":
                report = catalog(include_cross_case=args.cross_case)
                report["targets"] = storage_targets(args.target)
            elif args.command == "watch-once":
                from watch_intake import watch_once
                report = watch_once(args.watch_root, args.output_root, minimum_age=args.minimum_age)
            else:
                report = scrub(args.run)
            print(json.dumps(report, indent=2))
            return 1 if report.get("status") == "review" else 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "drive-health":
        from drive_review import export_report, preflight, snapshot
        if (args.source is None) != (args.output is None):
            parser.error("drive-health requires both --source and --output, or neither for local inventory")
        report = preflight(args.source, args.output) if args.source is not None else snapshot()
        print(json.dumps(export_report(report, include_history=not args.current_only), indent=2))
        return 2 if args.strict and report["status"] != "healthy" else 0

    if args.command == "retention-report":
        from lifecycle import retention_report
        try:
            print(json.dumps(retention_report(within_days=args.within_days), indent=2))
            return 0
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "tier-forecast":
        from tier_storage import forecast, tier_plan
        from history import HistoryStore
        try:
            report = forecast(tier_plan(args), HistoryStore())
            print(json.dumps(report, indent=2))
            return 1 if report["status"] == "review" else 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "storage-plan":
        from storage_topology import assess
        hint = assess(args.source, args.output)
        print(json.dumps({"topology": hint, "storage_job_cap": 2 if hint == "distinct-os-disks" else 1,
                          "scope": "OS disk hints only. CPU, pending jobs and live limits may reduce concurrency."}))
        return 0

    if args.command in {"evidence-health", "validate-installation", "performance-review"}:
        from enterprise import evidence_health, measured_performance
        from validation_suite import validation_suite
        try:
            result = (validation_suite() if args.command == "validate-installation" else
                      measured_performance(limit=args.limit) if args.command == "performance-review" else
                      evidence_health(days=args.days, category=args.category, offset=args.offset))
            print(json.dumps(result, indent=2))
            return 1 if result.get("status") == "review" else 0
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "profile-zip":
        from adaptive_zip import profile
        try:
            print(json.dumps(profile(args.source), indent=2))
            return 0
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"[ERROR] {exc}")
            return 1

    if args.command in {"recovery-list", "restart-job", "reconcile-job"}:
        from recovery import pending, restart
        try:
            if args.command == "recovery-list":
                print(json.dumps(pending(), indent=2))
                return 0
            if args.command == "reconcile-job":
                from recovery import reconcile
                report = reconcile(args.run, password=prompt_secret() if args.ask_password else None,
                                   trusted=args.trusted_public_key)
                print(json.dumps(report, indent=2))
                return 0 if report["status"] == "pass" else 1
            report = restart(args.run, args.output, _console_callbacks(), accept_unbound=args.accept_fresh_inventory,
                             password=prompt_secret(confirm=True) if args.ask_password else None,
                             signing_key=args.signing_key, certificate=args.certificate, trusted=args.trusted_public_key)
            print(json.dumps(report, indent=2))
            return 0 if report["status"] == "success" and report["content"] == "PASS" else 1
        except (ValueError, OSError, sqlite3.Error, RuntimeError, KeyError, TypeError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "recover-publication":
        from publication import recover_publication
        try:
            print(json.dumps(recover_publication(args.run, args.output), indent=2))
            return 0
        except (ValueError, OSError, sqlite3.Error, RuntimeError, KeyError, TypeError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command == "inspect-publications":
        from publication import inspect_publications
        try:
            report = inspect_publications(args.output)
            print(json.dumps(report, indent=2))
            return 2 if report["entries"] else 0
        except (OSError, ValueError) as exc:
            print(f"[ERROR] {exc}")
            return 1

    if args.command == "verify-delivery":
        if (args.trusted_public_key is None) != (args.signature is None):
            parser.error("--trusted-public-key and --signature must be supplied together")
        if not args.manifest_sha256 and args.trusted_public_key is None:
            parser.error("verify-delivery requires --manifest-sha256 or --trusted-public-key and --signature")

    if args.command in {"complete-case", "verify-delivery"}:
        from case_workflow import complete_case, verify_delivery
        try:
            if args.command == "complete-case":
                result = complete_case(args.source, args.output, args.case_id, args.destination, args.signing_key)
            else:
                password = read_secret() if args.ask_password else None
                result = verify_delivery(args.manifest, args.archive_dir, args.manifest_sha256, password,
                                         trusted_public_key=args.trusted_public_key, signature=args.signature,
                                         signer_chain=args.signer_chain, trust_roots=args.trust_roots, crls=args.crls)
            print(json.dumps(result, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
            print(f"[REVIEW REQUIRED] {exc}")
            return 1

    if args.command in {None, "gui"}:
        from gui import launch_gui

        launch_gui()
        return 0

    if args.command in {"history", "reverify", "export-records", "verify-records", "benchmark", "replicate"}:
        from history import HistoryStore
        from models import JobCancelled
        from verification_center import export_records, reverify_run, verify_record_bundle
        token = CancellationToken()
        previous = signal.signal(signal.SIGINT, lambda *_: token.request_cancel())
        try:
            store = HistoryStore()
            if args.command == "benchmark":
                from lab_tools import benchmark_storage
                result = benchmark_storage(args.folder, args.mib, token=token)
            elif args.command == "replicate":
                from lab_tools import replicate_run
                result = replicate_run(args.run, args.destination, archive_dir=args.archive_dir, token=token, store=store, resume=args.resume)
            elif args.command == "history":
                if args.import_existing:
                    store.import_previous_runs(token)
                rows, total = store.search(args.query, args.status, offset=args.offset)
                result = {"total": total, "runs": rows}
            elif args.command == "reverify":
                password = prompt_secret() if args.ask_password else None
                result = reverify_run(args.run, archive_dir=args.archive_dir, verify_temp_dir=args.verify_temp_dir,
                                      password=password, token=token, store=store)
            elif args.command == "export-records":
                result = {"output": str(export_records(args.run, args.output, token=token, store=store))}
            else:
                result = verify_record_bundle(args.input, archive_dir=args.archive_dir, token=token)
            print(json.dumps(result, indent=2))
            return 1 if result.get("status") in {"failed", "cancelled"} else 0
        except JobCancelled:
            print("[CANCELLED] No completed export was published.")
            return 1
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            print(f"[ERROR] {exc}")
            return 1
        finally:
            signal.signal(signal.SIGINT, previous)

    if args.command == "transfer-verify":
        try:
            if args.report:
                report = args.report.resolve()
                if report.exists() or report == args.source.resolve() or args.source.resolve() in report.parents:
                    raise ValueError("Select a new report path outside source evidence")
            algorithms = normalize_hash_algorithms(args.hashes)
            records = copy_with_verification(args.source, args.destination, algorithms)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"[ERROR] {exc}")
            return 1
        payload = [record.__dict__ for record in records]
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            try:
                with args.report.open("x", encoding="utf-8") as stream:
                    json.dump(payload, stream, indent=2)
            except OSError as exc:
                print(f"Transfer completed but report failed: {exc}")
                return 1
        print(f"Verified {len(records)} transferred file(s).")
        return 0

    if args.command == "verify":
        try:
            hashes = normalize_hash_algorithms(args.hashes)
        except ValueError as exc:
            parser.error(str(exc))
        verify_output = args.output or (args.input if args.input.is_dir() else args.input.parent)
        results = run_verify_session(
            verify_input=args.input,
            output_dir=verify_output,
            callbacks=_console_callbacks(),
            hash_algorithms=hashes,
            report_json=args.report_json,
            report_pdf=args.report_pdf,
        )
        return 1 if any(result.is_failure for result in results) else 0

    case_metadata = {
        "Examiner": args.examiner,
        "Case ID": args.case_id,
        "Evidence ID": args.evidence_id,
        "Notes": args.notes,
    }
    if not any(case_metadata.values()):
        case_metadata = None
    try:
        hashes = normalize_hash_algorithms(args.hashes)
    except ValueError as exc:
        parser.error(str(exc))

    if args.strict_result or args.stream_7z:
        if args.no_member_hash_verify or args.archive_hash_mode == "skip" or args.delete_source:
            parser.error("Strict results require hashes, verification and source retention")
        args.scan_errors = "strict"
        if "SHA256" not in hashes:
            hashes.append("SHA256")
    if args.ask_password:
        try:
            args.password = prompt_secret(confirm=True)
        except ValueError as exc:
            parser.error(str(exc))
    config = JobConfig(
        source_dir=args.source,
        stream_7z=args.stream_7z,
        output_dir=args.output,
        archive_fmt=normalize_format(args.format),
        compress_level_label=args.compression,
        split_enabled=args.split,
        split_size_str=args.split_size,
        hash_algorithms=hashes,
        password=args.password or None,
        delete_source=args.delete_source,
        skip_existing=args.skip_existing,
        case_metadata=case_metadata,
        threads=max(1, args.threads),
        scan_mode=args.scan_mode,
        scan_error_mode=args.scan_errors,
        archive_hash_mode=args.archive_hash_mode,
        thread_strategy=args.thread_strategy,
        progress_interval_ms=args.progress_interval_ms,
        resume_enabled=args.resume,
        dry_run=args.dry_run,
        state_db_path=args.state_db,
        report_json=args.report_json,
        report_pdf=args.report_pdf,
        embed_manifest_in_archive=not args.no_embed_manifest,
        retain_manifests=not args.no_retain_manifests,
        verify_member_hashes=not args.no_member_hash_verify,
        exclude_generated_outputs=not args.include_generated_outputs,
        fail_on_collision=True,
        preflight_space_check=not args.no_preflight,
        drive_health_policy=args.drive_health_policy,
        audit_log=not args.no_audit_log,
        verify_temp_dir=args.verify_temp_dir,
        seven_zip_path=args.__dict__.get("7zip_path"),
        signing_key_path=args.signing_key,
        signing_certificate_path=args.signing_certificate,
        agency_logo_path=args.agency_logo,
        hash_threads=max(1, args.hash_threads),
    )
    token = CancellationToken()

    def sigint_handler(_signal, _frame):
        print("\n[!] Interrupt received - cancelling jobs and cleaning up ...")
        token.request_cancel()

    previous_handler = signal.signal(signal.SIGINT, sigint_handler)
    try:
        results = run_session(config, _console_callbacks(), token)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"[ERROR] {exc}")
        return 1
    finally:
        signal.signal(signal.SIGINT, previous_handler)
    if (args.strict_result or args.stream_7z) and (not results or any(
        r.status != "success" or r.content_verify != "PASS" or r.warnings or r.scan_issues for r in results
    )):
        return 2
    if not results or any(result.scan_issues for result in results):
        return 2
    return 1 if any(result.causes_nonzero_exit for result in results) else 0
