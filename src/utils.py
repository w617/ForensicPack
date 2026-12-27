import hashlib
import json
import os
import platform
import re
import socket
from pathlib import Path
from typing import Callable

from models import JobConfig

HASH_NAMES = ["MD5", "SHA1", "SHA256", "SHA512"]
ARCHIVE_FORMATS = ["7z", "ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST"]
SMART_ZIP_LABEL = "Smart ZIP (mixed)"
ADAPTIVE_ZIP_LABEL = "Adaptive ZIP"
COMPRESSION_LEVELS = {
    "Store (0)": "0",
    "Fastest (1)": "1",
    "Fast (3)": "3",
    "Normal (5)": "5",
    "Maximum (7)": "7",
    "Ultra (9)": "9",
    SMART_ZIP_LABEL: "1",
    ADAPTIVE_ZIP_LABEL: "1",
}

ARCHIVE_HASH_MODES = ["always", "skip"]
SCAN_MODES = ["deterministic", "fast"]
THREAD_STRATEGIES = ["fixed", "auto"]
APP_DATA_DIR_NAME = "ForensicPack"
METADATA_DIR_NAME = "_ForensicPack_Metadata"  # Legacy destination-folder name; still excluded as generated.


def normalize_hash_name(value: str) -> str:
    cleaned = "".join(ch for ch in value.upper() if ch.isalnum())
    mapping = {"MD5": "MD5", "SHA1": "SHA1", "SHA256": "SHA256", "SHA512": "SHA512", "BLAKE3": "BLAKE3"}
    if cleaned not in mapping:
        supported = ", ".join(HASH_NAMES)
        raise ValueError(f"Unsupported hash algorithm: {value}. Supported values: {supported}")
    return mapping[cleaned]


def normalize_hash_algorithms(values: list[str]) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        normalized_name = normalize_hash_name(value)
        if normalized_name not in seen:
            normalized.append(normalized_name)
            seen.add(normalized_name)
    return normalized


def safe_resolve(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def application_data_dir() -> Path:
    """Return ForensicPack's private per-user application-data directory.

    FORENSICPACK_APPDATA is supported for managed deployments and isolated tests.
    """
    override = os.getenv("FORENSICPACK_APPDATA", "").strip()
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        local_appdata = os.getenv("LOCALAPPDATA")
        base = Path(local_appdata) if local_appdata else (Path.home() / "AppData" / "Local")
        return base / APP_DATA_DIR_NAME
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Application Support" / APP_DATA_DIR_NAME
    xdg_data_home = os.getenv("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data_home).expanduser() if xdg_data_home else (Path.home() / ".local" / "share")
    return base / APP_DATA_DIR_NAME


def _safe_workspace_label(output_dir: Path) -> str:
    name = safe_resolve(output_dir).name or "destination"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-._")
    return (cleaned or "destination")[:48]


def metadata_output_dir(output_dir: Path) -> Path:
    """Return the private metadata workspace associated with an output directory."""
    resolved = safe_resolve(output_dir)
    normalized = str(resolved).casefold() if os.name == "nt" else str(resolved)
    digest = hashlib.sha256(normalized.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    return application_data_dir() / "Cases" / f"{_safe_workspace_label(resolved)}-{digest}"


def archive_suffix(fmt: str) -> str:
    if fmt == "7z":
        return ".7z"
    if fmt == "ZIP":
        return ".zip"
    if fmt == "TAR.GZ":
        return ".tar.gz"
    if fmt == "TAR.ZST":
        return ".tar.zst"
    return ".tar.bz2"


def split_size_arg(enabled: bool, archive_fmt: str, split_size_str: str, log_cb: Callable[[str, str | None], None]) -> str | None:
    if not enabled or archive_fmt != "7z" or not split_size_str.strip():
        return None
    try:
        value = float(split_size_str.strip())
    except ValueError:
        log_cb("[WARN] Invalid split size; split disabled.", "#d29922")
        return None
    if value <= 0:
        log_cb("[WARN] Split size must be positive; split disabled.", "#d29922")
        return None
    if value >= 1:
        return f"{int(value)}g"
    return f"{max(1, int(value * 1024))}m"


def is_split_job(config: JobConfig) -> bool:
    return bool(split_size_arg(config.split_enabled, config.archive_fmt, config.split_size_str, lambda *_args: None))


def split_entry_path(base_archive: Path, config: JobConfig) -> Path:
    if config.archive_fmt == "7z" and is_split_job(config):
        return base_archive.with_name(f"{base_archive.name}.001")
    return base_archive


def split_output_parts(base_archive: Path, config: JobConfig) -> list[Path]:
    if config.archive_fmt == "7z" and is_split_job(config):
        prefix = base_archive.name + "."
        parts = [p for p in base_archive.parent.iterdir()
                 if p.name.startswith(prefix) and re.fullmatch(r"[0-9]{3,}", p.name[len(prefix):])]
        return sorted(parts, key=lambda p: int(p.name[len(prefix):]))
    return [base_archive] if base_archive.exists() else []


def output_size_bytes(base_archive: Path, config: JobConfig) -> int:
    parts = split_output_parts(base_archive, config)
    return sum(path.stat().st_size for path in parts if path.exists())


def redact_command(cmd: list[str]) -> str:
    redacted: list[str] = []
    for index, arg in enumerate(cmd):
        if arg.startswith("-p") and len(arg) > 2:
            redacted.append("-p***")
            continue
        if arg == "-p" and index + 1 < len(cmd):
            redacted.append("-p")
            continue
        if index > 0 and cmd[index - 1] == "-p":
            redacted.append("***")
            continue
        redacted.append(arg)
    return " ".join(redacted)


def resolve_state_db_path(config: JobConfig) -> Path:
    if config.state_db_path:
        return config.state_db_path
    return application_data_dir() / "forensicpack_state.db"


def session_profile_key(config: JobConfig) -> str:
    payload = {
        "source": str(safe_resolve(config.source_dir)),
        "output": str(safe_resolve(config.output_dir)),
        "format": config.archive_fmt,
        "level": config.compress_level_label,
        "split": config.split_enabled,
        "split_size": config.split_size_str,
        "hashes": list(config.hash_algorithms),
        "scan_mode": config.scan_mode,
        "archive_hash_mode": config.archive_hash_mode,
        "thread_strategy": config.thread_strategy,
        "dry_run": config.dry_run,
        "verify_member_hashes": config.verify_member_hashes,
        "scan_error_mode": config.scan_error_mode,
        "embed_manifest": config.embed_manifest_in_archive,
        "case_metadata": config.case_metadata or {},
    }
    if config.stream_7z:
        payload["stream_7z"] = True
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def select_worker_count(config: JobConfig, items: list[Path]) -> int:
    requested = max(1, config.threads)
    if config.thread_strategy == "fixed":
        return min(requested, max(1, len(items)))
    # Volume identity is only a conservative proxy for physical storage.
    # All jobs write to one destination, and separate volumes may share a disk.
    limit = min(requested, max(1, len(items)), os.cpu_count() or 1, 2)
    try:
        destination = config.output_dir
        while not destination.exists() and destination.parent != destination:
            destination = destination.parent
        device = destination.stat().st_dev
        source_devices = {path.stat().st_dev for path in items}
    except OSError:
        return 1
    if not source_devices or device in source_devices or device == 0 or 0 in source_devices:
        return 1
    return max(1, limit)


def system_info() -> dict[str, str]:
    return {
        "Hostname": socket.gethostname(),
        "OS": platform.platform(),
        "Timezone": time_zone_name(),
    }


def time_zone_name() -> str:
    import time
    tzname = getattr(time, "tzname", None)
    if tzname:
        return tzname[0]
    return "Unknown"


def expected_archive_path(item_path: Path, output_dir: Path, archive_fmt: str) -> Path:
    base_name = item_path.name
    return output_dir / f"{base_name}{archive_suffix(archive_fmt)}"


def rename_matching_outputs(temp_archive: Path, final_archive: Path) -> None:
    if temp_archive.exists():
        temp_archive.replace(final_archive)
    pattern = temp_archive.name + ".*"
    for path in temp_archive.parent.glob(pattern):
        suffix = path.name[len(temp_archive.name):]
        target = final_archive.parent / f"{final_archive.name}{suffix}"
        path.replace(target)


def cleanup_partial_outputs(temp_archive: Path) -> None:
    for path in [temp_archive, *temp_archive.parent.glob(temp_archive.name + ".*")]:
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass


def cleanup_cancel_artifacts(output_dir: Path) -> int:
    removed = 0
    roots = [output_dir, metadata_output_dir(output_dir)]
    patterns = ["*.partial", "*.partial.*", "tmp_*_manifest.txt"]
    for root in roots:
        for pattern in patterns:
            for path in root.glob(pattern):
                if not path.is_file():
                    continue
                try:
                    path.unlink()
                    removed += 1
                except OSError:
                    pass
    return removed
