import os
import shutil
import subprocess
import tarfile
import zipfile
import tempfile
from pathlib import Path
from typing import Callable

from models import CancellationToken, JobCallbacks, JobConfig, ProgressEvent, RuntimeState
from adaptive_zip import sample
from utils import ADAPTIVE_ZIP_LABEL, COMPRESSION_LEVELS, SMART_ZIP_LABEL, split_size_arg

# Extension-based heuristic: these formats often already contain compressed data.
# This is a performance hint, not identification or evidence classification.
LIKELY_COMPRESSED_SUFFIXES = frozenset({
    ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".tgz",
    ".jpg", ".jpeg", ".png", ".webp", ".heic", ".mp4", ".mkv", ".mov",
    ".mp3", ".aac", ".flac", ".ufdr", ".ufd", ".e01", ".ex01", ".aff4",
    ".docx", ".xlsx", ".pptx", ".apk", ".ipa", ".jar",
})


def smart_zip_method(path: Path) -> int:
    return zipfile.ZIP_STORED if path.suffix.lower() in LIKELY_COMPRESSED_SUFFIXES else zipfile.ZIP_DEFLATED


SEVENZIP_PATHS = [
    r"C:\Program Files\7-Zip\7z.exe",
    r"C:\Program Files (x86)\7-Zip\7z.exe",
]


def find_7zip(preferred: str | Path | None = None) -> str | None:
    candidates = [preferred, os.environ.get("FORENSICPACK_7ZIP"), *SEVENZIP_PATHS]
    for candidate in candidates:
        if candidate and os.path.isfile(str(candidate)):
            return str(candidate)
    return shutil.which("7z")


class _CancelableReader:
    def __init__(
        self,
        handle,
        token: CancellationToken,
        job_id: int,
        on_bytes_cb: Callable[[int], None] | None = None,
    ) -> None:
        self._handle = handle
        self._token = token
        self._job_id = job_id
        self._on_bytes_cb = on_bytes_cb

    def read(self, size: int = -1):
        self._token.raise_if_requested(self._job_id)
        chunk = self._handle.read(size)
        if chunk and self._on_bytes_cb:
            self._on_bytes_cb(len(chunk))
        return chunk

    def close(self) -> None:
        self._handle.close()

    def __getattr__(self, name: str):
        return getattr(self._handle, name)


def _run_7zip(
    job_id: int, args: list[str], token: CancellationToken, runtime: RuntimeState,
    callbacks: JobCallbacks, *, cwd: Path | None = None, password: str | None = None,
) -> bool:
    from process_runner import run_process
    executable = find_7zip()
    if not executable:
        callbacks.log_cb("  [ERROR] 7-Zip not found. Configure its path or install 7-Zip.", "#f85149")
        return False
    return run_process([executable, *args], token, job_id, callbacks, runtime, cwd, password=password)


def create_archive(
    job_id: int,
    item_path: Path,
    inventory: list,
    manifest_path: Path,
    config: JobConfig,
    token: CancellationToken,
    runtime: RuntimeState,
    callbacks: JobCallbacks,
    temp_archive: Path,
    *,
    run_7zip: Callable | None = None,
) -> Path:
    runner = run_7zip or _run_7zip
    level = COMPRESSION_LEVELS.get(config.compress_level_label, "5")
    split_arg = split_size_arg(
        config.split_enabled,
        config.archive_fmt,
        config.split_size_str,
        callbacks.log_cb,
    )
    total_bytes = max(sum(record.size for record in inventory), 1)
    callbacks.emit_progress(
        ProgressEvent(job_id, "archive", 0, total_bytes, f"Archiving {item_path.name}")
    )

    previous_7zip = os.environ.get("FORENSICPACK_7ZIP")
    if config.seven_zip_path:
        os.environ["FORENSICPACK_7ZIP"] = str(config.seven_zip_path)
    try:
        if config.archive_fmt == "7z":
            # Relative names preserve exactly the same archive layout as ZIP/TAR.
            # A UTF-8 list avoids command-line length limits; -spd prevents wildcard
            # expansion and -r- prevents discovery outside the inventoried files.
            names = []
            parent = item_path.parent.resolve()
            for record in inventory:
                token.raise_if_requested(job_id)
                name = record.archive_rel
                if any(char in name for char in ("\n", "\r", "\x00")):
                    raise ValueError(f"7z list files cannot represent this filename: {name!r}")
                if record.path.is_symlink() or not record.path.is_file():
                    raise ValueError(f"Inventoried source is no longer a regular file: {record.path}")
                if (parent / name).resolve() != record.path.resolve():
                    raise ValueError(f"Inventory path mismatch: {name}")
                names.append(name)
            if config.protected_7z:
                from stream_7z import write_protected
                write_protected(temp_archive, inventory, manifest_path if config.embed_manifest_in_archive else None,
                                config.password, token, job_id, callbacks)
                callbacks.emit_progress(ProgressEvent(job_id, "archive", 1, 1, f"Archived {item_path.name}"))
                return temp_archive
            threads = token.performance.child_threads() if token.performance else "on"
            args = ["a", "-t7z", f"-mx={level}", f"-mmt={threads}", "-r-", "-spd", "-scsUTF-8"]
            if config.password:
                args += ["-p", "-mhe=on"]
            if split_arg:
                args.append(f"-v{split_arg}")
            with tempfile.TemporaryDirectory(prefix="ForensicPack_list_", dir=manifest_path.parent) as temporary:
                listing = Path(temporary) / "files.txt"
                listing.write_text("\n".join(names) + "\n", encoding="utf-8")
                args += [str(temp_archive.resolve()), f"@{listing.resolve()}"]
                if config.embed_manifest_in_archive and manifest_path.exists():
                    args.append(str(manifest_path.resolve()))
                if not runner(job_id, args, token, runtime, callbacks, cwd=parent, **({"password": config.password} if config.password else {})):
                    raise RuntimeError("7z archive creation failed.")
            callbacks.emit_progress(ProgressEvent(job_id, "archive", 1, 1, f"Archived {item_path.name}"))
            return temp_archive

        if config.archive_fmt == "ZIP":
            compress_level = max(1, min(9, int(level))) if level != "0" else 0
            compression = zipfile.ZIP_STORED if level == "0" else zipfile.ZIP_DEFLATED
            bytes_done = 0
            adaptive = config.compress_level_label == ADAPTIVE_ZIP_LABEL
            smart = adaptive or config.compress_level_label == SMART_ZIP_LABEL
            stored_count = compressed_count = stored_bytes = compressed_bytes = 0
            with zipfile.ZipFile(
                temp_archive,
                "w",
                compression=compression,
                compresslevel=compress_level if level != "0" else None,
                allowZip64=True,
                strict_timestamps=False,
            ) as archive:
                for record in inventory:
                    token.raise_if_requested(job_id)
                    member = record.archive_rel
                    if smart:
                        member = zipfile.ZipInfo.from_file(
                            record.path, arcname=record.archive_rel, strict_timestamps=False
                        )
                        member.compress_type = sample(record.path, record.size)[0] if adaptive else smart_zip_method(record.path)
                        # Explicit fast deflate for mixed evidence. ZipInfo's default
                        # otherwise uses zlib's normal compression level.
                        if member.compress_type == zipfile.ZIP_DEFLATED:
                            if hasattr(member, "compress_level"):
                                member.compress_level = 1
                            else:
                                member._compresslevel = 1
                        if member.compress_type == zipfile.ZIP_STORED:
                            stored_count += 1
                            stored_bytes += record.size
                        else:
                            compressed_count += 1
                            compressed_bytes += record.size
                    with record.path.open("rb") as source_handle:
                        with archive.open(member, "w", force_zip64=True) as archive_handle:
                            while True:
                                token.raise_if_requested(job_id)
                                chunk = source_handle.read(1 << 20)
                                if not chunk:
                                    break
                                archive_handle.write(chunk)
                                bytes_done += len(chunk)
                                callbacks.emit_progress(
                                    ProgressEvent(
                                        job_id,
                                        "archive",
                                        min(bytes_done, total_bytes),
                                        total_bytes,
                                        f"Archiving {item_path.name}",
                                    )
                                )
                    if callbacks.verbose_cb:
                        callbacks.verbose_cb(f"[ZIP] {record.archive_rel} ({record.size:,} B)")
                if config.embed_manifest_in_archive:
                    archive.write(manifest_path, manifest_path.name)
            if smart:
                callbacks.log_cb(
                    f"  [{config.compress_level_label}] {item_path.name}: stored {stored_count:,} file(s) "
                    f"({stored_bytes:,} bytes); deflated {compressed_count:,} file(s) "
                    f"({compressed_bytes:,} bytes). {'Sample-based' if adaptive else 'Extension-based'} selection; deflate level 1.",
                    "#8b949e",
                )
            return temp_archive

        from archive_streams import tar_stream
        level_value = int(level) if level != "0" else 1
        bytes_done = 0
        with tar_stream(temp_archive, config.archive_fmt, level_value) as archive:
            for record in inventory:
                token.raise_if_requested(job_id)
                with record.path.open("rb") as source_handle:
                    info = archive.gettarinfo(str(record.path), arcname=record.archive_rel)

                    def on_tar_bytes(count: int) -> None:
                        nonlocal bytes_done
                        bytes_done += count
                        callbacks.emit_progress(
                            ProgressEvent(
                                job_id,
                                "archive",
                                min(bytes_done, total_bytes),
                                total_bytes,
                                f"Archiving {item_path.name}",
                            )
                        )

                    archive.addfile(
                        info,
                        fileobj=_CancelableReader(source_handle, token, job_id, on_bytes_cb=on_tar_bytes),
                    )
                if callbacks.verbose_cb:
                    callbacks.verbose_cb(f"[TAR] {record.archive_rel} ({record.size:,} B)")
            if config.embed_manifest_in_archive:
                archive.add(manifest_path, arcname=manifest_path.name)
        return temp_archive
    finally:
        if config.seven_zip_path:
            if previous_7zip is None:
                os.environ.pop("FORENSICPACK_7ZIP", None)
            else:
                os.environ["FORENSICPACK_7ZIP"] = previous_7zip


def verify_archive(
    archive_path: Path,
    archive_fmt: str,
    callbacks: JobCallbacks,
    job_id: int | None = None,
    token: CancellationToken | None = None,
    seven_zip_path: str | Path | None = None,
    password: str | None = None,
    *,
    run_7zip: Callable | None = None,
) -> bool:
    runner = run_7zip or _run_7zip
    callbacks.log_cb(f"  Verifying integrity of {archive_path.name} ...", "#8b949e")
    if archive_fmt == "7z":
        if token is None or job_id is None:
            raise ValueError("7z verification requires job context.")
        previous_7zip = os.environ.get("FORENSICPACK_7ZIP")
        if seven_zip_path:
            os.environ["FORENSICPACK_7ZIP"] = str(seven_zip_path)
        try:
            args = ["t", str(archive_path)]
            return runner(job_id, args, token, RuntimeState(), callbacks, **({"password": password} if password else {}))
        finally:
            if seven_zip_path:
                if previous_7zip is None:
                    os.environ.pop("FORENSICPACK_7ZIP", None)
                else:
                    os.environ["FORENSICPACK_7ZIP"] = previous_7zip
    if archive_fmt == "ZIP":
        try:
            with zipfile.ZipFile(archive_path, "r") as archive:
                total = max(1, sum(member.file_size for member in archive.infolist()))
                done = 0
                for member in archive.infolist():
                    with archive.open(member, "r") as handle:
                        while True:
                            if token is not None and job_id is not None:
                                token.raise_if_requested(job_id)
                            chunk = handle.read(1 << 20)
                            if not chunk:
                                break
                            done += len(chunk)
                            if job_id is not None:
                                callbacks.emit_progress(ProgressEvent(job_id, "verify", done, total, "Checking ZIP CRC"))
        except (zipfile.BadZipFile, EOFError, OSError) as exc:
            callbacks.log_cb(f"  [ERROR] ZIP integrity check failed: {exc}", "#f85149")
            return False
        callbacks.log_cb("  ZIP integrity test: PASSED", "#3fb950")
        return True
    from archive_streams import tar_stream
    try:
        with tar_stream(archive_path, archive_fmt) as archive:
            for member in archive:
                if member.isfile():
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        return False
                    with extracted:
                        while extracted.read(1 << 20):
                            if token is not None and job_id is not None:
                                token.raise_if_requested(job_id)
        callbacks.log_cb("  TAR integrity test: PASSED", "#3fb950")
        return True
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        callbacks.log_cb(f"  [ERROR] TAR verification failed: {exc}", "#f85149")
        return False
