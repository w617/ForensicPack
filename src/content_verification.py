import hashlib
import re
import stat
import unicodedata
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from models import CancellationToken, FileRecord, JobCallbacks, JobConfig, ProgressEvent
from process_runner import run_process
from verification_space import scratch_root, reserve_scratch
from utils import redact_command


def _new_hasher(algorithm: str):
    normalized = algorithm.lower().replace("-", "")
    if normalized == "md5":
        return hashlib.md5(usedforsecurity=False)
    if normalized == "sha1":
        return hashlib.sha1(usedforsecurity=False)
    if normalized == "sha256":
        return hashlib.sha256()
    if normalized == "sha512":
        return hashlib.sha512()
    raise ValueError(f"Unsupported hash algorithm: {algorithm}")


def _hash_stream(handle, algorithm: str, token: CancellationToken, job_id: int, progress=None) -> str:
    hasher = _new_hasher(algorithm)
    while True:
        token.raise_if_requested(job_id)
        chunk = handle.read(1 << 20)
        if not chunk:
            break
        hasher.update(chunk)
        if progress is not None:
            progress(len(chunk))
    return hasher.hexdigest().upper()


def _expected_hashes(
    records: list[FileRecord], file_hashes: dict[Path, dict[str, str]], algorithm: str
) -> dict[str, str]:
    expected: dict[str, str] = {}
    for record in records:
        digest = file_hashes.get(record.path, {}).get(algorithm)
        if digest:
            expected[record.archive_rel.replace("\\", "/")] = digest.upper()
    return expected


def _member_key(name):
    parts = name.split("/")
    if any(part in ("", ".", "..") or part.endswith((" ", ".")) or ":" in part
           or any(ord(c) < 32 for c in part)
           or re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])", part.split(".")[0])
           for part in parts):
        raise ValueError(f"Unsafe member name: {name!r}")
    return unicodedata.normalize("NFC", name).casefold()


def _has_7z_signature(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(6) == bytes.fromhex("377ABCAF271C")
    except OSError:
        return False


def _compare(
    actual: dict[str, str], expected: dict[str, str], all_member_names: set[str]
) -> tuple[bool, str]:
    missing = sorted(set(expected) - set(actual))
    mismatched = sorted(name for name in expected.keys() & actual.keys() if expected[name] != actual[name])
    unexpected = sorted(name for name in all_member_names - set(expected))
    if missing or mismatched or unexpected:
        details: list[str] = []
        if missing:
            details.append("missing members: " + ", ".join(missing[:10]))
        if mismatched:
            details.append("hash mismatches: " + ", ".join(mismatched[:10]))
        if unexpected:
            details.append("unexpected members: " + ", ".join(unexpected[:10]))
        return False, "; ".join(details)
    return True, f"Verified {len(expected)} archived member hash(es)."


def verify_archive_member_hashes(
    archive_path: Path,
    records: list[FileRecord],
    file_hashes: dict[Path, dict[str, str]],
    config: JobConfig,
    token: CancellationToken,
    callbacks: JobCallbacks,
    job_id: int,
    algorithm: str = "SHA256",
    embedded=None,
    volumes=None,
) -> tuple[bool, str, int]:
    expected = _expected_hashes(records, file_hashes, algorithm)
    if len(expected) != len(records):
        return False, f"Incomplete or duplicate {algorithm} source-hash inventory.", 0
    if not expected:
        return False, f"No {algorithm} source hashes were available for member verification.", 0

    callbacks.log_cb(f"  Comparing archived member {algorithm} values with the source manifest ...", "#8b949e")
    actual: dict[str, str] = {}

    extras = set()
    if embedded and embedded != "legacy":
        name, digest = embedded
        if name in expected:
            return False, "Embedded manifest collides with evidence", 0
        expected[name] = digest.upper()
        extras.add(name)
    from fs_compat import analyze_names
    for issue in analyze_names(expected, Path(".")):
        if issue["severity"] == "error":
            return False, f"Unsafe member name or collision: {issue['path']} ({issue['detail']})", 0
    seen = set()
    sizes = {record.archive_rel.replace(chr(92), "/"): record.size for record in records}

    def check_name(name, size):
        key = _member_key(name)
        if key in seen:
            raise ValueError(f"Duplicate {config.archive_fmt} member: {name}")
        seen.add(key)
        if name not in expected:
            if embedded == "legacy" and not extras and re.fullmatch(
                r"tmp_[0-9]+_" + re.escape(config.source_dir.name) + r"_manifest[.]txt", name
            ):
                extras.add(name)
                return False
            raise ValueError(f"Unexpected member: {name}")
        if name in sizes and sizes[name] != size:
            raise ValueError(f"Member size mismatch: {name}")
        return True

    def finish(names):
        ok, detail = _compare(actual, expected, names - (extras - set(expected)))
        return ok, detail, len(set(actual) - extras)

    if config.archive_fmt in {"ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST"}:
        names = set()
        try:
            if config.archive_fmt == "ZIP":
                with zipfile.ZipFile(archive_path) as archive:
                    total = max(1, sum(m.file_size for m in archive.infolist()))
                    done = 0

                    def progress(n):
                        nonlocal done
                        done += n
                        callbacks.emit_progress(ProgressEvent(job_id, "verify_zip", done, total, "Checking ZIP members"))

                    for member in archive.infolist():
                        token.raise_if_requested(job_id)
                        name = member.filename
                        if member.is_dir() or member.orig_filename != name or chr(92) in name or stat.S_IFMT(
                            member.external_attr >> 16
                        ) not in (0, stat.S_IFREG):
                            raise ValueError(f"Unsupported ZIP entry: {name}")
                        include = check_name(name, member.file_size)
                        names.add(name)
                        with archive.open(member) as handle:
                            digest = _hash_stream(handle, algorithm, token, job_id, progress)
                        if include:
                            actual[name] = digest
            else:
                from archive_streams import tar_stream
                with tar_stream(archive_path, config.archive_fmt) as tar:
                    for entry in tar:
                        token.raise_if_requested(job_id)
                        name = entry.name
                        if not entry.isfile() or chr(92) in name:
                            raise ValueError(f"Unsupported TAR entry: {name}")
                        include = check_name(name, entry.size)
                        names.add(name)
                        with tar.extractfile(entry) as handle:
                            digest = _hash_stream(handle, algorithm, token, job_id)
                        if include:
                            actual[name] = digest
            return finish(names)
        except (ValueError, tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as exc:
            return False, str(exc), 0

    if not _has_7z_signature(archive_path):
        return False, "Invalid or unsupported 7-Zip signature; member verification was not performed.", 0

    if config.stream_7z:
        if (config.split_enabled and not volumes) or algorithm != "SHA256" or embedded == "legacy":
            return False, "Streaming requires a verified volume list and explicit SHA256 metadata.", 0
        from stream_7z import verify_stream
        try:
            if volumes:
                import io
                from delivery_volumes import VolumeStream
                with io.BufferedReader(VolumeStream(volumes)) as reader:
                    return verify_stream(reader, expected, sizes, check_name, config.password, token, job_id)
            return verify_stream(archive_path, expected, sizes, check_name, config.password, token, job_id,
                                 protected=config.protected_7z)
        except ValueError as exc:
            return False, str(exc), 0

    from archivers import find_7zip
    executable = find_7zip(config.seven_zip_path)
    if not executable:
        return False, "7-Zip was not found for archive member extraction verification.", 0

    # Validate the retained inventory before invoking an external extractor.
    for name in expected:
        _member_key(name)
    scratch = scratch_root(config)
    total_bytes = sum(record.size for record in records)
    callbacks.log_cb(f"  Verification temporary folder: {scratch} ({total_bytes:,} source bytes)", "#8b949e")
    with reserve_scratch(scratch, total_bytes), tempfile.TemporaryDirectory(
        prefix="ForensicPack_verify_", dir=scratch
    ) as temporary:
        extraction_root = Path(temporary)
        command = [executable, "x", str(archive_path.resolve()), f"-o{extraction_root}", "-y"]
        if token.performance:
            command.append(f"-mmt={token.performance.child_threads()}")
        callbacks.emit_progress(ProgressEvent(job_id, "verify_extract", 0, 1, "Extracting archive for verification"))
        if not run_process(command, token, job_id, callbacks, **({"password": config.password} if config.password else {})):
            return False, "7-Zip extraction verification failed.", 0
        callbacks.emit_progress(ProgressEvent(job_id, "verify_extract", 1, 1, "Verification extraction complete"))
        root_resolved = extraction_root.resolve()
        all_members: set[str] = set()
        for extracted in extraction_root.rglob("*"):
            if extracted.is_file():
                relative = extracted.relative_to(extraction_root).as_posix()
                check_name(relative, extracted.stat().st_size)
                all_members.add(relative)
        for name in expected:
            token.raise_if_requested(job_id)
            callbacks.emit_progress(ProgressEvent(job_id, "verify_members", len(actual), len(expected), "Comparing member hashes"))
            candidate = (extraction_root / Path(name)).resolve()
            try:
                candidate.relative_to(root_resolved)
            except ValueError:
                return False, f"Unsafe archive member path detected: {name}", len(actual)
            if not candidate.is_file():
                continue
            with candidate.open("rb") as handle:
                actual[name] = _hash_stream(handle, algorithm, token, job_id)
    return finish(all_members)
