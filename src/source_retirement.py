"""Conservative, journaled cleanup of verified source inventory.

Never retries removal, changes permissions, traverses links or removes unlisted
files. Requires exclusive access to the source; path checks are not atomic
against concurrent filesystem mutation.
"""
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from models import JobCancelled, JobSkipped


def _checked_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Link or reparse point: {path}")
    return info


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _dir_identity(info):
    return info.st_dev, info.st_ino


def permission_diagnostic(path):
    """Read-only observations, not proof of DELETE access on Windows."""
    path = Path(path)
    try:
        info = path.lstat()
        return {"path": str(path), "exists": True, "mode": stat.filemode(info.st_mode),
                "windows_attributes": getattr(info, "st_file_attributes", None),
                "read_only_attribute": bool(getattr(info, "st_file_attributes", 0) & 1),
                "writable_hint": os.access(path, os.W_OK),
                "parent_writable_hint": os.access(path.parent, os.W_OK),
                "limitation": "Access hints do not test Windows DELETE ACLs or open-file sharing."}
    except OSError as exc:
        return {"path": str(path), "exists": None, "error": str(exc),
                "errno": exc.errno, "winerror": getattr(exc, "winerror", None)}


def _plan(root, records, token, job_id):
    expected = {Path(record.path).absolute() for record in records}
    if not expected or len(expected) != len(records):
        raise ValueError("Incomplete or duplicate verified inventory.")
    root = root.absolute()
    files, directories = {}, {}

    def inspect(path):
        token.raise_if_requested(job_id)
        info = _checked_stat(path)
        if stat.S_ISDIR(info.st_mode):
            directories[path] = _dir_identity(info)
            if not os.access(path, os.W_OK | os.X_OK):
                raise PermissionError(13, "Directory access hint failed", str(path))
            for child in sorted(path.iterdir(), key=lambda child: child.name.casefold()):
                inspect(child)
        elif stat.S_ISREG(info.st_mode):
            if path not in expected:
                raise ValueError(f"Unexpected source file: {path}")
            if getattr(info, "st_file_attributes", 0) & 1:
                raise PermissionError(13, "Windows read-only attribute", str(path))
            if info.st_nlink > 1:
                raise ValueError(f"Multiple hard links: {path}")
            if not os.access(path.parent, os.W_OK | os.X_OK):
                raise PermissionError(13, "Parent access hint failed", str(path.parent))
            files[path] = _identity(info)
        else:
            raise ValueError(f"Non-regular source entry: {path}")

    inspect(root)
    if set(files) != expected:
        raise ValueError("Verified file inventory changed before retirement.")
    if any(record.alternate_data_streams or record.extended_attribute_names or record.xattr_status == "unreadable" for record in records):
        raise ValueError("Metadata requires preservation review; preserve source for review.")
    return files, directories


def retire_verified_source(root, records, journal, token, job_id, validate):
    """Return precise cleanup outcome; caller serializes retirement and halts on failure."""
    root, journal = Path(root).absolute(), Path(journal)
    result = {"status": "blocked", "source": str(root), "removed_files": 0,
              "removed_directories": 0, "journal": str(journal), "error": "", "failed_path": ""}
    current = root
    try:
        with journal.open("x", encoding="utf-8") as handle:
            def event(kind, **details):
                handle.write(json.dumps({"event": kind, "timestamp_utc": datetime.now(timezone.utc).isoformat(), **details}, ensure_ascii=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())

            event("started", source=str(root), expected_files=len(records))
            try:
                files, dirs = _plan(root, records, token, job_id)
                reason = validate()
                if reason:
                    raise ValueError(reason)
                # Validate every recorded file again after the full source hash check,
                # before any destructive operation.
                for path, identity in files.items():
                    current = path
                    token.raise_if_requested(job_id)
                    if _identity(_checked_stat(path)) != identity:
                        raise ValueError(f"Source changed before removal: {path}")
                for path, identity in files.items():
                    current = path
                    token.raise_if_requested(job_id)
                    for parent in path.parents:
                        if parent in dirs and _dir_identity(_checked_stat(parent)) != dirs[parent]:
                            raise ValueError(f"Source directory changed: {parent}")
                    if _identity(_checked_stat(path)) != identity:
                        raise ValueError(f"Source changed before removal: {path}")
                    event("unlink_intent", path=str(path))
                    path.unlink()
                    result["removed_files"] += 1
                    event("file_removed", path=str(path))
                for path in sorted(dirs, key=lambda value: len(value.parts), reverse=True):
                    current = path
                    token.raise_if_requested(job_id)
                    if _dir_identity(_checked_stat(path)) != dirs[path]:
                        raise ValueError(f"Source directory changed: {path}")
                    event("rmdir_intent", path=str(path))
                    path.rmdir()  # Never recursively delete unexpected/new files.
                    result["removed_directories"] += 1
                    event("directory_removed", path=str(path))
                result["status"] = "complete"
            except (OSError, ValueError, RuntimeError, JobCancelled, JobSkipped) as exc:
                result.update(status="partial" if result["removed_files"] or result["removed_directories"] else "blocked",
                              error=str(exc) or type(exc).__name__,
                              failed_path=str(getattr(exc, "filename", None) or current),
                              winerror=getattr(exc, "winerror", None), errno=getattr(exc, "errno", None))
            event("outcome", **result)
    except OSError as exc:
        result.update(status="partial" if result["removed_files"] or result["removed_directories"] else "blocked",
                      error=f"Retirement journal failure: {exc}", failed_path=str(current))
    return result


def recovery_details(row):
    """Read existing history and journal only; never automatically retry deletion."""
    journal = Path(row["run_dir"]) / "source-retirement.jsonl"
    result = {"run_id": row["run_id"], "original_archive_result": row["verification"],
              "member_verification": row["content_verification"], "journal": str(journal),
              "status": "not recorded", "source": row["source_path"],
              "guidance": "Reverify the archive independently. Preserve remaining source data; do not retry cleanup automatically."}
    if journal.is_file():
        intents = set()
        removed = set()
        outcomes = []
        with journal.open(encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except ValueError:
                    result["journal_warning"] = "Malformed or interrupted journal entry; manual review required."
                    break
                kind = record.get("event")
                if kind in {"unlink_intent", "rmdir_intent"}:
                    intents.add(record["path"])
                elif kind in {"file_removed", "directory_removed"}:
                    removed.add(record["path"])
                elif kind == "outcome":
                    outcomes.append(record)
        result.update(outcomes[-1] if outcomes else {"status": "interrupted"})
        result["recorded_removals"] = len(removed)
        result["unconfirmed_intents"] = sorted(intents - removed)
    else:
        try:
            previous = json.loads(row.get("result_json") or "{}")
            if previous.get("Source Retirement Status"):
                result["status"] = previous["Source Retirement Status"]
                result["error"] = previous.get("Source Retirement Error", "")
                result["failed_path"] = previous.get("Source Retirement Failed Path", "")
                result["removed_files"] = previous.get("Source Files Removed", 0)
        except (ValueError, TypeError):
            result["journal_warning"] = "Previous retirement state unavailable."
    result["source_diagnostic"] = permission_diagnostic(result["source"])
    if result.get("failed_path"):
        result["failure_diagnostic"] = permission_diagnostic(result["failed_path"])
        from windows_locks import inspect_file_locks
        result["file_lock_diagnostic"] = inspect_file_locks(result["failed_path"])
    return result
