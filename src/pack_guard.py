"""Fail-closed evidence selection, name review and inventory revalidation."""
import json
import os

import exception_log
import fs_compat
from preservation import checked_path
from transfer import _identity, native_path
from utils import (application_data_dir, archive_suffix, expected_archive_path,
                   metadata_output_dir, resolve_state_db_path, split_output_parts)


def event(callbacks, phase, error, path, run_id="", **kwargs):
    if getattr(error, "_fp_recorded", False):
        return True
    saved = exception_log.record(phase, error, path=getattr(error, "_fp_path", path),
                                 run_id=run_id, retry_identity=getattr(error, "_fp_retry_identity", ""),
                                 **kwargs)
    if not saved:
        callbacks.log_cb(f"[ERROR] Exception history unavailable. {phase}: {path}. Review the job log.", "#f85149")
    return bool(saved)


def _check_parents(path):
    for node in (*reversed(path.parents), path):
        try:
            _identity(node)
        except FileNotFoundError:
            break


def check_storage(config):
    """Do not open the history DB if this would write into selected evidence."""
    root = native_path(config.source_dir)
    app = native_path(application_data_dir())
    state = native_path(resolve_state_db_path(config))
    selected = config.selected_item_names
    checked_path(root)
    _check_parents(app)
    for private in (app, state):
        if root.is_relative_to(private) or (private.is_relative_to(root) and (
                not selected or private == root or os.path.normcase(private.relative_to(root).parts[0])
                in {os.path.normcase(s) for s in selected})):
            raise ValueError("Keep application data and state outside the evidence selection.")
    _check_parents(state)
    _check_parents(native_path(config.output_dir))
    _check_parents(native_path(metadata_output_dir(config.output_dir)))


def _prior_volume(path, config):
    from safety import _is_recognized_prior_archive
    from utils import is_split_job
    name = path.name
    if is_split_job(config) and name.rpartition(".")[2].isdigit():
        name = name.rpartition(".")[0]
    suffix = archive_suffix(config.archive_fmt)
    if not name.endswith(suffix) or name == suffix:
        return False
    item = path.with_name(name[:-len(suffix)])
    return item.exists() and _is_recognized_prior_archive(item, path, config)


def select(items, excluded, config, callbacks):
    from utils import METADATA_DIR_NAME
    all_items = sorted([*items, *excluded], key=lambda item: (item.name.casefold(), item.name))
    selected = config.selected_item_names
    same = config.source_dir.resolve() == config.output_dir.resolve()
    if selected is not None:
        wanted = set(selected)
        if not wanted or len(wanted) != len(selected):
            raise ValueError("Select each evidence item exactly once.")
        missing = wanted.difference(item.name for item in all_items)
        if missing:
            raise ValueError(f"Selected evidence missing or spelling changed: {sorted(missing)!r}")
        items = [item for item in all_items if item.name in wanted]
        excluded = []
    elif not same:
        excluded = [p for p in excluded if p.name.startswith(".forensicpack-retired-") and p.is_dir()]
        retired = {p.name for p in excluded}
        items = [p for p in all_items if p.name not in retired]
    else:
        # A suffix alone (e.g. .pem, .sig or .zip) cannot establish provenance.
        retained = []
        for path in excluded:
            if ((path.is_dir() and (path.name == METADATA_DIR_NAME or
                                    path.name.startswith((".fp-preserved-", ".forensicpack-retired-"))))
                    or _prior_volume(path, config)):
                retained.append(path)
            else:
                items.append(path)
        excluded = retained
    config.excluded_generated_items = [p.name for p in excluded]
    for path in excluded:
        callbacks.log_cb(f"[EXCLUDED] {path}", "#d29922")
        if not event(callbacks, "Selection", "Excluded retained workspace from packaging.", path, severity="warning",
                     state="excluded", code="EXCLUDED", action="Review the exclusion or select it with a separate output."):
            raise RuntimeError("Unable to record exclusions. Packaging stopped.")
    # Check the actual output names, including collisions across separate top-level jobs.
    targets = [expected_archive_path(item, config.output_dir, config.archive_fmt).name for item in items]
    findings = fs_compat.analyze_names([item.name for item in items], config.output_dir)
    findings += fs_compat.analyze_names(targets, config.output_dir)
    if config.output_dir.is_dir():
        projected = {fs_compat._fold(name): name for name in targets}
        for entry in config.output_dir.iterdir():
            name = projected.get(fs_compat._fold(entry.name))
            if name and (entry.name != name or entry.is_symlink() or getattr(entry.lstat(), "st_file_attributes", 0) & 0x400):
                raise ValueError(f"Output collision with existing entry: {entry.name!r} and {name!r}")
    errors = [row for row in findings if row["severity"] == "error"]
    if errors:
        _describe(errors, config.source_dir, callbacks, "")
    if same and set(targets).intersection(item.name for item in items):
        raise ValueError("Output collision with selected evidence. Choose a separate destination.")
    return items, excluded


def _describe(findings, root, callbacks, run_id):
    errors = []
    for row in findings:
        path = root / row["path"]
        text = f"{row['code']} at {path!s}: {row['detail']} {row['action']}"
        blocking = row["severity"] == "error"
        callbacks.log_cb(text, "#f85149" if blocking else "#d29922")
        event(callbacks, "Filesystem compatibility", row["detail"], path, run_id, code=row["code"].upper(),
              severity=row["severity"], state="blocked" if blocking else "review", action=row["action"])
        if blocking:
            errors.append(text)
    if errors:
        exc = ValueError("Filesystem compatibility check failed. The archive cannot represent these paths safely: " + " | ".join(errors[:3]))
        exc._fp_recorded = True
        raise exc


def review(records, item, config, result, callbacks, total, embedded):
    dirs = getattr(records, "directories", [])
    names = [(r.archive_rel, r.name_info) for r in records]
    names.extend((d["archive_path"], d["name_info"]) for d in dirs)
    paths = [p for p, _ in names]
    findings = fs_compat.analyze_names(paths + ([embedded] if config.embed_manifest_in_archive else []),
                                       config.output_dir)
    volumes = {"source": fs_compat.volume(item), "destination": fs_compat.volume(config.output_dir)}
    for role, info in volumes.items():
        if info["status"] == "unknown":
            callbacks.log_cb(f"[WARN] {role} filesystem unknown: {info['detail']}", "#d29922")
    dest = volumes["destination"]
    if dest["read_only"]:
        raise ValueError("Destination filesystem is read-only.")
    findings += fs_compat.size_findings(dest, total, config.archive_fmt, config.split_enabled, config.split_size_str)
    for path, info in names:
        if info and (info["status"] == "error" or info["long_name"] != path.rstrip("/").split("/")[-1]):
            findings.append(dict(path=path, code="alias_error", severity="error",
                                 detail=info["detail"] or "Long filename differs from inventory.",
                                 action="Confirm the exact original filename and filesystem access."))
        if len(str(item.parent / path)) >= config.long_path_warning_threshold and len(str(config.output_dir / path)) < 240:
            findings.append(dict(path=path, code="long_path", severity="warning", detail="Long source path.",
                                 action="Check restore path limits."))
    # Legacy archive writers store regular files only. Account for every empty directory.
    populated = {p.rstrip("/").rpartition("/")[0] for p in paths}
    for directory in dirs:
        path = directory["archive_path"]
        if path[:-1] not in populated:
            findings.append(dict(path=path, code="empty_directory", severity="warning",
                                 detail="Empty directory listed in the manifest only.",
                                 action="Use a separate mapped copy to retain explicit directory entries."))
    for issue in result.scan_issues:
        event(callbacks, "Inventory", issue.message, issue.path, result.run_id, severity="warning",
              code="OMITTED", state="partial", os_code=issue.errno, error_type=issue.error_type,
              action="Resolve the scan issue and package again in strict mode.")
    if hasattr(records, "filesystems"):
        records.filesystems, records.findings = volumes, findings
    _describe(findings, item.parent, callbacks, result.run_id)
    # Long paths are advisory. A complete byte-verified archive can still be valid.
    result.warnings.extend(f"{row['path']}: {row['detail']}" for row in findings if row["code"] != "long_path")
    return dest


def unchanged(records, config, item, token, job_id):
    if config.retry_identity and json.dumps(_identity(item)) != config.retry_identity:
        raise ValueError("The failed file changed before retry.")
    for path, before in getattr(records, "identities", {}).items():
        token.raise_if_requested(job_id)
        if _identity(path) != before:
            raise ValueError(f"Source changed after inventory: {path}")


def check_volumes(staged, config, destination):
    limit = destination.get("max_file_bytes")
    if limit:
        for part in split_output_parts(staged, config):
            if part.stat().st_size > limit:
                raise ValueError(f"Volume exceeds destination limit of {limit} bytes: {part.name}")
