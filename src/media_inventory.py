"""Inspect mounted copies against locally retained records without repairing in place."""
import json
import re
import stat
import tempfile
from pathlib import Path

from history import HistoryStore, utc_now
from tier_storage import medium
from transfer import _identity, publish_new
from vault import copy, digest, parts


def inventory(root, label):
    root = Path(root).absolute()
    identity = medium(root, label)
    store = HistoryStore()
    with store.connect() as db:
        known = {r["manifest_sha256"].lower(): r["run_id"] for r in db.execute(
            "SELECT run_id,manifest_sha256 FROM runs WHERE manifest_sha256 != '' AND finished_utc != ''")}
        expected = set()
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='placements'").fetchone():
            for run, receipt in db.execute("SELECT run,receipt FROM placements"):
                if json.loads(receipt)["media"] == label:
                    expected.add(run)
    rows = []
    for entry in sorted(root.iterdir()):
        if not entry.name.startswith("fp-"):
            continue
        run = known.get(entry.name[3:]) if re.fullmatch(r"fp-[0-9a-f]{64}", entry.name) else None
        try:
            directory = stat.S_ISDIR(_identity(entry)[2])
        except (OSError, ValueError):
            directory = False
        state = "untracked" if not run else "present"
        if not directory:
            state = "unsafe"
        elif run:
            expected.discard(run)
        rows.append({"directory": entry.name, "run": run, "state": state})
    rows.extend({"run": run, "state": "missing"} for run in sorted(expected))
    if medium(root, label) != identity:
        raise ValueError("Medium changed during inventory")
    return {"media": label, "root": str(root), "entries": rows, "scope": "Directory presence only",
            "status": "review" if any(r["state"] != "present" for r in rows) else "pass"}


def _inspect(run, root, label, stage=None):
    row, volumes = parts(run)
    identity = medium(root, label)
    folder = root / ("fp-" + row["manifest_sha256"].lower())
    expected = {name for name, _ in volumes}
    before = _identity(folder)
    if not stat.S_ISDIR(before[2]) or {p.name for p in folder.iterdir()} != expected:
        raise ValueError("Missing or unexpected volume on medium")
    files = {folder / name: _identity(folder / name) for name in expected}
    for name, sha in volumes:
        if medium(root, label) != identity or _identity(folder) != before:
            raise ValueError("Medium or directory changed")
        path = folder / name
        if stage is None:
            if digest(path) != sha:
                raise ValueError(f"Replica SHA-256 mismatch for {name}")
        else:
            copy(path, stage / name, sha)
    if (medium(root, label) != identity or _identity(folder) != before
            or any(_identity(p) != identity_at_start for p, identity_at_start in files.items())):
        raise ValueError("Replica changed during verification")
    return {"run": run, "media": label, "path": str(folder), "volumes": len(volumes),
            "manifest": row["manifest_sha256"], "status": "verified", "scope": "Archive volume SHA-256"}


def check_media(runs, root, label):
    root = Path(root).absolute()
    results = []
    store = HistoryStore()
    with store.connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS media_checks(run TEXT, checked TEXT, receipt TEXT)")
    for run in dict.fromkeys(runs):
        try:
            result = _inspect(run, root, label)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            result = {"run": run, "media": label, "root": str(root), "status": "review", "error": str(exc)}
        with store.connect() as db:
            db.execute("INSERT INTO media_checks VALUES(?,?,?)", (run, utc_now(), json.dumps(result)))
        results.append(result)
    passed = results and all(r["status"] == "verified" for r in results)
    return {"results": results, "status": "pass" if passed else "review"}


def restore(run, root, label, output):
    root, output = Path(root).absolute(), Path(output).absolute()
    row = HistoryStore().get(run)
    for node in (output.parent, *output.parent.parents):
        _identity(node)
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new restore folder")
    protected = (root, Path(row["source_path"]), Path(row["archive_path"]).parent,
                 Path(row["run_dir"]), HistoryStore().path.parent)
    if any(output.resolve().is_relative_to(p.resolve()) for p in protected):
        raise ValueError("Restore outside the medium, evidence, package and records")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "verified"
        stage.mkdir()
        report = _inspect(run, root, label, stage)
        publish_new(stage, output)
    return {**report, "output": str(output)}
