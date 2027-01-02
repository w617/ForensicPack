"""Exclusive per-package publication with compensating rollback for ordinary failures."""
import hashlib
import json
import os
import stat
from utils import archive_suffix, ARCHIVE_FORMATS

from transfer import publish_new
from utils import metadata_output_dir, split_output_parts


def identity(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Nonregular publication target: {path}")
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns


def lease_for(base):
    name = base.name.casefold()
    for fmt in ARCHIVE_FORMATS:
        suffix = archive_suffix(fmt)
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    key = hashlib.sha256(name.encode()).hexdigest()[:32]
    return base.parent / f".fp-publish-{key}.partial"


class Publication:
    def __init__(self, base, item, config, run_dir):
        self.base = base
        self.config = config
        self.run_dir = run_dir
        self.lease = lease_for(base)
        self.preserved = base.parent / (".fp-preserved-" + run_dir.name)
        self.old = {}
        self.added = {}
        self.committed = False
        self.active = False
        self.previous = {}
        self.item = item
        self.latest = metadata_output_dir(base.parent) / (item.name + ".manifest.json")
        self.initial = self.snapshot()

    def snapshot(self):
        return {p: identity(p) for p in split_output_parts(self.base, self.config)}

    def record(self, phase, names):
        with (self.run_dir / "publication.jsonl").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"phase": phase, "base": str(self.base), "lease": str(self.lease),
                                  "names": names}) + "\n")
            log.flush()
            os.fsync(log.fileno())

    def start(self, staged, install):
        self.lease.mkdir(mode=0o700)
        self.active = True
        if self.initial != self.snapshot():
            raise ValueError("Archive changed while preparing publication")
        parts = split_output_parts(staged, self.config)
        if not parts:
            raise ValueError("No staged archive")
        if parts[0] != staged:
            required = [staged.with_name(f"{staged.name}.{i:03d}") for i in range(1, len(parts) + 1)]
            if parts != required:
                raise ValueError("Non-contiguous staged volumes")
        if self.initial:
            if self.preserved.exists() or self.preserved.is_symlink():
                raise FileExistsError(f"Previous archive location occupied: {self.preserved}")
            prior = json.loads(self.latest.read_bytes())
            if (not isinstance(prior, dict) or prior.get("case_name") != self.item.name
                    or prior.get("schema") != "org.forensicpack.package-manifest/v1"
                    or prior.get("archive_format") != self.config.archive_fmt
                    or not set(p.name for p in self.initial).issubset(prior.get("archive_parts", {}))):
                raise ValueError("Existing volume set is not recognized. Preserve it for review.")
        targets = [(part, self.base.with_name(self.base.name + part.name[len(staged.name):])) for part in parts]
        self.record("prepare", {"old": [p.name for p in self.initial], "new": [p.name for _, p in targets]})
        for path, original in self.initial.items():
            if identity(path) != original:
                raise ValueError("Prior volume changed")
            saved = self.lease / path.name
            path.rename(saved)
            self.old[path] = saved
        # The entry volume becomes visible last.
        for part, target in reversed(targets):
            before = identity(part)
            install(part, target)
            self.added[target] = before
            if identity(target) != before:
                raise ValueError("Published archive identity changed")
            if part.exists():
                part.unlink()
        if self.snapshot() != self.added:
            raise ValueError("Unexpected change to published volume set")
        self.record("published", [p.name for p in self.added])

    def protect_metadata(self):
        backup = self.run_dir / "previous-metadata"
        backup.mkdir()
        for suffix in (".manifest.txt", ".manifest.json", ".audit.jsonl", ".sha256",
                       ".manifest.json.sig", ".certificate.pem"):
            path = self.latest.parent / (self.item.name + suffix)
            if path.exists() or path.is_symlink():
                identity(path)
                saved = backup / path.name
                path.rename(saved)
                self.previous[path] = saved
            else:
                self.previous[path] = None

    def commit(self):
        if self.snapshot() != self.added:
            raise ValueError("Archive identity changed before commit")
        self.record("committed", [p.name for p in self.added])
        self.committed = True

    def finish(self):
        if not self.active:
            return
        if self.committed:
            for path, saved in self.old.items():
                if identity(saved) != self.initial[path]:
                    raise ValueError("Previous volume changed during commit")
            if self.old:
                self.record("preserving", {"directory": str(self.preserved), "parts": [p.name for p in self.old]})
                publish_new(self.lease, self.preserved)
                self.active = False
                self.record("preserved", {"directory": str(self.preserved)})
                return
        else:
            for path, original in reversed(list(self.added.items())):
                if identity(path) != original:
                    raise ValueError(f"Rollback requires review at {self.lease}")
                path.unlink()
            for path, saved in reversed(list(self.old.items())):
                if identity(saved) != self.initial[path]:
                    raise ValueError("Previous volume identity changed")
                publish_new(saved, path)
                if saved.exists():
                    saved.unlink()
            for path, saved in self.previous.items():
                if saved is None:
                    path.unlink(missing_ok=True)
                else:
                    saved.replace(path)
            self.record("rolled_back", [p.name for p in self.old])
        self.lease.rmdir()
        self.active = False


def inspect_publications(directory):
    """Read only the selected output directory and immediate publication entries."""
    if not directory.is_dir():
        raise ValueError("Choose an existing output directory")
    entries = []
    for path in sorted(directory.iterdir()):
        if not path.name.startswith((".fp-publish-", ".fp-stage-", ".fp-transfer-")) or not path.name.endswith(".partial"):
            continue
        entry = {"path": str(path), "files": [], "scope": "Possible active or interrupted operation"}
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400:
            for part in sorted(path.iterdir()):
                props = part.lstat()
                entry["files"].append({"name": part.name, "size": props.st_size,
                                       "regular": stat.S_ISREG(props.st_mode) and
                                       not bool(getattr(props, "st_file_attributes", 0) & 0x400)})
        else:
            entry["warning"] = "Unexpected entry type. No traversal performed."
        entries.append(entry)
    return {"status": "review_required" if entries else "no_pending_entries",
            "entries": entries, "scope": "Output staging only. No integrity or process-liveness check."}


def recover_publication(run, output):
    """Reassemble a retained generation without trusting a journal or changing a lease."""
    import tempfile
    from pathlib import Path
    from transfer import _identity
    from vault import parts, copy, digest

    row, volumes = parts(run)
    first = Path(row["archive_path"]).absolute()
    base = first.with_suffix("") if first.suffix == ".001" else first
    lease = lease_for(base)
    output = output.absolute()
    for folder in (lease, output.parent):
        for node in (folder, *folder.parents):
            if not stat.S_ISDIR(_identity(node)[2]):
                raise ValueError("Expected regular directories")
    for protected in (base.parent, Path(row["source_path"]), Path(row["run_dir"])):
        if output.resolve().is_relative_to(protected.resolve()):
            raise ValueError("Choose a separate recovery location outside package and source")
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    origins = {}
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "generation"
        stage.mkdir()
        for name, sha in volumes:
            for folder in (lease, base.parent):
                candidate = folder / name
                try:
                    identity(candidate)
                except FileNotFoundError:
                    continue
                if digest(candidate) == sha:
                    copy(candidate, stage / name, sha)
                    origins[name] = "lease" if folder == lease else "output"
                    break
            else:
                raise ValueError(f"No matching retained volume for {name}")
        publish_new(stage, output)
    return {"run": run, "manifest_sha256": row["manifest_sha256"], "origins": origins,
            "output": str(output), "status": "archive hashes verified", "lease_preserved": True}
