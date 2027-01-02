"""End-to-end synthetic checks for approved, reversible portable derivatives."""
import hashlib
import json
import os
import sys
import zipfile
from threading import Event

import pytest

import fs_compat
import portable_export as pe


def _tree(path):
    return {p.relative_to(path).as_posix(): None if p.is_dir() else p.read_bytes() for p in path.rglob("*")}


def _review(tmp_path):
    source, destination = tmp_path / "source", tmp_path / "package"
    for name in ("A", "B", "empty"):
        (source / name).mkdir(parents=True)
    (source / "A" / "same.jpg").write_bytes(b"first")
    (source / "B" / "same.jpg").write_bytes(b"second")
    (source / "zero").touch()
    report = fs_compat.scan(source, destination)
    return source, destination, report, report["proposed_mapping"]


@pytest.fixture
def package(tmp_path):
    source, directory, review, plan = _review(tmp_path)
    result = pe.create(source, directory, plan, preview=review)
    return directory, result["index_sha256"]


def test_exact_roundtrip_and_index(tmp_path):
    source, directory, review, plan = _review(tmp_path)
    before = _tree(source)
    progress = []
    result = pe.create(source, directory, plan, preview=review, progress=lambda *args: progress.append(args))
    assert result["files"] == 3 and result["directories"] == 3 and result["bytes"] == 11
    assert progress[-1][1:] == (6, 6)
    pin = result["index_sha256"]
    assert hashlib.sha256((directory / "index.json").read_bytes()).hexdigest() == pin
    manifest = json.loads((directory / "index.json").read_text())
    with zipfile.ZipFile(directory / "mapped.zip") as archive:
        assert sorted(archive.namelist()) == sorted(plan.values())
        for entry in manifest["entries"]:
            assert entry["mapped"] == plan[entry["original"]]
            assert entry["alias_status"] in {"present", "absent", "unsupported"}
            if entry["kind"] == "file":
                data = archive.read(entry["mapped"])
                assert hashlib.sha256(data).hexdigest() == entry["sha256"]
                assert before[entry["original"]] == data
    assert pe.verify(directory, pin)["verified"]
    target = tmp_path / "target"
    restored = pe.restore(directory, pin, target)
    assert restored["verified"] and restored["archive_sha256"] == result["archive_sha256"]
    assert _tree(target) == before == _tree(source)
    assert fs_compat.scan(source, directory)["entries"] == review["entries"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Requires case-sensitive raw POSIX names")
def test_mapped_collisions_and_byte_names_are_restored_literally(tmp_path):
    source, directory = tmp_path / "source", tmp_path / "derivative"
    (source / "photo").mkdir(parents=True)
    for name in ("Photo", "photo/CON.txt", "photo/NUL", "café", "cafe\u0301", "trail. ", "path\\sep",
                 "file:stream", "A", "a", os.fsdecode(b"raw_\xff")):
        (source / name).write_bytes(os.fsencode(name))
    before = _tree(source)
    report = fs_compat.scan(source, directory)
    plan = report["proposed_mapping"]
    assert all(key != value for key, value in plan.items())
    result = pe.create(source, directory, plan, preview=report)
    with zipfile.ZipFile(directory / "mapped.zip") as archive:
        assert not [x for x in fs_compat.analyze_names(archive.namelist(), directory) if x["severity"] == "error"]
    target = tmp_path / "target"
    pe.restore(directory, result["index_sha256"], target)
    assert _tree(target) == before == _tree(source)


def test_single_file_alias_changes_reported(tmp_path, monkeypatch):
    source, directory = tmp_path / "Long evidence document.txt", tmp_path / "zip"
    source.write_bytes(b"contents")

    def aliases(path):
        if path == fs_compat.native_path(source):
            return dict(long_name=path.name, short_name="LONGEV~1.TXT", status="present", detail="")
        return dict(long_name=path.name, short_name=None, status="absent", detail="")

    monkeypatch.setattr(fs_compat, "aliases", aliases)
    report = fs_compat.scan(source, directory)
    result = pe.create(source, directory, report["proposed_mapping"], preview=report)
    target = tmp_path / "restored"
    restored = pe.restore(directory, result["index_sha256"], target)
    assert restored["aliases_changed"] == [source.name]
    assert (target / source.name).read_bytes() == source.read_bytes()


@pytest.mark.parametrize("change", ["preview", "plan", "invented_plan", "added", "replaced", "deleted"])
def test_review_and_exact_inventory_are_required(tmp_path, change):
    source, directory, report, plan = _review(tmp_path)
    if change == "preview":
        report["complete"] = False
    elif change == "plan":
        plan = dict(plan, invented="not here")
    elif change == "invented_plan":
        plan["zero"] = "other"
    elif change == "added":
        (source / "more").touch()
    elif change == "replaced":
        target = source / "A" / "same.jpg"
        original = target.stat()
        other = tmp_path / "other"
        other.write_bytes(b"other")
        os.utime(other, ns=(original.st_atime_ns, original.st_mtime_ns))
        other.replace(target)
    elif change == "deleted":
        (source / "A" / "same.jpg").unlink()
    with pytest.raises(ValueError):
        pe.create(source, directory, plan, preview=report)
    assert not directory.exists()


@pytest.mark.parametrize("cancelled", [True, False])
def test_cancel_or_change_during_export_never_publishes(tmp_path, cancelled):
    source, directory, report, plan = _review(tmp_path)
    cancel = Event()

    def progress(phase, done, total):
        if done == 2:
            if cancelled:
                cancel.set()
            else:
                (source / "A" / "same.jpg").write_bytes(b"changed")

    with pytest.raises(InterruptedError if cancelled else ValueError):
        pe.create(source, directory, plan, preview=report, progress=progress, cancel=cancel)
    assert not directory.exists() and not list(tmp_path.glob(".fp-export-*"))


def test_destination_must_be_new_and_separate(tmp_path, package):
    directory, pin = package
    source = tmp_path / "source"
    before = _tree(source)
    report = fs_compat.scan(source, directory)
    with pytest.raises(FileExistsError):
        pe.create(source, directory, report["proposed_mapping"], preview=report)
    with pytest.raises(ValueError):
        pe.create(source, source / "inside", report["proposed_mapping"], preview=report)
    with pytest.raises(FileExistsError):
        pe.restore(directory, pin, source)
    with pytest.raises(ValueError):
        pe.restore(directory, pin, directory / "inside")
    assert _tree(source) == before and pe.verify(directory, pin)["verified"]


@pytest.mark.parametrize("changed", ["pin", "archive", "extra", "index", "traversal", "duplicate",
                                     "mapped", "missing_parent", "wrong_hash", "wrong_count"])
def test_tampering_or_invalid_index_prevents_restore(package, tmp_path, changed):
    directory, pin = package
    index = directory / "index.json"
    if changed == "pin":
        pin = "0" * 64
    elif changed == "archive":
        with (directory / "mapped.zip").open("ab") as out:
            out.write(b"changed")
    elif changed == "extra":
        (directory / "unlisted").touch()
    elif changed == "index":
        index.write_bytes(index.read_bytes() + b"\n")
    else:
        data = json.loads(index.read_text())
        rows = data["entries"]
        if changed == "traversal":
            rows[1]["original"] = "../escape"
        elif changed == "duplicate":
            rows.append(rows[0])
        elif changed == "mapped":
            rows[1]["mapped"] = "unreviewed"
        elif changed == "missing_parent":
            del rows[0]
        elif changed == "wrong_hash":
            rows[1]["sha256"] = "0" * 64
        elif changed == "wrong_count":
            data["bytes"] += 1
        index.unlink()
        pin = pe.write_index(directory, data)
    target = tmp_path / "restored"
    with pytest.raises(ValueError):
        pe.verify(directory, pin)
    with pytest.raises(ValueError):
        pe.restore(directory, pin, target)
    assert not target.exists() and not (tmp_path / "escape").exists()


def test_no_restore_if_spelling_changes(package, tmp_path, monkeypatch):
    directory, pin = package
    scan = fs_compat.scan

    def normalized(*args, **kwargs):
        report = scan(*args, **kwargs)
        report["paths"][0] = report["paths"][0].lower()
        return report

    monkeypatch.setattr(fs_compat, "scan", normalized)
    target = tmp_path / "restored"
    with pytest.raises(ValueError, match="names differ"):
        pe.restore(directory, pin, target)
    assert not target.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink fixture")
def test_linked_archive_rejected(tmp_path, package):
    directory, pin = package
    archive = directory / "mapped.zip"
    moved = tmp_path / "outside"
    archive.rename(moved)
    archive.symlink_to(moved)
    with pytest.raises(ValueError):
        pe.verify(directory, pin)
