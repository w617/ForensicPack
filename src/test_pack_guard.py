"""Synthetic integration tests of the archive engine and both review centers."""
import errno
import json
import os
from pathlib import Path
import sys
import zipfile

import pytest

import engine
import exception_log
import forensic_inventory
import fs_compat
import safe_retry
from cli import build_parser, run_cli
from test_hardening_core import callbacks, config_for
from transfer import copy_with_verification


@pytest.fixture
def sample(tmp_path):
    src = tmp_path / "input"
    src.mkdir()
    return src, tmp_path / "out"


def run(sample, **opts):
    return engine.run_session(config_for(*sample, **opts), callbacks())


def test_exact_selection_includes_derivative_lookalikes(sample):
    src, dst = sample
    names = ["image", "image.zip", "notes.sha256", "temporary.partial", "manifest.json", "license.pem"]
    for name in names:
        (src / name).write_text(name)
    results = run(sample)
    assert sorted(r.case_name for r in results) == sorted(names)
    for item in results:
        with zipfile.ZipFile(item.archive_path) as archive:
            assert archive.read(item.case_name) == item.case_name.encode()
    for chosen in (["image", "missing"], ["image", "image"], [], ["IMAGE"]):
        with pytest.raises(ValueError):
            run(sample, selected_item_names=chosen)
    assert exception_log.search("Selected evidence missing")[1] == 2
    assert not list(dst.glob(".fp-preserved-*"))


def test_alias_manifest_and_duplicate_basename(sample, monkeypatch):
    src, _ = sample
    root = src / "case"
    for folder in ["one", "two"]:
        (root / folder).mkdir(parents=True)
        (root / folder / "Long Name.txt").write_text(folder)
    monkeypatch.setattr(fs_compat, "aliases", lambda p: dict(
        long_name=p.name, short_name="LONGNA~1.TXT" if p.is_file() else None, status="present", detail=""))
    result, = run(sample)
    assert result.content_verify == "PASS"
    data = json.loads(Path(result.external_manifest_json).read_bytes())
    assert len(data["directories"]) == 3
    assert data["inventory_complete"]
    assert len(data["files"]) == 2
    assert {f["name_info"]["short_name"] for f in data["files"]} == {"LONGNA~1.TXT"}
    assert {f["name_info"]["long_name"] for f in data["files"]} == {"Long Name.txt"}
    assert len({f["hashes"]["SHA256"] for f in data["files"]}) == 2


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires case-sensitive literal POSIX names")
@pytest.mark.parametrize("paths", [("A", "a"), ("é", "e\u0301"), ("file", "File/name"),
                                    ("report", "bad\\name"), ("report", "CON.txt")])
def test_conflicts_block_without_member_verification(sample, paths):
    src, dst = sample
    for name in paths:
        p = src / "case" / name
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_text(name)
    result, = run(sample, verify_member_hashes=False)
    assert result.status == "failed" and not list(dst.glob("*.zip"))
    assert all((src / "case" / n).read_text() == n for n in paths)
    assert exception_log.search("Filesystem compatibility", severity="error")[1]


def test_pending_name_appears_during_compression(sample, monkeypatch):
    src, dst = sample
    folder = src / "case"
    folder.mkdir()
    (folder / "file").write_bytes(b"1")
    original = engine.create_archive

    def change(*a, **kw):
        original(*a, **kw)
        (folder / "new").write_bytes(b"2")

    monkeypatch.setattr(engine, "create_archive", change)
    result, = run(sample)
    assert result.status == "failed" and not list(dst.glob("*.zip"))
    assert exception_log.search("Source changed after inventory")[1]


def test_empty_folder_cannot_disappear_as_clean_success(sample):
    src, _ = sample
    (src / "case" / "empty").mkdir(parents=True)
    (src / "case" / "file").touch()
    result, = run(sample, delete_source=True)
    assert result.status == "warning" and (src / "case" / "empty").is_dir()
    assert exception_log.search("empty_directory")[1] == 1
    data = json.loads(Path(result.external_manifest_json).read_bytes())
    assert "case/empty/" in [d["archive_path"] for d in data["directories"]]


def test_filesystem_limits_and_preserved_generations(sample, monkeypatch):
    src, dst = sample
    item = src / "note"
    item.write_bytes(b"original evidence")
    first, = run(sample)
    archive = Path(first.archive_path)
    before = archive.read_bytes()
    item.write_bytes(b"new evidence")
    second, = run(sample)
    old = Path(second.previous_archive_dir) / archive.name
    assert old.is_file() and old.read_bytes() == before
    updated = archive.read_bytes()
    assert before != updated
    real = fs_compat.volume

    def tiny(path):
        return dict(real(path), filesystem="FAT32", max_file_bytes=5)
    monkeypatch.setattr(fs_compat, "volume", tiny)
    third, = run(sample)
    assert third.status == "failed"
    assert old.read_bytes() == before and archive.read_bytes() == updated
    assert exception_log.search("file_limit")[1] == 1


def test_same_folder_unknown_output_never_replaced(sample):
    src, _ = sample
    (src / "file").write_text("live")
    (src / "file.zip").write_text("other")
    with pytest.raises(ValueError, match="collision"):
        run((src, src), fail_on_collision=False)
    assert (src / "file.zip").read_text() == "other"


def test_retry_binds_read_failure_to_original_and_new_job(sample, tmp_path, monkeypatch):
    src, dst = sample
    folder = src / "case"
    folder.mkdir()
    p = folder / "item.bin"
    p.write_bytes(b"exact original")

    def deny(*args, **kw):
        raise PermissionError(errno.EACCES, "test", str(p))
    with monkeypatch.context() as patch:
        patch.setattr(forensic_inventory, "hash_file", deny)
        result, = run(sample)
    assert result.status == "failed" and not list(dst.glob("*.zip"))
    events, count = exception_log.search("Source hashing")
    assert count == 1 and events[0]["retryable"] and events[0]["os_code"] == str(errno.EACCES)
    event = events[0]["id"]
    new_run = safe_retry.retry_file(event, tmp_path / "recovered")
    assert new_run != result.run_id and exception_log.get(event)["run_id"] == result.run_id
    with zipfile.ZipFile(tmp_path / "recovered/item.bin.zip") as package:
        assert package.read("item.bin") == p.read_bytes()
    p.write_bytes(b"changed")
    with pytest.raises(ValueError, match="identity"):
        safe_retry.retry_file(event, tmp_path / "changed")
    assert not (tmp_path / "changed").exists()


def test_storage_guard_avoids_history_and_archive_in_source(sample, monkeypatch):
    src, dst = sample
    (src / "item").write_bytes(b"evidence")
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(src / "app"))
    with pytest.raises(ValueError, match="application data"):
        run(sample)
    assert not dst.exists() and not (src / "app").exists()


def test_cli_review_and_exception_export(sample, tmp_path, capsys):
    src, dst = sample
    (src / "item").write_bytes(b"evidence")
    assert build_parser().parse_args(["pack", "--source", str(src), "--output", str(dst), "--format", "ZIP"]).scan_errors == "strict"
    assert run_cli(["fs-review", "--source", str(src), "--destination", str(dst)]) == 0
    assert json.loads(capsys.readouterr().out)["complete"] and not dst.exists()
    exception_log.record("Inventory", "synthetic")
    report = tmp_path / "events.json"
    assert run_cli(["exceptions-export", "--output", str(report)]) == 0
    assert json.loads(report.read_bytes())[0]["phase"] == "Inventory"
    assert run_cli(["exceptions-export", "--output", str(report)]) == 1


@pytest.mark.skipif(os.name == "nt", reason="literal POSIX name")
def test_failed_local_copy_leaves_durable_event(sample):
    src, dst = sample
    (src / "x?").write_bytes(b"keep")
    with pytest.raises(ValueError, match="conflict"):
        copy_with_verification(src, dst)
    assert not dst.exists()
    assert exception_log.search("Local transfer")[1] == 1


def test_links_stop_default_packaging_and_best_effort_is_explicit(sample):
    src, dst = sample
    folder = src / "case"
    folder.mkdir()
    ordinary = folder / "ordinary"
    ordinary.write_bytes(b"retained")
    link = folder / "link"
    try:
        link.symlink_to(ordinary)
    except OSError:
        pytest.skip("Link creation unavailable")
    blocked, = run(sample)
    assert blocked.status == "failed" and not (dst / "case.zip").exists()
    rows, _ = exception_log.search("Inventory")
    assert any(e["path"] == str(link) and e["severity"] == "error" for e in rows)
    partial, = run(sample, scan_error_mode="best-effort")
    assert partial.verify.startswith("PARTIAL") and partial.status == "warning"
    data = json.loads(Path(partial.external_manifest_json).read_bytes())
    assert data["inventory_complete"] is False and data["scan_issues"][0]["path"] == str(link)
    assert any(row["state"] == "partial" for row in exception_log.search(str(link))[0])
    assert ordinary.read_bytes() == b"retained" and link.is_symlink()


def test_unrecognized_archive_cannot_trigger_skip_existing(sample):
    src, dst = sample
    dst.mkdir()
    (src / "case").write_text("input")
    path = dst / "case.zip"
    with zipfile.ZipFile(path, "x") as bundle:
        bundle.writestr("unrelated", b"keep")
    saved = path.read_bytes()
    with pytest.raises(ValueError, match="collision"):
        run(sample, skip_existing=True)
    assert path.read_bytes() == saved
