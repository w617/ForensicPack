"""Read-only filesystem compatibility and reversible plan checks."""
import hashlib
import json
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

import fs_compat as fs


def codes(issues):
    return {item["code"] for item in issues}


@pytest.mark.parametrize("names,code", [
    (["Photo", "photo/image.jpg"], "type_collision"),
    (["A/", "A"], "type_collision"),
    (["A/f.jpg", "a/g.jpg"], "case_collision"),
    (["F.txt", "f.TXT"], "case_collision"),
    (["café", "cafe\u0301"], "normalization_collision"),
    (["not?.txt"], "unsafe_name"), (["file:stream"], "unsafe_name"), (["folder\\name"], "unsafe_name"),
    (["name "], "unsafe_name"), (["name."], "unsafe_name"), (["con.txt"], "unsafe_name"),
    (["folder/lpt².txt"], "unsafe_name"), (["NUL .archive"], "unsafe_name"), (["text\n"], "unsafe_name"),
    (["b" * 256], "name_limit"), (["é" * 128], "name_limit"),
])
def test_reversible_and_portable(names, code, tmp_path):
    names += ["ordinary.txt", "safe/", "safe/child"]
    assert code in codes(fs.analyze_names(names, tmp_path))
    mapped = fs.propose_mapping(names, tmp_path)
    assert mapped == fs.propose_mapping(reversed(names), tmp_path)
    assert mapped["ordinary.txt"] == "ordinary.txt" and mapped["safe/"] == "safe/"
    assert set(mapped) == set(names) and len(set(mapped.values())) == len(names)
    assert all(key.endswith("/") == value.endswith("/") for key, value in mapped.items())
    assert not [item for item in fs.analyze_names(mapped.values(), tmp_path) if item["severity"] == "error"]
    assert not list(tmp_path.iterdir())


def test_unambiguous_plan_preserves_parent_and_avoids_generated_alias(tmp_path):
    paths = ["D/", "D/f", "d/", "d/f", "D/a", "d/a", "unrelated/a", "unrelated/f"]
    proposed = fs.propose_mapping(paths, tmp_path)
    existing = proposed["D/"].rstrip("/")
    plan = fs.propose_mapping([*paths, existing.upper()], tmp_path)
    assert plan[existing.upper()] == existing.upper()
    assert plan["D/"].rstrip("/").casefold() != existing.casefold()
    assert plan["D/f"] == plan["D/"] + "f"
    assert plan["d/f"] == plan["d/"] + "f"
    assert plan["unrelated/f"] == "unrelated/f"


@pytest.mark.parametrize("names", [["x", "x"], ["/x"], ["./x"], ["x/../y"], ["x//y"], [""], ["foo\0bar"]])
def test_ambiguous_or_traversal_map_rejected(tmp_path, names):
    assert fs.analyze_names(names, tmp_path)[0]["severity"] == "error"
    with pytest.raises(ValueError):
        fs.propose_mapping(names, tmp_path)


def test_distinct_names_and_long_nested_path(tmp_path):
    long_name = ("d" * 50 + "/") * 5 + "photo"
    findings = fs.analyze_names(["a/same", "b/same", "s.txt", "long.txt", long_name], tmp_path)
    assert codes(findings) == {"long_path"} and findings[0]["path"] == long_name


def test_scan_and_exclusive_exports(tmp_path):
    source, destination = tmp_path / "sample", tmp_path / "absent" / "delivery"
    source.mkdir()
    for folder in ("Camera A", "Camera B", "Empty"):
        (source / folder).mkdir()
        if folder != "Empty":
            (source / folder / "same.jpg").write_bytes(b"data")
    before = {path: (path.stat().st_ino, path.stat().st_size, path.stat().st_mtime_ns) for path in source.rglob("*")}
    progress = []
    report = fs.scan(source, destination, progress=lambda *args: progress.append(args))
    assert report["complete"] and progress[-1] == (2, 8) and report["directories"] == 3
    assert "empty_directory" in codes(report["findings"])
    assert report["paths"] == ["Camera A/", "Camera A/same.jpg", "Camera B/", "Camera B/same.jpg", "Empty/"]
    assert set(report["paths"]) == set(report["proposed_mapping"])
    assert "filesystem" in report["source"] and report["destination"]["path"] == str(fs.native_path(destination))
    assert not destination.parent.exists()
    with pytest.raises(ValueError):
        fs.export_report(report, source / "inside.json")
    with pytest.raises(ValueError):
        fs.export_report(report, tmp_path / "report.exe")
    data = fs.export_report(report, tmp_path / "report.json")
    assert json.loads(data.read_text()) == report
    plan = fs.export_report(report, tmp_path / "plan.json", mapping_only=True)
    assert json.loads(plan.read_text())["applied"] is False
    retained = hashlib.sha256(data.read_bytes()).hexdigest()
    with pytest.raises(FileExistsError):
        fs.export_report(report, data, mapping_only=True)
    assert hashlib.sha256(data.read_bytes()).hexdigest() == retained
    assert before == {path: (path.stat().st_ino, path.stat().st_size, path.stat().st_mtime_ns)
                      for path in source.rglob("*")}


def test_single_file_and_duplicate_destination(tmp_path):
    item = tmp_path / "x.bin"
    item.write_bytes(b"1234")
    dest = tmp_path / "deliveries"
    dest.mkdir()
    (dest / "X.BIN").write_bytes(b"already here")
    report = fs.scan(item, dest)
    assert report["complete"] and report["paths"] == ["x.bin"]
    assert report["files"] == 1 and report["largest_file_bytes"] == 4
    assert "existing_entry" in codes(report["findings"])
    assert (dest / "X.BIN").read_bytes() == b"already here"


def test_cancelled_and_missing_paths(tmp_path):
    cancel = Event()
    cancel.set()
    with pytest.raises(InterruptedError):
        fs.scan(tmp_path, tmp_path / "out", cancel=cancel)
    report = fs.scan(tmp_path / "absent", tmp_path / "out")
    assert not report["complete"] and not report["proposed_mapping"]
    assert "inventory_error" in codes(report["findings"])
    with pytest.raises(ValueError):
        fs.export_report(report, tmp_path / "incomplete.json", mapping_only=True)
    assert not list(tmp_path.iterdir())


def test_unreadable_directory_blocks_plan(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "denied").mkdir()
    (source / "regular").write_bytes(b"ok")
    old = fs._children

    def children(path, snapshot, cancel):
        if path.name == "denied":
            raise PermissionError(13, "access denied")
        return old(path, snapshot, cancel)
    monkeypatch.setattr(fs, "_children", children)
    report = fs.scan(source, tmp_path / "out")
    assert not report["complete"] and not report["proposed_mapping"] and report["files"] == 1
    assert any(f.get("errno") == 13 and "denied" in f["path"] for f in report["findings"])


@pytest.mark.skipif(os.name == "nt", reason="POSIX link/FIFO fixture")
def test_links_and_special_files_are_explicit_and_never_traversed(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "sensitive.bin").write_bytes(b"test")
    (source / "link").symlink_to(elsewhere, target_is_directory=True)
    os.mkfifo(source / "special")
    report = fs.scan(source, tmp_path / "out")
    failures = {Path(f["path"]).name for f in report["findings"] if f["code"] == "inventory_error"}
    assert failures == {"link", "special"} and not report["complete"] and not report["entries"]
    report = fs.scan(source / "link" / "sensitive.bin", tmp_path / "out")
    assert not report["complete"] and report["files"] == 0
    report = fs.scan(elsewhere, source / "link" / "out")
    assert "destination_error" in codes(report["findings"]) and not report["complete"]
    with pytest.raises(ValueError):
        fs.export_report(report, source / "link" / "review.json")


@pytest.mark.parametrize("filesystem", ["FAT", "FAT32", "vfat", "msdos"])
def test_fat_limit_matches_7z_units(monkeypatch, tmp_path, filesystem):
    def fake(path):
        return dict(mount=str(path), filesystem=filesystem, max_name_length=255, read_only=False)
    for probe in ("_windows_volume", "_posix_volume", "_darwin_volume"):
        monkeypatch.setattr(fs, probe, fake)
    dest = fs.volume(tmp_path / "future")
    assert dest["max_file_bytes"] == 4294967295 and dest["recommended_split_gib"] == 3
    assert "split_limit" in codes(fs.size_findings(dest, 1, "7z", True, "4"))
    assert fs.size_findings(dest, 1 << 33, "7z", True, "3") == []
    assert fs.size_findings(dest, 1 << 33, "7z", True, ".5") == []
    assert "file_limit" in codes(fs.size_findings(dest, 1 << 32, "ZIP", True, "2"))
    assert "file_margin" in codes(fs.size_findings(dest, fs.FAT_LIMIT, "ZIP"))


def test_alias_status_and_error_fidelity(tmp_path, monkeypatch):
    source = tmp_path / "EVIDEN~1.TXT"
    source.touch()
    if os.name != "nt":
        assert fs.aliases(source)["status"] == "unsupported" and fs.aliases(source)["short_name"] is None
    def observed(_):
        return dict(long_name=source.name, short_name="OTHER~1.TXT", status="present", detail="")
    monkeypatch.setattr(fs, "aliases", observed)
    report = fs.scan(source, tmp_path / "out")
    assert report["aliases"] == [dict(path=source.name, **observed(source))]
    monkeypatch.setattr(fs, "aliases", lambda _: dict(long_name=source.name, short_name=None,
                                                       status="error", detail="unreadable"))
    report = fs.scan(source, tmp_path / "out")
    assert not report["complete"] and "alias_error" in codes(report["findings"])


@pytest.mark.skipif(os.name != "nt", reason="Native Windows directory enumeration")
def test_real_windows_alias_query(tmp_path):
    path = tmp_path / "Long evidence report 2027.txt"
    path.write_bytes(b"disposable")
    observed = fs.aliases(path)
    assert observed["long_name"] == path.name
    assert observed["status"] in {"present", "absent"}
    if observed["short_name"]:
        assert os.path.samefile(path, path.with_name(observed["short_name"]))
    profile = fs.volume(tmp_path)
    assert profile["status"] == "detected" and profile["filesystem"] != "Unknown"
    assert fs.aliases(tmp_path / "absent")["status"] == "error"


@pytest.mark.skipif(os.name == "nt", reason="POSIX mount fixture")
def test_deepest_mount_requires_complete_components(monkeypatch, tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    def row(path, name):
        return SimpleNamespace(mountpoint=str(path), fstype=name, opts="ro")
    rows = [row(tmp_path, "ext4"), row(tmp_path / "nest", "wrong"), row(nested, "apfs")]
    monkeypatch.setattr(fs.psutil, "disk_partitions", lambda **kw: rows)
    assert fs._posix_volume(nested)["filesystem"] == "apfs"
    assert fs._posix_volume(nested)["read_only"]
    rows.pop()
    assert fs._posix_volume(nested)["filesystem"] == "ext4"


def test_short_name_destination_and_alias_selection(tmp_path, monkeypatch):
    source = tmp_path / "Evidence report.txt"
    source.write_bytes(b"original")
    dest = tmp_path / "delivery"
    dest.mkdir()
    short = dest / "EVIDEN~1.TXT"
    short.write_bytes(b"original destination")
    record = dict(long_name=source.name, short_name=short.name, status="present", detail="")
    monkeypatch.setattr(fs, "aliases", lambda _: record)
    report = fs.scan(source, dest)
    assert "existing_alias" in codes(report["findings"]) and report["complete"]
    report = fs.scan(short, tmp_path / "future")
    assert "alias_spelling" in codes(report["findings"])
    assert not report["complete"] and not report["proposed_mapping"]
    assert short.read_bytes() == b"original destination"


def test_report_refuses_other_recorded_evidence(tmp_path):
    from history import HistoryStore

    other = tmp_path / "other"
    other.mkdir()
    store = HistoryStore()
    with store.connect() as conn:
        conn.execute("INSERT INTO runs(run_id,started_utc,source_path,run_dir,case_name,status) VALUES(?,?,?,?,?,?)",
                     ("sample", "2026", str(other), str(store.path.parent / "run"), "case", "done"))
    source = tmp_path / "sample"
    source.write_bytes(b"evidence")
    report = fs.scan(source, tmp_path / "prospective")
    with pytest.raises(ValueError, match="protected"):
        fs.export_report(report, other / "review.json")
    assert not list(other.iterdir())
