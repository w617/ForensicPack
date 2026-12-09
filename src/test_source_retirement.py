import json
from pathlib import Path

import engine
from history import HistoryStore
from source_retirement import recovery_details
from test_hardening_core import config_for, callbacks


def test_partial_cleanup_halts_later_retirement(tmp_path, monkeypatch):
    source = tmp_path / "source"
    first = source / "a"
    second = source / "b"
    first.mkdir(parents=True)
    second.mkdir()
    (first / "1.txt").write_text("verified")
    blocked = first / "2.txt"
    blocked.write_text("blocked")
    (second / "evidence.txt").write_text("retain")
    original = Path.unlink

    def deny(path, *args, **kwargs):
        if path == blocked:
            raise PermissionError(13, "simulated access denied", str(path))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", deny)
    config = config_for(source, tmp_path / "output", delete_source=True, threads=1, thread_strategy="fixed")
    results = engine.run_session(config, callbacks())
    one, two = results
    assert one.content_verify == "PASS"
    assert one.retirement["status"] == "partial", one.warnings
    assert one.retirement["removed_files"] == 1
    assert one.retirement["failed_path"] == str(blocked)
    assert "SOURCE PARTLY REMOVED" in one.verify
    assert blocked.exists()
    assert (second / "evidence.txt").exists()
    assert two.retirement["status"] == "blocked"
    assert "halted" in two.retirement["error"]
    recovered = recovery_details(HistoryStore().get(one.run_id))
    assert recovered["status"] == "partial"
    assert str(blocked) in recovered["unconfirmed_intents"]


def test_complete_retirement_journal(tmp_path):
    source = tmp_path / "source"
    case = source / "case"
    case.mkdir(parents=True)
    (case / "evidence").write_bytes(b"data")
    result = engine.run_session(config_for(source, tmp_path / "output", delete_source=True), callbacks())[0]
    assert result.retirement["status"] == "complete", result.warnings
    assert not case.exists()
    journal = Path(result.retirement["journal"])
    records = [json.loads(line) for line in journal.read_text().splitlines()]
    assert records[-1]["status"] == "complete"
    assert any(r["event"] == "file_removed" for r in records)


def test_retired_folder_is_not_packaged(tmp_path):
    source = tmp_path / "source"
    retained = source / ".forensicpack-retired-previous"
    retained.mkdir(parents=True)
    (retained / "original").write_bytes(b"retain")
    (source / "evidence").write_bytes(b"other")
    results = engine.run_session(config_for(source, tmp_path / "output"), callbacks())
    assert [result.case_name for result in results] == ["evidence"]
    assert retained.exists()


def test_new_file_during_retirement_is_preserved(tmp_path, monkeypatch):
    source = tmp_path / "source"
    case = source / "case"
    case.mkdir(parents=True)
    first = case / "evidence"
    first.write_bytes(b"original")
    late = case / "new_evidence"
    original = Path.unlink

    def insert_new_file(path, *args, **kwargs):
        value = original(path, *args, **kwargs)
        if path == first:
            late.write_bytes(b"new")
        return value

    monkeypatch.setattr(Path, "unlink", insert_new_file)
    result = engine.run_session(config_for(source, tmp_path / "output", delete_source=True), callbacks())[0]
    assert result.content_verify == "PASS"
    assert result.retirement["status"] == "partial"
    assert late.read_bytes() == b"new"
