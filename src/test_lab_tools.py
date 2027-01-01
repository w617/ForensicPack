import json
from pathlib import Path

from history import HistoryStore
from lab_tools import benchmark_storage, replicate_run
from models import CancellationToken
from test_verification_center import evidence, package


def test_benchmark_is_bounded_and_cleans_scratch(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "metadata"))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    sentinel = scratch / "keep.txt"
    sentinel.write_text("keep")
    result = benchmark_storage(scratch, 1)
    assert result["bytes"] == 1048576
    assert set(result["mib_per_second"]) == {"write_fsync", "read", "sha256_read"}
    assert list(scratch.iterdir()) == [sentinel]
    assert Path(result["report_path"]).is_file()


def test_package_phase_metrics_in_history(evidence):
    result = package(evidence, report_json=True)
    assert {"inventory", "source_hash", "archive", "verify", "archive_hash", "finalization"} <= result.phase_seconds.keys()
    row = HistoryStore().get(result.run_id)
    report = json.loads(row["result_json"])
    assert report["Slowest Measured Phase"]
    assert report["Archive Creation MiB/s"] >= 0
    paths = json.loads(row["reports_json"])
    session = json.loads(Path(next(p for p in paths if p.endswith(".json"))).read_text())
    assert session["items"][0]["Archive Hash Seconds"] >= 0


def test_replicate_to_two_destinations(evidence, tmp_path):
    result = package(evidence)
    original = Path(result.archive_path)
    before = original.read_bytes()
    destinations = [tmp_path / "copy1", tmp_path / "copy2"]
    for target in destinations:
        target.mkdir()
        (target / original.name).write_bytes(b"unrelated")
    copied = replicate_run(result.run_id, destinations)
    assert copied["status"] == "pass", copied
    assert len(copied["destinations"]) == 2
    for entry, target in zip(copied["destinations"], destinations):
        assert (target / original.name).read_bytes() == b"unrelated"
        folder = Path(entry["archive_dir"])
        assert list(folder.iterdir()) == [folder / original.name]
        assert (folder / original.name).read_bytes() == before
    assert original.read_bytes() == before
    assert Path(copied["report_path"]).is_file()
    assert evidence[1].exists()


def test_replicate_rejects_corruption(evidence, tmp_path):
    result = package(evidence)
    Path(result.archive_path).write_bytes(b"changed")
    target = tmp_path / "copy"
    target.mkdir()
    copied = replicate_run(result.run_id, [target])
    assert copied["status"] == "failed"
    assert not list(target.iterdir())


def test_replicate_cancellation(evidence, tmp_path):
    result = package(evidence)
    target = tmp_path / "copy"
    target.mkdir()
    token = CancellationToken()
    token.request_cancel()
    copied = replicate_run(result.run_id, [target], token=token)
    assert copied["status"] == "cancelled"
    assert not list(target.iterdir())


def test_benchmark_rejects_held_evidence_and_bad_readback(tmp_path, monkeypatch):
    import pytest
    import lab_tools
    from test_hardening_core import config_for
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "metadata"))
    evidence = tmp_path / "held"
    evidence.mkdir()
    original = evidence / "original.bin"
    original.write_bytes(b"evidence")
    store = HistoryStore()
    store.begin("held-run", tmp_path / "records", evidence, tmp_path / "package" / "archive.zip",
                config_for(evidence, tmp_path / "package"))
    with pytest.raises(ValueError, match="overlaps"):
        benchmark_storage(evidence, 1)
    assert list(evidence.iterdir()) == [original]
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(lab_tools, "hash_file", lambda *a, **k: {"SHA256": "0"*64})
    with pytest.raises(ValueError, match="readback"):
        benchmark_storage(scratch, 1)
    assert not list(scratch.iterdir())


def test_replication_blocks_unrelated_evidence(evidence, tmp_path):
    import pytest
    from test_hardening_core import config_for
    result = package(evidence)
    protected = tmp_path / "protected"
    protected.mkdir()
    store = HistoryStore()
    store.begin("another-case", tmp_path / "records", protected, tmp_path / "other-delivery" / "other.zip",
                config_for(protected, tmp_path / "other-delivery"))
    valid = tmp_path / "valid-copy"
    valid.mkdir()
    with pytest.raises(ValueError, match="overlaps"):
        replicate_run(result.run_id, [valid, protected], store=store)
    assert not list(valid.iterdir()) and not list(protected.iterdir())
