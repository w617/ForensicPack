from pathlib import Path

import pytest

import resumable
from lab_tools import replicate_run
from models import CancellationToken
from test_verification_center import evidence, package


@pytest.fixture
def job(evidence, tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    return package(evidence), target


def interrupt(job, monkeypatch):
    result, target = job
    token = CancellationToken()
    sync = resumable._sync

    def stop(handle):
        sync(handle)
        if Path(handle.name).suffix == ".zip":
            token.request_cancel()

    with monkeypatch.context() as patch:
        patch.setattr(resumable, "BLOCK", 64)
        patch.setattr(resumable, "_sync", stop)
        report = replicate_run(result.run_id, [target], resume=True, token=token)
    assert report["status"] == "cancelled"
    assert not list(target.glob("ForensicPack_*"))
    work = Path(report["destinations"][0]["checkpoint"])
    partial = work / "volumes" / Path(result.archive_path).name
    assert partial.stat().st_size == 64
    return work, partial


def test_resume_partial_and_repeat(job, monkeypatch):
    result, target = job
    work, _ = interrupt(job, monkeypatch)
    report = replicate_run(result.run_id, [target], resume=True)
    assert report["status"] == "pass", report
    entry = report["destinations"][0]
    assert entry["reused_bytes"] == 64
    original = Path(result.archive_path)
    assert (Path(entry["archive_dir"]) / original.name).read_bytes() == original.read_bytes()
    assert not work.exists()
    again = replicate_run(result.run_id, [target], resume=True)
    assert again["destinations"][0]["already_delivered"]
    assert len(list(target.iterdir())) == 1


@pytest.mark.parametrize("fault", ["bytes", "metadata", "extra", "source", "oversize", "hardlink", "locked"])
def test_checkpoint_fail_closed(job, monkeypatch, fault):
    result, target = job
    work, partial = interrupt(job, monkeypatch)
    if fault == "bytes":
        partial.write_bytes(b"z" * 64)
    elif fault == "metadata":
        (work / "checkpoint.json").write_bytes(b"{}")
    elif fault == "extra":
        (partial.parent / "unrelated").touch()
    elif fault == "source":
        Path(result.archive_path).write_bytes(b"altered")
    elif fault == "oversize":
        partial.write_bytes(b"a" * (Path(result.archive_path).stat().st_size + 1))
    elif fault == "hardlink":
        (target / "keep").hardlink_to(partial)
    before = partial.read_bytes()
    if fault == "locked":
        with resumable._lock(work / "lock"):
            report = replicate_run(result.run_id, [target], resume=True)
    else:
        report = replicate_run(result.run_id, [target], resume=True)
    assert report["status"] == "failed", report
    assert partial.read_bytes() == before
    assert not list(target.glob("ForensicPack_*"))


def test_completed_copy_rechecked(job):
    result, target = job
    report = replicate_run(result.run_id, [target], resume=True)
    archive = next(Path(report["destinations"][0]["archive_dir"]).iterdir())
    archive.write_bytes(b"damaged")
    assert replicate_run(result.run_id, [target], resume=True)["status"] == "failed"
    assert archive.read_bytes() == b"damaged"


def test_cli_resume(job):
    from cli import run_cli
    result, target = job
    assert run_cli(["replicate", "--run", result.run_id, "--destination", str(target), "--resume"]) == 0
    assert len(list(target.glob("ForensicPack_*"))) == 1


def test_split_disconnect_then_resume(tmp_path, monkeypatch):
    import hashlib
    import errno
    root = tmp_path / "archives"
    target = tmp_path / "delivery"
    root.mkdir()
    target.mkdir()
    sources = {}
    parts = {}
    for i in range(1, 4):
        name = f"case.7z.{i:03d}"
        sources[name] = root / name
        payload = bytes([i]) * 256
        sources[name].write_bytes(payload)
        parts[name] = hashlib.sha256(payload).hexdigest().upper()
    row = {"run_id": "synthetic", "manifest_sha256": "1" * 64}
    sync = resumable._sync

    def disconnect(handle):
        sync(handle)
        if Path(handle.name).suffix == ".002":
            raise OSError(errno.EIO, "Simulated disconnect")

    entry = {}
    with monkeypatch.context() as patch:
        patch.setattr(resumable, "BLOCK", 64)
        patch.setattr(resumable, "_sync", disconnect)
        with pytest.raises(OSError, match="disconnect"):
            resumable.resume_delivery(target, sources, parts, row, CancellationToken(), entry)
    stage = Path(entry["checkpoint"]) / "volumes"
    assert (stage / "case.7z.001").stat().st_size == 256
    assert (stage / "case.7z.002").stat().st_size == 64
    assert not list(target.glob("ForensicPack_*"))
    resumed = {}
    resumable.resume_delivery(target, sources, parts, row, CancellationToken(), resumed)
    assert resumed["status"] == "pass" and resumed["reused_bytes"] == 320
    assert resumed["volumes"] == parts
    assert len(list(Path(resumed["archive_dir"]).iterdir())) == 3


def test_multi_target_retry(job, tmp_path, monkeypatch):
    result, target = job
    second = tmp_path / "second"
    second.mkdir()
    sync = resumable._sync

    def failed_write(handle):
        if second in Path(handle.name).parents and Path(handle.name).suffix == ".zip":
            raise OSError("Disconnected")
        sync(handle)

    with monkeypatch.context() as patch:
        patch.setattr(resumable, "_sync", failed_write)
        first = replicate_run(result.run_id, [target, second], resume=True)
    assert [e["status"] for e in first["destinations"]] == ["pass", "failed"]
    retry = replicate_run(result.run_id, [target, second], resume=True)
    assert retry["status"] == "pass"
    assert [e["already_delivered"] for e in retry["destinations"]] == [True, False]


def test_staging_cannot_be_reported_as_delivery(job, monkeypatch, tmp_path):
    from engine import run_verify_session
    from publication import inspect_publications
    from test_hardening_core import callbacks
    result, target = job
    work, partial = interrupt(job, monkeypatch)
    partial.write_bytes(Path(result.archive_path).read_bytes())
    assert inspect_publications(target)["status"] == "review_required"
    assert run_verify_session(partial, tmp_path / "verification", callbacks())[0].status == "failed"
    with pytest.raises(ValueError, match="staging"):
        replicate_run(result.run_id, [target], archive_dir=work / "volumes", resume=True)
