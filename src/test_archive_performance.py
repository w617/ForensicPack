"""Regression tests for single-pass finalization and ZIP verification."""
import hashlib
import json
import zipfile
from pathlib import Path

import pytest

import sidecars
from content_verification import verify_archive_member_hashes
from forensic_inventory import build_forensic_inventory
from models import CancellationToken
from test_hardening_core import callbacks, config_for
from test_integrity_safeguards import evidence, run


def test_package_reads_archive_hash_once(evidence, monkeypatch):
    source, _, output = evidence
    original = sidecars.hash_file
    reads = []

    def counted(path, algorithms, **kwargs):
        if path.suffix == ".zip":
            reads.append(path)
        return original(path, algorithms, **kwargs)

    monkeypatch.setattr(sidecars, "hash_file", counted)
    result = run(source, output)
    assert result.status == "success"
    assert len(reads) == 1
    archive = Path(result.archive_path)
    expected = hashlib.sha256(archive.read_bytes()).hexdigest().upper()
    assert result.hashes["SHA256"] == expected
    manifest = json.loads(Path(result.external_manifest_json).read_text())
    assert manifest["archive_parts"][archive.name] == expected
    assert sidecars.verify_checksum_file(Path(result.checksum_path))[0]


def test_archive_change_blocks_finalization(evidence, monkeypatch):
    source, case, output = evidence
    original = sidecars.hash_file

    def change(path, algorithms, **kwargs):
        result = original(path, algorithms, **kwargs)
        if path.suffix == ".zip":
            with path.open("ab") as handle:
                handle.write(b"changed")
        return result

    monkeypatch.setattr(sidecars, "hash_file", change)
    result = run(source, output, delete_source=True)
    assert result.status == "failed"
    assert case.exists()


def test_duplicate_zip_members_rejected(evidence):
    source, case, output = evidence
    output.mkdir()
    token = CancellationToken()
    cb = callbacks()
    records, _, _ = build_forensic_inventory(case, 0, token, cb)
    record = records[0]
    data = record.path.read_bytes()
    archive = output / "duplicate.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(record.archive_rel, data)
        with pytest.warns(UserWarning, match="Duplicate name"):
            handle.writestr(record.archive_rel, data)
    ok, detail, _ = verify_archive_member_hashes(
        archive, records, {record.path: {"SHA256": hashlib.sha256(data).hexdigest()}},
        config_for(source, output), token, cb, 0,
    )
    assert not ok
    assert "Duplicate ZIP member" in detail
