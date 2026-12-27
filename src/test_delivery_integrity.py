import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

import engine
from content_verification import verify_archive_member_hashes
from forensic_inventory import build_forensic_inventory
from models import CancellationToken
from test_hardening_core import callbacks, config_for
from transfer import copy_with_verification


@pytest.mark.parametrize("fmt", ["ZIP", "TAR.GZ", "TAR.BZ2"])
@pytest.mark.parametrize("extra", ["file", "other_manifest.txt", "../escape", "FILE"])
def test_unexpected_or_aliased_members(tmp_path, fmt, extra):
    source = tmp_path / "file"
    source.write_bytes(b"x")
    token = CancellationToken()
    records, _, _ = build_forensic_inventory(source, 0, token, callbacks())
    path = tmp_path / "archive"
    if fmt == "ZIP":
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("file", b"x")
            if extra == "file":
                with pytest.warns(UserWarning):
                    z.writestr(extra, b"x")
            else:
                z.writestr(extra, b"x")
    else:
        with tarfile.open(path, "w:" + fmt.split(".")[1].lower()) as tar:
            for name in ("file", extra):
                item = tarfile.TarInfo(name)
                item.size = 1
                tar.addfile(item, io.BytesIO(b"x"))
    ok, _, _ = verify_archive_member_hashes(
        path, records, {source: {"SHA256": hashlib.sha256(b"x").hexdigest()}},
        config_for(tmp_path, tmp_path, archive_fmt=fmt), token, callbacks(), 0)
    assert not ok


def test_transfer_tree_and_collision(tmp_path):
    root = tmp_path / "case"
    root.mkdir()
    (root / "a").write_bytes(b"test")
    dest = tmp_path / "destination"
    records = copy_with_verification(root, dest)
    assert records[0].verified and Path(records[0].destination).read_bytes() == b"test"
    (root / "a").write_bytes(b"changed")
    with pytest.raises(FileExistsError):
        copy_with_verification(root, dest)
    assert (dest / "case/a").read_bytes() == b"test"
    with pytest.raises(ValueError):
        copy_with_verification(root, root / "inside")
    assert not (root / "inside").exists()


def test_failed_copy_never_published(tmp_path, monkeypatch):
    source = tmp_path / "a.bin"
    source.write_bytes(b"test")
    monkeypatch.setattr("transfer.hash_file", lambda p, _: {"SHA256": str(p)})
    with pytest.raises(RuntimeError):
        copy_with_verification(source, tmp_path / "b.bin")
    assert not (tmp_path / "b.bin").exists()
    assert not list(tmp_path.glob(".fp-transfer-*"))


def test_manifest_declares_scope(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a").write_bytes(b"test")
    result, = engine.run_session(config_for(source, tmp_path / "out"), callbacks())
    manifest = json.loads(Path(result.external_manifest_json).read_bytes())
    assert manifest["files"][0]["ads_status"] == "not enumerated"
    name, digest = manifest["embedded_manifest"]
    with zipfile.ZipFile(result.archive_path) as archive:
        assert hashlib.sha256(archive.read(name)).hexdigest().upper() == digest
