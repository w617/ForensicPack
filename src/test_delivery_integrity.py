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


@pytest.mark.parametrize("fmt", ["ZIP", "TAR.GZ", "TAR.BZ2"])
def test_external_manifest_only_round_trip(tmp_path, monkeypatch, fmt):
    from case_workflow import verify_delivery
    from recipient_verify import main
    source, output = tmp_path / "source", tmp_path / "out"
    source.mkdir()
    (source / "item").write_bytes(b"retained evidence")
    result, = engine.run_session(config_for(source, output, archive_fmt=fmt,
                                            embed_manifest_in_archive=False), callbacks())
    assert result.status == "success" and result.content_verify == "PASS"
    manifest = Path(result.external_manifest_json)
    data = json.loads(manifest.read_bytes())
    assert data["embedded_manifest"] is None
    recipient = tmp_path / "recipient"
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(recipient))
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert main(["--manifest", str(manifest), "--archive-dir", str(output), "--manifest-sha256", pin]) == 0
    assert not recipient.exists()
    other = tmp_path / "other.json"
    missing = dict(data)
    del missing["embedded_manifest"]
    invalid = [json.dumps(missing), json.dumps(data).replace('"embedded_manifest": null',
               '"embedded_manifest": false, "embedded_manifest": null')]
    invalid.extend(json.dumps(dict(data, embedded_manifest=v)) for v in ("", False, [], ["", "0" * 64]))
    data["files"][0]["hashes"]["SHA256"] = "0" * 64
    invalid.append(json.dumps(data))
    for raw in invalid:
        other.write_bytes(raw.encode())
        with pytest.raises(ValueError):
            verify_delivery(other, output, hashlib.sha256(other.read_bytes()).hexdigest())
    assert (source / "item").read_bytes() == b"retained evidence"


def test_case_review_and_portable_readback(tmp_path, monkeypatch):
    from case_workflow import complete_case, verify_delivery
    case = tmp_path / "incoming" / "case"
    case.mkdir(parents=True)
    for name in ("a", "b"):
        (case / name).write_bytes(b"test")
    out, replica = tmp_path / "out", tmp_path / "backup"
    out.mkdir()
    replica.mkdir()
    receipt = complete_case(case, out, "LAB-01", [replica])
    assert receipt["duplicate_logical_bytes"] == 4
    assert receipt["source_retained"] and len(list(case.iterdir())) == 2
    assert Path(receipt["receipt"]).is_file()
    copy = Path(receipt["replication"]["destinations"][0]["archive_dir"])
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "recipient"))
    manifest = Path(receipt["manifest"])
    digest = receipt["manifest_sha256"]
    assert verify_delivery(manifest, copy, digest)["members"] == 2
    assert not (tmp_path / "recipient").exists()
    with pytest.raises(ValueError):
        verify_delivery(manifest, copy, "0" * 64)
    next(copy.iterdir()).write_bytes(b"damage")
    with pytest.raises(ValueError):
        verify_delivery(manifest, copy, digest)
    with pytest.raises(ValueError):
        complete_case(case, out, "LAB-01")


@pytest.mark.parametrize("fmt", ["TAR.ZST", "TAR.GZ", "TAR.BZ2"])
def test_tar_delivery(fmt, tmp_path):
    from case_workflow import verify_delivery
    if fmt == "TAR.ZST":
        pytest.importorskip("zstandard")
    src = tmp_path / "src"
    src.mkdir()
    (src / "item").write_bytes(b"abcdefgh" * 300000)
    result, = engine.run_session(config_for(src, tmp_path / "out", archive_fmt=fmt), callbacks())
    assert result.status == "success", result.warnings
    manifest = Path(result.external_manifest_json)
    assert verify_delivery(manifest, tmp_path / "out", hashlib.sha256(manifest.read_bytes()).hexdigest())["members"] == 1


def test_supplemental_hash(tmp_path):
    pytest.importorskip("blake3")
    from hashing import hash_file
    p = tmp_path / "empty"
    p.touch()
    assert hash_file(p, ["BLAKE3"])["BLAKE3"].lower() == (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")


def test_competing_destination_survives(tmp_path, monkeypatch):
    import core_v2
    original = core_v2.publish_new

    def race(staged, target):
        target.write_bytes(b"other process")
        original(staged, target)

    monkeypatch.setattr(core_v2, "publish_new", race)
    source = tmp_path / "source"
    source.mkdir()
    (source / "input").write_bytes(b"data")
    result, = engine.run_session(config_for(source, tmp_path / "out", delete_source=True), callbacks())
    assert result.status == "failed"
    assert (source / "input").exists()
    assert (tmp_path / "out/input.zip").read_bytes() == b"other process"


def test_strict_cli(tmp_path):
    from cli import run_cli
    source = tmp_path / "src"
    source.mkdir()
    args = ["pack", "--source", str(source), "--output", str(tmp_path / "out"), "--format", "zip", "--strict-result"]
    assert run_cli(args) == 2
    (source / "a").write_bytes(b"text")
    assert run_cli(args) == 0
    assert run_cli(args + ["--skip-existing"]) == 2


@pytest.mark.parametrize("damage", ["truncate", "trailing", "checksum"])
def test_zstandard_frame_must_be_complete(tmp_path, damage):
    pytest.importorskip("zstandard")
    from archivers import verify_archive
    from archive_streams import tar_stream
    path = tmp_path / "a.tar.zst"
    with tar_stream(path, "TAR.ZST", 3) as archive:
        info = tarfile.TarInfo("small")
        info.size = 3
        archive.addfile(info, io.BytesIO(b"abc"))
    data = path.read_bytes()
    path.write_bytes({"truncate": data[:-1], "trailing": data + b"other",
                      "checksum": data[:-1] + bytes([data[-1] ^ 1])}[damage])
    assert not verify_archive(path, "TAR.ZST", callbacks())


def test_macos_system_aliases(monkeypatch):
    import transfer
    monkeypatch.setattr(transfer.sys, "platform", "darwin")
    if transfer.os.name == "nt":
        pytest.skip("POSIX path semantics")
    monkeypatch.setattr(Path, "is_symlink", lambda p: True)
    for name in ("var", "tmp"):
        for prefix in ("", "/"):
            monkeypatch.setattr(transfer.os, "readlink", lambda p: prefix + "private/" + name)
            assert transfer.native_path(f"/{name}/folder/link") == Path(f"/private/{name}/folder/link")
            assert transfer.native_path("/other/var/folder") == Path("/other/var/folder")
        monkeypatch.setattr(transfer.os, "readlink", lambda p: "/arbitrary")
        assert transfer.native_path(f"/{name}/case") == Path(f"/{name}/case")
