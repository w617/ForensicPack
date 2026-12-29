import hashlib
import json
import os

import pytest

from case_workflow import verify_delivery
from chunk_recovery import recover
from delivery_volumes import verified_parts

py7zr = pytest.importorskip("py7zr")


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("password", [None, "sample"])
def test_numbered_delivery(tmp_path, password, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    plain = os.urandom(65536)
    single = tmp_path / "example.7z"
    with py7zr.SevenZipFile(single, "w", password=password, header_encryption=bool(password)) as archive:
        archive.writestr(plain, "folder/item")
    raw = single.read_bytes()
    single.unlink()
    objects = tmp_path / "objects"
    objects.mkdir()
    parts, volumes = {}, []
    for i, start in enumerate(range(0, len(raw), 12345), 1):
        chunk = raw[start:start + 12345]
        name, obj = f"example[1].7z.{i:03d}", f"{i:032x}"
        (tmp_path / name).write_bytes(chunk)
        (objects / obj).write_bytes(chunk)
        parts[name] = sha(chunk)
        volumes.append(dict(name=name, size=len(chunk), sha=sha(chunk), chunks=[dict(object_id=obj, sha=sha(chunk))]))
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps(dict(schema="org.forensicpack.package-manifest/v1", archive_format="7z",
        content_verification="PASS", scan_issues=[], embedded_manifest=None,
        archive_parts=dict(reversed(parts.items())), files=[dict(archive_path="folder/item", relative_path="item",
        size=len(plain), hashes={"SHA256": sha(plain)})])), encoding="utf8")
    pin = sha(manifest.read_bytes())
    assert verify_delivery(manifest, tmp_path, pin, password)["archive_parts"] == parts
    if password:
        with pytest.raises(ValueError):
            verify_delivery(manifest, tmp_path, pin, "wrong")
    index = tmp_path / "index.json"
    mapping = dict(schema="org.forensicpack.chunk-index/v1", id="b"*32, block=64 << 20,
                   manifest_sha256=pin, volumes=volumes)
    index.write_text(json.dumps(mapping), encoding="utf8")
    restored = tmp_path / "restored"
    result = recover(index, sha(index.read_bytes()), restored, chunks=objects, manifest=manifest, password=password)
    assert result["delivery"]["members"] == 1
    assert {p.name: sha(p.read_bytes()) for p in restored.iterdir()} == parts
    volumes.pop()
    index.write_text(json.dumps(mapping), encoding="utf8")
    with pytest.raises(ValueError, match="manifest volumes"):
        recover(index, sha(index.read_bytes()), tmp_path / "bad", chunks=objects, manifest=manifest, password=password)
    assert not (tmp_path / "bad").exists()
    extra = tmp_path / "example[1].7z.099"
    extra.touch()
    with pytest.raises(ValueError, match="unexpected"):
        verify_delivery(manifest, tmp_path, pin, password)
    extra.unlink()
    second = tmp_path / "example[1].7z.002"
    second.write_bytes(b"damaged")
    with pytest.raises(ValueError, match="mismatched"):
        verify_delivery(manifest, tmp_path, pin, password)
    second.unlink()
    with pytest.raises(ValueError, match="Missing"):
        verify_delivery(manifest, tmp_path, pin, password)


def test_gap_and_wrong_format(tmp_path):
    parts = {"a.001": "0"*64, "a.003": "0"*64}
    with pytest.raises(ValueError, match="unexpected"):
        verified_parts(tmp_path, parts, "7z")
    with pytest.raises(ValueError, match="numbered"):
        verified_parts(tmp_path, parts, "ZIP")
