"""Direct package validation using disposable local evidence."""
import hashlib
import json
from pathlib import Path
import shutil
from threading import Event

import pytest

import engine
from direct_package import prepare, validate_offer, verify_received
from history import HistoryStore
from test_hardening_core import callbacks, config_for


def make_run(tmp_path, **options):
    source = tmp_path / "direct-source"
    source.mkdir()
    (source / "evidence.bin").write_bytes(bytes(range(256)) * 64)
    result, = engine.run_session(config_for(source, tmp_path / "direct-output", **options), callbacks())
    assert result.status == "success"
    return result.run_id


def quiet(*args):
    pass


@pytest.fixture
def staged(tmp_path):
    run = make_run(tmp_path)
    offer, paths = prepare(run, quiet, Event())
    dest = tmp_path / "incoming"
    dest.mkdir()
    for entry, path in zip(offer["files"], paths):
        shutil.copyfile(path, dest / entry["name"])
    return offer, dest


def test_readback(staged):
    from case_workflow import verify_delivery
    offer, dest = staged
    seen = []
    verify_received(offer, dest, lambda *p: seen.append(p), Event())
    assert seen[-1][1] == seen[-1][2] == sum(item["size"] for item in offer["files"])
    result = verify_delivery(dest / "manifest.json", dest, HistoryStore().get(offer["run"])["manifest_sha256"])
    assert result["content_status"] == "verified"


@pytest.mark.parametrize("bad", [
    "../file.zip", "file.zip:Zone.Identifier", "file\\part.zip", "/file.zip", "x.exe", "x.zip ",
    "manifest.json", "MANIFEST.JSON", "receipt.json", "COM2.zip", "NUL.txt.zip", "LPT¹.zip",
    "a\u202ezip.exe", "ab\ncd", "A" * 256, "", 3, None
])
def test_names(bad):
    payload = {"run": "a" * 32, "case": "evidence.bin", "files": [
        {"name": name, "size": 5, "sha256": "a" * 64} for name in ("manifest.json", bad)]}
    with pytest.raises(ValueError):
        validate_offer(payload)


def test_strict_limits_and_split_volumes():
    offer = {"run": "a" * 32, "case": "case", "files": [
        {"name": name, "size": 8, "sha256": "b" * 64}
        for name in ("manifest.json", "case.7z.001", "case.7z.002")]}
    validate_offer(offer)
    for key, val in [("name", "case.7z.003"), ("size", True), ("size", -5), ("size", 0),
                     ("size", 1 << 50), ("sha256", "wrong"), ("path", "a"), ("name", "case.7z.001")]:
        with pytest.raises(ValueError):
            validate_offer(dict(offer, files=offer["files"][:-1] + [{**offer["files"][-1], key: val}]))
    with pytest.raises(ValueError):
        validate_offer(dict(offer, case="../case"))
    with pytest.raises(ValueError):
        validate_offer(dict(offer, target="local"))
    offer["files"][0]["size"] = (64 << 20) + 1
    with pytest.raises(ValueError):
        validate_offer(offer)


def test_corrupt_archive_and_manifest(staged):
    offer, dest = staged
    archive = dest / offer["files"][-1]["name"]
    archive.write_bytes(b"!" + archive.read_bytes()[1:])
    with pytest.raises(ValueError, match="SHA-256"):
        verify_received(offer, dest, quiet, Event())
    offer["files"][-1]["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="differs"):
        verify_received(offer, dest, quiet, Event())


def test_wrong_manifest(staged):
    offer, dest = staged
    path = dest / "manifest.json"
    data = json.loads(path.read_bytes())
    for key, val in [("run_id", "0" * 32), ("case_name", "other"), ("archive_format", "TAR.GZ"),
                     ("scan_issues", ["missing"]), ("content_verification", "FAIL"), ("archive_parts", {})]:
        raw = json.dumps({**data, key: val}).encode()
        path.write_bytes(raw)
        offer["files"][0].update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        with pytest.raises(ValueError):
            verify_received(offer, dest, quiet, Event())


def test_recheck_blocks_send(tmp_path):
    run = make_run(tmp_path)
    store = HistoryStore()
    store.record_verification(run, "failed", {})
    with pytest.raises(ValueError, match="recheck"):
        prepare(run, quiet, Event())
    store.record_verification(run, "pass", {})
    prepare(run, quiet, Event())
    archive = Path(store.get(run)["archive_path"])
    archive.write_bytes(b"damaged")
    with pytest.raises(ValueError, match="SHA-256"):
        prepare(run, quiet, Event())


def test_link_and_extra_files(staged):
    offer, dest = staged
    extra = dest / "unrelated"
    extra.touch()
    with pytest.raises(ValueError, match="Unexpected"):
        verify_received(offer, dest, quiet, Event())
    extra.unlink()
    path = dest / "manifest.json"
    try:
        (dest.parent / "alias").hardlink_to(path)
    except OSError:
        pytest.skip("Hard links unavailable")
    with pytest.raises(ValueError, match="unlinked"):
        verify_received(offer, dest, quiet, Event())


def test_cancel_during_readback(staged):
    offer, dest = staged
    cancel = Event()
    with pytest.raises(InterruptedError):
        verify_received(offer, dest, lambda *args: cancel.set(), cancel)
    with pytest.raises(InterruptedError):
        prepare(offer["run"], quiet, cancel)


def test_signed_package(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    private = tmp_path / "private.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    offer, paths = prepare(make_run(tmp_path, signing_key_path=private), quiet, Event())
    assert [i["name"] for i in offer["files"]] == ["manifest.json", "manifest.json.sig", "evidence.bin.zip"]
    assert private not in paths
    assert paths[1].read_bytes() == Path(str(paths[0]) + ".sig").read_bytes()


def test_same_size_replacement_is_not_streamed(tmp_path):
    from direct_package import open_checked

    offer, paths = prepare(make_run(tmp_path), quiet, Event())
    archive = paths[-1]
    replacement = tmp_path / "different"
    replacement.write_bytes(b"x" * archive.stat().st_size)
    replacement.replace(archive)
    with pytest.raises(ValueError, match="changed before"):
        with open_checked(archive, offer["files"][-1]["size"], paths.identities[archive]):
            pytest.fail("A substituted file reached the sender")


def test_changed_history_manifest(tmp_path):
    run = make_run(tmp_path)
    manifest = Path(HistoryStore().get(run)["manifest_path"])
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(ValueError, match="Retained manifest"):
        prepare(run, quiet, Event())


def test_duplicate_manifest_field(staged):
    offer, dest = staged
    path = dest / "manifest.json"
    raw = b'{"archive_parts":{},' + path.read_bytes()[1:]
    path.write_bytes(raw)
    offer["files"][0].update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="Duplicate field"):
        verify_received(offer, dest, quiet, Event())
