"""Protected closeout and independent readback with disposable evidence and keys."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from case_workflow import complete_case, verify_delivery
from history import HistoryStore
from recovery import pending, policy_for, reconcile, restart
from verification_center import quiet_callbacks, reverify_run


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    source, out = tmp_path / "watch" / "Example", tmp_path / "packages"
    source.mkdir(parents=True)
    out.mkdir()
    (source / "image.bin").write_bytes(b"synthetic-evidence" * 8192)
    (source / "empty.txt").touch()
    return source, out


def keypair(root, name="signer", use_rsa=False):
    key = rsa.generate_private_key(65537, 2048) if use_rsa else ec.generate_private_key(ec.SECP256R1())
    private, public = root / f"{name}.pem", root / f"{name}.pub"
    private.write_bytes(key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
    fmt = pem.PublicFormat.SubjectPublicKeyInfo
    public.write_bytes(key.public_key().public_bytes(pem.Encoding.PEM, fmt))
    pin = hashlib.sha256(key.public_key().public_bytes(pem.Encoding.DER, fmt)).hexdigest()
    return dict(signing_key=private, trusted_public_key=public, expected_signer=pin)


@pytest.mark.parametrize(("encrypted", "signed"), [(True, True), (True, False), (False, True)])
def test_protected_closeout(tmp_path, monkeypatch, case, encrypted, signed):
    source, out = case
    signing = keypair(tmp_path, use_rsa=not encrypted) if signed else {}
    pin = signing.get("expected_signer")
    password = "Synthétique-🔒123" * 8 if encrypted else None
    if encrypted:
        py7zr = pytest.importorskip("py7zr")
        assert len(password) == 128
    monkeypatch.setattr("archivers.find_7zip", lambda *a: pytest.fail("Unexpected external 7z dependency"))
    report = complete_case(source, out, "Demo", password=password, **signing)
    expected = {"encrypted": encrypted, "signer": pin}
    assert report["protection"] == expected
    assert json.loads(Path(report["receipt"]).read_text("utf-8"))["protection"] == expected
    assert policy_for(report["run_id"]) == dict(expected, certificate=None)
    verification = report["verification"]
    assert verification["members"] == 2
    assert verification["trusted_key_sha256"] == pin
    assert verification["signature_status"] == ("verified" if signed else "not_requested")
    assert report["source_retained"] and (source / "image.bin").read_bytes() == b"synthetic-evidence" * 8192
    archive = out / verification["archive"]
    assert archive.suffix == (".7z" if encrypted else ".zip")
    options = dict(trusted_public_key=signing["trusted_public_key"], signature=report["signature_path"]) if signed else {}
    if encrypted:
        assert verification["archive_encryption"] == "7z-aes256-headers"
        with pytest.raises(py7zr.exceptions.PasswordRequired):
            with py7zr.SevenZipFile(archive):
                pytest.fail("Headers should be encrypted")
        for incorrect in (None, "incorrect-password"):
            with pytest.raises(ValueError):
                verify_delivery(report["manifest"], out, report["manifest_sha256"], incorrect, **options)
        assert reverify_run(report["run_id"], password="incorrect-password")["status"] == "failed"
        assert not list(out.glob("*.zip"))
        for folder in (out, tmp_path / "state"):
            for path in folder.rglob("*"):
                if path.is_file():
                    data = path.read_bytes()
                    assert password.encode() not in data and b"synthetic-evidence" not in data
    assert reverify_run(report["run_id"], password=password)["status"] == "pass"
    assert verify_delivery(report["manifest"], out, report["manifest_sha256"], password, **options)["members"] == 2
    if signed:
        Path(report["signature_path"]).write_bytes(b"changed")
        with pytest.raises(ValueError, match="signature"):
            verify_delivery(report["manifest"], out, report["manifest_sha256"], password, **options)


@pytest.mark.parametrize("changed", ["signing_key", "trusted_public_key", "expected_signer"])
def test_signer_binding_rejected_before_packaging(tmp_path, case, changed):
    source, out = case
    settings = keypair(tmp_path)
    settings[changed] = keypair(tmp_path, "changed")[changed]
    with pytest.raises(ValueError):
        complete_case(source, out, "Demo", **settings)
    assert not list(out.iterdir())


def test_signer_changed_after_preflight(tmp_path, monkeypatch, case):
    from sidecars import _sign_manifest
    source, out = case
    replacement = keypair(tmp_path, "replacement")

    def swapped(manifest, key, sig):
        _sign_manifest(manifest, replacement["signing_key"], sig)

    monkeypatch.setattr("sidecars._sign_manifest", swapped)
    with pytest.raises(ValueError, match="review"):
        complete_case(source, out, "Demo", **keypair(tmp_path))
    assert not list(out.glob("*.zip"))
    assert not list((tmp_path / "state").rglob("case-review.json"))
    assert (source / "image.bin").is_file()


@pytest.mark.parametrize("password", ["", "short", "password-123\n", "x" * 129])
def test_unusable_secret_never_falls_back_to_zip(case, password):
    source, out = case
    with pytest.raises(ValueError):
        complete_case(source, out, "Demo", password=password)
    assert not list(out.iterdir())


def test_unencrypted_header_fails_closed(tmp_path, case, monkeypatch):
    py7zr = pytest.importorskip("py7zr")
    source, out = case
    writer = py7zr.SevenZipFile

    def drop_header_encryption(*args, **kwargs):
        if "header_encryption" in kwargs:
            kwargs["header_encryption"] = False
        return writer(*args, **kwargs)

    monkeypatch.setattr(py7zr, "SevenZipFile", drop_header_encryption)
    with pytest.raises(ValueError, match="review"):
        complete_case(source, out, "Demo", password="synthetic-pass")
    assert not list(out.glob("*.7z"))
    assert not list((tmp_path / "state").rglob("case-review.json"))


@pytest.mark.parametrize("phase", ["verification", "committed"])
def test_abrupt_stop_retains_protected_writer_and_signer(tmp_path, case, phase):
    pytest.importorskip("py7zr")
    source, out = case
    keys = keypair(tmp_path)
    private, public = keys["signing_key"], keys["trusted_public_key"]
    script = """
import core_v2, os, recovery, sys
from pathlib import Path
from case_workflow import complete_case
saved = recovery.committed
def stop_after_commit(*args):
    saved(*args)
    os._exit(74)
if sys.argv[6] == "committed":
    recovery.committed = stop_after_commit
else:
    core_v2.verify_archive_member_hashes = lambda *args, **kwargs: os._exit(74)
complete_case(Path(sys.argv[1]), Path(sys.argv[2]), "Demo", signing_key=Path(sys.argv[3]),
              trusted_public_key=Path(sys.argv[4]), expected_signer=sys.argv[5], password=sys.stdin.read())
"""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(str(Path(p).absolute()) for p in sys.path))
    child = subprocess.run([sys.executable, "-c", script, str(source), str(out), str(private), str(public),
                            keys["expected_signer"], phase], env=env, input=b"synthetic-pass", timeout=60)
    assert child.returncode == 74
    point, = pending()
    run = point["run"]
    assert point["phase"] == phase
    assert not list((tmp_path / "state").rglob("case-review.json"))
    if phase == "verification":
        with pytest.raises(ValueError):
            restart(run, tmp_path / "restart", quiet_callbacks(), signing_key=private, trusted=public)
        resumed = restart(run, tmp_path / "restart", quiet_callbacks(), password="synthetic-pass",
                          signing_key=private, trusted=public)
        assert resumed["status"] == "success"
        row = HistoryStore().get(resumed["new_run"])
        result = verify_delivery(row["manifest_path"], tmp_path / "restart", password="synthetic-pass",
                                 trusted_public_key=public, signature=row["manifest_path"] + ".sig")
        assert result["archive_encryption"] == "7z-aes256-headers"
        assert result["trusted_key_sha256"] == keys["expected_signer"]
    else:
        assert reconcile(run, password="incorrect-pass", trusted=public)["status"] == "failed"
        reconciled = reconcile(run, password="synthetic-pass", trusted=public)
        assert reconciled["status"] == "pass" and reconciled["warning"]
        assert HistoryStore().get(run)["status"] == "warning"
    assert (source / "image.bin").is_file()
