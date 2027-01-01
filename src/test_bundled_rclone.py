"""Offline build checks. No remote storage account, network access or trusted workstation keys."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import pytest

from scripts import stage_rclone as stage


@pytest.mark.parametrize("system,machine,expected,binary", [
    ("Linux", "x86_64", "linux-amd64", "rclone"),
    ("Windows", "AMD64", "windows-amd64", "rclone.exe"),
    ("Darwin", "arm64", "osx-arm64", "rclone"),
    ("Darwin", "x86_64", "osx-amd64", "rclone"),
])
def test_release_target(system, machine, expected, binary):
    assert stage.target(system, machine) == (f"rclone-{stage.VERSION}-{expected}.zip", binary)
    with pytest.raises(ValueError):
        stage.target(system, "unknown")


def test_require_one_exact_signed_entry():
    name, _ = stage.target("Linux", "x86_64")
    valid = "a" * 64 + "  " + name + "\n"
    assert stage.checksum(valid, name) == "a" * 64
    for bad in ("", valid * 2, valid.replace(".zip", ".zip.asc"), valid.replace("linux", "windows")):
        with pytest.raises(ValueError):
            stage.checksum(bad, name)


def test_signer_and_authenticated_content(tmp_path, monkeypatch):
    monkeypatch.setattr(stage.shutil, "which", lambda _: "gpg")
    status = "[GNUPG:] VALIDSIG " + stage.SIGNER + " 2026-12-09"
    signed = b"-----BEGIN PGP SIGNED MESSAGE-----\nunsigned noise"

    def verify(argv, **kwargs):
        assert "--no-auto-key-retrieve" in argv and kwargs["check"]
        if "--decrypt" in argv:
            (tmp_path / "verified.txt").write_text("signed text")
        return subprocess.CompletedProcess(argv, 0, stdout=status.encode())

    monkeypatch.setattr(stage.subprocess, "run", verify)
    assert stage.verify_manifest(signed, tmp_path) == "signed text"
    status = status.replace(stage.SIGNER, "0"*40)
    with pytest.raises(ValueError, match="signer"):
        stage.verify_manifest(signed, tmp_path)
    with pytest.raises(ValueError, match="clear-signed"):
        stage.verify_manifest(b"plain text", tmp_path)


def test_stage_rejects_tamper_and_extracts_only_binary(tmp_path):
    filename, executable = stage.target("Windows", "AMD64")
    raw = io.BytesIO()
    with ZipFile(raw, "w") as archive:
        archive.writestr(Path(filename).stem + "/" + executable, b"mock binary")
        archive.writestr("../not-extracted", b"irrelevant")
    data = raw.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    with pytest.raises(ValueError, match="SHA-256"):
        stage.extract(data + b"x", digest, filename, executable, tmp_path)
    assert not list(tmp_path.iterdir())
    assert stage.extract(data, digest, filename, executable, tmp_path).read_bytes() == b"mock binary"
    assert not (tmp_path.parent / "not-extracted").exists()


def test_frozen_version_check_rejects_missing_binary_license_and_wrong_version(monkeypatch, tmp_path):
    import cli
    from remote_storage import rclone_executable

    tools = tmp_path / "tools"
    tools.mkdir()
    binary = tools / ("rclone.exe" if os.name == "nt" else "rclone")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setenv("RCLONE_CONFIG", "should not propagate")
    with pytest.raises(RuntimeError):
        rclone_executable()
    binary.write_bytes(b"synthetic")
    binary.chmod(0o700)
    calls = []

    def version(argv, **kwargs):
        calls.append(argv)
        assert "RCLONE_CONFIG" not in kwargs["env"]
        return subprocess.CompletedProcess(argv, 0, stdout=f"rclone {stage.VERSION}\n".encode())

    monkeypatch.setattr(subprocess, "run", version)
    args = ["transfer-engine", "--require-bundled", "--expected-version"]
    assert cli.run_cli([*args, stage.VERSION]) == 1
    assert not calls
    (tools / "rclone-LICENSE.txt").write_bytes((stage.RESOURCES / "COPYING.txt").read_bytes())
    assert cli.run_cli([*args, "v0.0.0"]) == 1
    assert cli.run_cli([*args, stage.VERSION]) == 0
    assert calls == [[str(binary), "version"]] * 2
