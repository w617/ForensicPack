"""Detached signatures over exact ForensicPack native bundle checksum files."""
import re
import tempfile
from pathlib import Path

from provenance import sign_bytes, verify_bytes
from transfer import _identity, publish_new
from vault import digest


def checksum(archive):
    if not re.fullmatch(r"ForensicPack-[A-Za-z0-9_.-]+\.(?:tar\.gz|zip|deb)", archive.name):
        raise ValueError("Expected an unmodified ForensicPack native bundle name")
    return archive.with_name(archive.name + ".sha256")


def _read(path, limit):
    if _identity(path)[3] > limit:
        raise ValueError("Oversized release metadata")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid release metadata")
    return data


def release(archive, public, signing_key=None):
    path = checksum(archive)
    raw = _read(path, 1024)
    signature = path.with_name(path.name + ".sig")
    if signing_key is None:
        key = verify_bytes(raw, _read(signature, 16384), public)
    actual = digest(archive)
    text = raw.decode("ascii", "strict")
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1 or text not in (lines[0], lines[0] + "\n", lines[0] + "\r\n"):
        raise ValueError("Invalid checksum file")
    parts = lines[0].split(maxsplit=1)
    if len(parts) != 2 or parts[1].lstrip(" *") != archive.name:
        raise ValueError("Checksum does not name the bundle")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]) or parts[0].lower() != actual:
        raise ValueError("Bundle differs from checksum")
    if signing_key is not None:
        signed = sign_bytes(raw, signing_key)
        key = verify_bytes(raw, signed, public)
        with tempfile.TemporaryDirectory(dir=archive.parent) as folder:
            stage = Path(folder) / "release.sig"
            stage.write_bytes(signed)
            if _read(path, 1024) != raw or _read(stage, 16384) != signed or digest(archive) != actual:
                raise ValueError("Release inputs changed")
            publish_new(stage, signature)
    return {"bundle": archive.name, "sha256": actual, "signer_sha256": key,
            "status": "signed" if signing_key else "verified"}


def arguments(parser):
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--trusted-public-key", required=True, type=Path)
