import hashlib

import pytest

from content_verification import verify_archive_member_hashes
from models import CancellationToken, FileRecord
from test_hardening_core import callbacks, config_for

py7zr = pytest.importorskip("py7zr")


@pytest.mark.parametrize("mode", ["normal", "encrypted", "wrong_key", "bad_hash", "extra", "missing", "alias"])
def test_stream(tmp_path, mode):
    password = "test-only" if mode in ("encrypted", "wrong_key") else None
    archive = tmp_path / "sample.7z"
    data = {"folder/data.bin": b"abcd" * 600000, "zero": b"", "more": b"two"}
    with py7zr.SevenZipFile(archive, "w", password=password, header_encryption=bool(password)) as z:
        for name, value in data.items():
            z.writestr(value, name)
        if mode == "extra":
            z.writestr(b"extra", "extra_manifest.txt")
        if mode == "alias":
            z.writestr(b"two", "MORE")
    if mode == "missing":
        data["not_present"] = b""
    if mode == "alias":
        data["MORE"] = b"two"
    records = [FileRecord(tmp_path / n, n, n, len(v), "", "") for n, v in data.items()]
    hashes = {tmp_path / n: {"SHA256": hashlib.sha256(v).hexdigest()} for n, v in data.items()}
    if mode == "bad_hash":
        hashes[tmp_path / "more"]["SHA256"] = "0" * 64
    config = config_for(tmp_path, tmp_path, archive_fmt="7z", stream_7z=True,
                        password="wrong" if mode == "wrong_key" else password)
    ok, detail, count = verify_archive_member_hashes(archive, records, hashes, config, CancellationToken(), callbacks(), 0)
    assert ok == (mode in ("normal", "encrypted")), detail
    assert count == (len(records) if ok else 0)
    assert list(tmp_path.iterdir()) == [archive]
