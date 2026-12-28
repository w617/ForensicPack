import io
import json
import os

import pytest

from ntfs_capture import capture, verify


class Reader:
    def __init__(self, root):
        self.calls = 0

    def descriptor(self, path):
        return b"synthetic descriptor"

    def streams(self, path):
        return [(":a:$DATA", 3), (":empty:$DATA", 0)] if path.is_file() else []

    def open_stream(self, path, name):
        return io.BytesIO(b"abc" if name == ":a:$DATA" else b"")


def test_companion(tmp_path):
    source = tmp_path / "input"
    source.mkdir()
    file = source / "sample"
    file.write_bytes(b"evidence")
    target = tmp_path / "output"
    with pytest.raises(ValueError):
        capture(source, source / "inside", Reader)
    result = capture(source, target, Reader)
    pin = result["index_sha256"]
    assert result["entries"] == 2 and verify(target, pin)["streams"] == 2
    assert file.read_bytes() == b"evidence"
    with pytest.raises(ValueError):
        capture(source, target, Reader)
    with pytest.raises(ValueError):
        verify(target, "0" * 64)
    (target / "00000000.bin").write_bytes(b"bad")
    with pytest.raises(ValueError, match="mismatch"):
        verify(target, pin)


def test_changing_stream(tmp_path):
    class Unstable(Reader):
        def open_stream(self, path, name):
            self.calls += 1
            return io.BytesIO(b"abc" if self.calls == 1 else b"def")

    source = tmp_path / "input"
    source.write_bytes(b"original")
    with pytest.raises(ValueError, match="verification"):
        capture(source, tmp_path / "bad", Unstable)
    assert not (tmp_path / "bad").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS required")
def test_windows_real_ads(tmp_path):
    source = tmp_path / "test.txt"
    source.write_bytes(b"ordinary")
    with open(str(source) + ":forensicpack", "wb") as stream:
        stream.write(b"named")
    output = tmp_path / "copy"
    result = capture(source, output)
    assert verify(output, result["index_sha256"])["streams"] >= 1
    entry = json.loads((output / "index.json").read_bytes())["entries"][0]
    names = [s["name"] for s in entry["streams"]]
    i = names.index(":forensicpack:$DATA")
    assert (output / f"{i:08d}.bin").read_bytes() == b"named"
    assert entry["owner_group_dacl"] and source.read_bytes() == b"ordinary"
