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


def test_restore_isolated(tmp_path):
    import tempfile
    from ntfs_restore import restore

    class Writer(Reader):
        def __init__(self, root):
            self.blobs = {}
            self.applied = {}

        def create_stream(self, path, name):
            blob = tempfile.NamedTemporaryFile(dir=tmp_path, delete=False)
            self.blobs[path, name] = blob.name
            return blob

        def open_stream(self, path, name):
            return open(self.blobs[path, name], "rb")

        def apply(self, path, descriptor):
            self.applied[path] = descriptor

    src = tmp_path / "original"
    src.mkdir()
    data = src / "sample"
    data.write_bytes(b"ordinary")
    companion = tmp_path / "companion"
    pin = capture(src, companion, Reader)["index_sha256"]
    output = tmp_path / "new"
    writer = Writer(tmp_path)
    report = restore(src, companion, pin, output, src, lambda _: writer)
    assert report["security_applied"] and len(writer.applied) == 2
    assert report["streams"] == 2 and (output / "sample").read_bytes() == data.read_bytes()
    with pytest.raises(FileExistsError):
        restore(src, companion, pin, output, factory=Writer)
    with pytest.raises(ValueError, match="overlaps"):
        restore(src, companion, pin, src / "inside", factory=Writer)
    data.write_bytes(b"modified")
    with pytest.raises(ValueError):
        restore(src, companion, pin, tmp_path / "failed", factory=Writer)
    assert not (tmp_path / "failed").exists()
    assert data.read_bytes() == b"modified"


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS required")
def test_windows_restore(tmp_path):
    from ntfs_restore import restore
    source = tmp_path / "original"
    source.write_bytes(b"main")
    with open(str(source) + ":named", "wb") as stream:
        stream.write(b"alternate")
    folder = tmp_path / "metadata"
    pin = capture(source, folder)["index_sha256"]
    output = tmp_path / "restored"
    index = json.loads((folder / "index.json").read_bytes())
    record = index["entries"][0]
    assert "access_time" in record and isinstance(record["access_time"], int)
    assert isinstance(record.get("allocation_bytes"), int) and record.get("sparse") in (True, False)
    assert record["storage_attributes"] == source.stat().st_file_attributes
    assert not record["sparse"]
    result = restore(source, folder, pin, output, source)
    assert result["timestamps_applied"] == 1 and result["access_times_applied"] == 1
    assert output.stat().st_mtime_ns == source.stat().st_mtime_ns
    created = lambda path: getattr(path.stat(), "st_birthtime_ns", path.stat().st_ctime_ns)
    assert created(output) == created(source)
    assert output.stat().st_atime_ns // 100 + 116444736000000000 == record["access_time"]
    assert "SACL" in " ".join(result["not_restored"]) and "Sparse" in " ".join(result["not_restored"])
    assert "Not a filesystem image" in result["scope"]
    assert output.read_bytes() == b"main"
    with open(str(output) + ":named", "rb") as stream:
        assert stream.read() == b"alternate"


@pytest.mark.parametrize("field", ["path", "stream", "size", "digest"])
def test_invalid_pinned_metadata(tmp_path, field):
    import hashlib
    source = tmp_path / "sample"
    source.write_bytes(b"original")
    folder = tmp_path / "copy"
    capture(source, folder, Reader)
    index = folder / "index.json"
    data = json.loads(index.read_bytes())
    item = data["entries"][0]
    if field == "path":
        item["path"] = "../file"
    elif field == "stream":
        item["streams"][1]["name"] = ":A:$DATA"
    elif field == "size":
        item["streams"][1]["size"] = False
    else:
        item["file_sha256"] = "z" * 64
    index.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        verify(folder, hashlib.sha256(index.read_bytes()).hexdigest())
    assert source.read_bytes() == b"original"


def test_link_and_timestamp_restore(tmp_path):
    from ntfs_restore import restore

    class Synthetic(Reader):
        def timestamps(self, path):
            return [1111, 2222]

        def streams(self, path):
            return []

        def set_times(self, path, ticks):
            assert ticks == [1111, 2222]

    directory = tmp_path / "originals"
    directory.mkdir()
    primary = directory / "a"
    primary.write_bytes(b"original")
    os.link(primary, directory / "b")
    folder = tmp_path / "metadata"
    pin = capture(directory, folder, Synthetic)["index_sha256"]
    output = tmp_path / "restored"
    report = restore(directory, folder, pin, output, factory=Synthetic)
    assert report["hard_links"] == 1 and report["timestamps_applied"] == 2
    assert report["access_times_applied"] == 0 and report["unconfirmed_storage_entries"] == 2
    assert (output / "a").samefile(output / "b") and not (output / "a").samefile(primary)

    class Mismatch(Synthetic):
        def timestamps(self, path):
            return [1111, 9999]
    with pytest.raises(ValueError, match="timestamps"):
        restore(directory, folder, pin, tmp_path / "failed", factory=Mismatch)
    assert not (tmp_path / "failed").exists()
    import hashlib
    index = folder / "index.json"
    data = json.loads(index.read_bytes())
    data["entries"][-1]["link_to"] = "../outside"
    index.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="hard link"):
        verify(folder, hashlib.sha256(index.read_bytes()).hexdigest())


def test_file_standard_info_layout():
    import struct
    from ntfs_capture import WindowsReader

    class Kernel:
        def CreateFileW(self, *args):
            return 42

        def GetFileInformationByHandleEx(self, handle, kind, buffer, size):
            assert handle == 42 and kind == 1 and size == 24
            struct.pack_into("<qqIBB", buffer, 0, 4096, 100, 1, False, False)
            return True

        def CloseHandle(self, handle):
            self.closed = handle

    reader = WindowsReader.__new__(WindowsReader)
    reader.kernel, reader.info = Kernel(), True
    assert reader.allocation("synthetic") == (100, 4096)
    assert reader.kernel.closed == 42


@pytest.mark.parametrize("flag,allocated,sparse,compressed", [
    (0, 4096, False, False), (0x800, 50, False, True), (0x200, 4096, True, False)])
def test_storage_attributes_independent_of_size(tmp_path, flag, allocated, sparse, compressed):
    from ntfs_restore import restore
    import hashlib

    class Synthetic(Reader):
        def streams(self, path):
            return []

        def storage_attributes(self, path):
            return flag

        def allocation(self, path):
            return 100, allocated

    source = tmp_path / "file"
    source.write_bytes(b"x" * 100)
    folder = tmp_path / "companion"
    pin = capture(source, folder, Synthetic)["index_sha256"]
    index = folder / "index.json"
    data = json.loads(index.read_bytes())
    record = data["entries"][0]
    assert record["allocation_bytes"] == allocated
    assert record["sparse"] is sparse and record["compressed"] is compressed
    report = restore(source, folder, pin, tmp_path / "copy", factory=Synthetic)
    assert report["sparse_entries"] == int(sparse)
    assert report["compressed_entries"] == int(compressed)
    record["sparse"] = not sparse
    index.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="attributes"):
        verify(folder, hashlib.sha256(index.read_bytes()).hexdigest())
