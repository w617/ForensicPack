import hashlib
import io
import json
import os
import threading

import pytest

import metadata_bundle as bundle
import ntfs_capture


def test_primary_names_and_pin(tmp_path):
    source = tmp_path / "evidence"
    source.mkdir()
    source.joinpath("empty").mkdir()
    for name in ("long name with spaces.txt", "FILEXX~8.TXT"):
        (source / name).write_bytes(b"content")
    output = tmp_path / "metadata"
    progress = []
    result = bundle.capture(source, output, progress=lambda *args: progress.append(args))
    index = output / "index.json"
    pin = hashlib.sha256(index.read_bytes()).hexdigest()
    assert result["index_sha256"] == pin and result["entries"] == 4
    assert progress and progress[-1][1:] == (4, 4)
    entries = {item["path"]: item for item in json.loads(index.read_bytes())["entries"]}
    assert set(entries) == {".", "empty", "long name with spaces.txt", "FILEXX~8.TXT"}
    item = entries["long name with spaces.txt"]
    before = (source / item["path"]).stat()
    assert item["file_sha256"] == hashlib.sha256(b"content").hexdigest()
    assert item["long_name"] == item["path"]
    assert item["mtime_ns"] == before.st_mtime_ns and item["mode"] == before.st_mode
    if os.name != "nt":
        assert item["alias_status"] == "unsupported" and item["short_name"] is None
        assert (item["uid"], item["gid"]) == (before.st_uid, before.st_gid)
    assert bundle.verify(output, pin.upper()) == result
    with pytest.raises(ValueError, match="trusted SHA-256"):
        bundle.verify(output, "0" * 64)
    (output / "extra").write_bytes(b"unexpected")
    with pytest.raises(ValueError, match="Unexpected"):
        bundle.verify(output, pin)


@pytest.mark.skipif(not hasattr(os, "setxattr") or os.name == "nt", reason="POSIX xattrs required")
def test_real_binary_xattr_and_tamper(tmp_path):
    source = tmp_path / "primary"
    source.write_bytes(b"ordinary")
    try:
        os.setxattr(source, "user.forensicpack", b"\xff\x00\x80")
    except OSError as exc:
        pytest.skip(f"No writable user xattrs on this filesystem: {exc}")
    destination = tmp_path / "bundle"
    pin = bundle.capture(source, destination)["index_sha256"]
    attrs = json.loads((destination / "index.json").read_bytes())["entries"][0]["xattrs"]
    i = next(i for i, attr in enumerate(attrs) if attr["name"] == "user.forensicpack")
    value = destination / f"{i:08d}.bin"
    assert value.read_bytes() == os.getxattr(source, "user.forensicpack") == b"\xff\x00\x80"
    assert source.read_bytes() == b"ordinary"
    value.write_bytes(b"bad")
    with pytest.raises(ValueError, match="verification failed"):
        bundle.verify(destination, pin)


@pytest.mark.skipif(os.name == "nt", reason="POSIX attributes")
def test_acl_and_empty_attributes_exactly_preserved(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle, "_DARWIN", False)
    values = {"user.empty": b"", "system.posix_acl_access": b"\x02\x00\xff"}
    monkeypatch.setattr(os, "listxattr", lambda path, **kw: list(values), raising=False)
    monkeypatch.setattr(os, "getxattr", lambda path, name, **kw: values[name], raising=False)
    src, output = tmp_path / "sample", tmp_path / "metadata"
    src.write_bytes(b"primary")
    result = bundle.capture(src, output)
    assert result["xattrs"] == 2
    assert (output / "00000000.bin").read_bytes() == values["system.posix_acl_access"]
    assert (output / "00000001.bin").read_bytes() == b""


@pytest.mark.skipif(os.name == "nt", reason="POSIX attributes")
def test_resource_fork_native_readback(tmp_path, monkeypatch):
    monkeypatch.setattr(bundle, "_DARWIN", True)
    data = b"f" * (2**20 + 10)
    positions = []

    def darwin(path, name=None, offset=0, length=0):
        payload = data if name else b"com.apple.ResourceFork\x00"
        if not length:
            return len(payload)
        if name:
            positions.append(offset)
        return payload[offset:offset+length]

    monkeypatch.setattr(bundle, "_darwin_xattr", darwin)
    src, output = tmp_path / "forked", tmp_path / "copy"
    src.write_bytes(b"file")
    result = bundle.capture(src, output)
    assert result["xattrs"] == 1 and positions == [0, 2**20, 0, 2**20]
    assert (output / "00000000.bin").read_bytes() == data


@pytest.mark.skipif(os.name == "nt", reason="POSIX attributes")
@pytest.mark.parametrize("fault", ["unreadable", "changed", "disappeared"])
def test_attribute_omissions_abort(tmp_path, monkeypatch, fault):
    src = tmp_path / "source"
    src.write_bytes(b"unchanged")
    values = iter((b"A", b"B" if fault == "changed" else b"A"))
    names = iter((["test"], [] if fault == "disappeared" else ["test"]))

    def blocks(*_):
        if fault == "unreadable":
            raise PermissionError("attribute unavailable")
        yield next(values)

    monkeypatch.setattr(bundle, "_names", lambda _: next(names))
    monkeypatch.setattr(bundle, "_blocks", blocks)
    with pytest.raises((ValueError, PermissionError)):
        bundle.capture(src, tmp_path / "output")
    assert src.read_bytes() == b"unchanged"
    assert not (tmp_path / "output").exists()
    assert not list(tmp_path.glob(".fp-export-*.partial"))


def test_no_overwrite_overlap_or_silent_source_changes(tmp_path):
    src = tmp_path / "evidence"
    src.mkdir()
    source = src / "file"
    source.write_text("original")
    output = tmp_path / "exists"
    output.write_bytes(b"untouched")
    with pytest.raises(FileExistsError):
        bundle.capture(src, output)
    assert output.read_bytes() == b"untouched"
    with pytest.raises(ValueError):
        bundle.capture(src, src / "inside")

    def change(phase, done, total):
        if phase == "Capturing metadata" and done == total:
            source.write_text("simulated source mutation")

    with pytest.raises(ValueError, match="changed"):
        bundle.capture(src, tmp_path / "copy", progress=change)
    assert not (tmp_path / "copy").exists()


def test_publication_race_and_cancellation(tmp_path):
    src = tmp_path / "input"
    src.write_text("original")
    target = tmp_path / "output"
    stop = threading.Event()
    with pytest.raises(InterruptedError):
        bundle.capture(src, target, cancel=stop, progress=lambda *args: stop.set())
    assert not target.exists()

    def race(*_):
        if not target.exists():
            target.write_text("new occupant")

    with pytest.raises(FileExistsError):
        bundle.capture(src, target, progress=race)
    assert target.read_text() == "new occupant"


def test_ntfs_nested_companion_and_stream_cancel(tmp_path, monkeypatch):
    class Reader:
        def __init__(self, root):
            pass

        def descriptor(self, path):
            return b"owner group dacl"

        def streams(self, path):
            return [(":stream:$DATA", 5)]

        def open_stream(self, path, name):
            if stopping:
                stop.set()
            return io.BytesIO(b"named")

    src = tmp_path / "example.txt"
    src.write_bytes(b"ordinary")
    output = tmp_path / "metadata"
    monkeypatch.setattr(bundle, "_WINDOWS", True)
    monkeypatch.setattr(bundle.fs_compat, "aliases", lambda path: dict(
        long_name=path.name, short_name="EXAMPL~1.TXT", status="present"))
    real = ntfs_capture.capture
    monkeypatch.setattr(ntfs_capture, "capture", lambda src, dst, **kw: real(src, dst, Reader, **kw))
    stopping = False
    result = bundle.capture(src, output)
    assert result["streams"] == 1
    assert json.loads((output / "index.json").read_bytes())["entries"][0]["short_name"] == "EXAMPL~1.TXT"
    blob = output / "ntfs" / "00000000.bin"
    assert blob.read_bytes() == b"named"
    blob.write_bytes(b"other")
    with pytest.raises(ValueError, match="mismatch"):
        bundle.verify(output, result["index_sha256"])
    stopping = True
    stop = threading.Event()
    with pytest.raises(InterruptedError):
        bundle.capture(src, tmp_path / "cancelled", cancel=stop)
    assert not (tmp_path / "cancelled").exists()


def test_unavailable_alias_and_duplicate_pinned_names(tmp_path, monkeypatch):
    src = tmp_path / "data"
    src.write_text("data")
    output = tmp_path / "out"
    with monkeypatch.context() as m:
        m.setattr(bundle.fs_compat, "aliases", lambda _: dict(status="error"))
        with pytest.raises(ValueError, match="directory entry"):
            bundle.capture(src, output)
        assert not output.exists()
    bundle.capture(src, output)
    index = output / "index.json"
    data = json.loads(index.read_bytes())
    data["entries"] *= 2
    index.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="duplicate"):
        bundle.verify(output, hashlib.sha256(index.read_bytes()).hexdigest())
