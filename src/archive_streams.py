"""Sequential compressed TAR adapter. Zstandard remains optional."""
from contextlib import contextmanager
import tarfile
import io


class _FrameReader(io.RawIOBase):
    """Require a full single frame, including its checksum if present."""

    def __init__(self, raw, codec):
        self.raw = raw
        self.decoder = codec.decompressobj()
        self.pending = memoryview(b"")

    def readable(self):
        return True

    def readinto(self, buffer):
        while not self.pending:
            if self.decoder.eof:
                if self.decoder.unused_data or self.raw.read(1):
                    raise ValueError("Unexpected data after Zstandard frame")
                return 0
            block = self.raw.read(512)
            if not block:
                raise ValueError("Truncated Zstandard frame")
            self.pending = memoryview(self.decoder.decompress(block))
        size = min(len(buffer), len(self.pending))
        buffer[:size] = self.pending[:size]
        self.pending = self.pending[size:]
        return size



@contextmanager
def tar_stream(path, fmt, level=None):
    writing = level is not None
    if fmt != "TAR.ZST":
        codec = {"TAR.GZ": "gz", "TAR.BZ2": "bz2"}[fmt]
        options = {"compresslevel": level} if writing else {}
        with tarfile.open(path, ("w:" if writing else "r|") + codec, **options) as archive:
            yield archive
        return
    try:
        import zstandard as zstd
    except ImportError as exc:
        raise ValueError("TAR.ZST requires the optional offline zstandard dependency") from exc
    try:
        with path.open("xb" if writing else "rb") as raw:
            if writing:
                codec = zstd.ZstdCompressor(level=level, write_checksum=True)
                with codec.stream_writer(raw, closefd=False) as stream:
                    with tarfile.open(fileobj=stream, mode="w|") as archive:
                        yield archive
            else:
                codec = zstd.ZstdDecompressor(max_window_size=128 * 1024 * 1024)
                with io.BufferedReader(_FrameReader(raw, codec), buffer_size=131072) as stream:
                    with tarfile.open(fileobj=stream, mode="r|") as archive:
                        yield archive
                    while stream.read(1 << 20):
                        pass
    except zstd.ZstdError as exc:
        raise ValueError(f"Zstandard stream error: {exc}") from exc
