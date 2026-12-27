"""Sequential compressed TAR adapter. Zstandard remains optional."""
from contextlib import contextmanager
import tarfile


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
                with codec.stream_reader(raw, closefd=False, read_across_frames=True) as stream:
                    with tarfile.open(fileobj=stream, mode="r|") as archive:
                        yield archive
                    while stream.read(1 << 20):
                        pass
    except zstd.ZstdError as exc:
        raise ValueError(f"Zstandard stream error: {exc}") from exc
