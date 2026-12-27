"""Optional single-volume 7z verification using a hash-only writer factory."""
import hashlib
from threading import Lock

from models import JobCancelled, JobSkipped


def verify_stream(path, expected, sizes, check_name, password, token, job_id):
    try:
        import py7zr
        from py7zr.io import Py7zIO, WriterFactory
    except ImportError as exc:
        raise ValueError("Install the offline requirements-7z.txt dependencies for streaming verification") from exc

    class Sink(Py7zIO):
        def __init__(self, limit):
            self.limit = limit
            self.count = 0
            self.digest = hashlib.sha256()

        def write(self, data):
            token.raise_if_requested(job_id)
            if self.count + len(data) > self.limit:
                raise ValueError("Member exceeds declared size")
            self.digest.update(data)
            self.count += len(data)
            return len(data)

        def size(self):
            return self.count

        def seekable(self):
            return False

        def seek(self, offset, whence=0):
            raise OSError("Hash-only stream cannot seek")

        def read(self, size=None):
            raise OSError("Hash-only stream cannot read")

        def flush(self):
            pass

    class Factory(WriterFactory):
        def __init__(self):
            self.lock = Lock()
            self.sinks = {}

        def create(self, filename):
            with self.lock:
                if filename not in listed or filename in self.sinks:
                    raise ValueError("Unexpected or repeated 7z output")
                sink = Sink(listed[filename])
                self.sinks[filename] = sink
                return sink

    listed = {}
    factory = Factory()
    # Only the optional embedded manifest may exceed inventoried source bytes.
    metadata_limit = 256 << 20
    try:
        token.raise_if_requested(job_id)
        with py7zr.SevenZipFile(path, mode="r", password=password,
                               max_extract_size=sum(sizes.values()) + metadata_limit) as archive:
            for item in archive.files:
                token.raise_if_requested(job_id)
                name = item.filename
                if (not item.is_file or item.is_symlink or item.is_junction or item.is_socket
                        or chr(92) in name or name not in expected):
                    raise ValueError(f"Unsupported or unexpected 7z entry: {name}")
                size = item.uncompressed
                if size < 0 or (name not in sizes and size > metadata_limit):
                    raise ValueError("Invalid 7z entry size")
                check_name(name, size)
                listed[name] = size
            if set(listed) != set(expected):
                raise ValueError("Incomplete 7z inventory")
            archive.extractall(factory=factory)
        token.raise_if_requested(job_id)
        if set(factory.sinks) != set(listed):
            raise ValueError("7z reader omitted one or more members")
        for name, sink in factory.sinks.items():
            if sink.count != listed[name] or sink.digest.hexdigest().upper() != expected[name]:
                raise ValueError(f"7z readback mismatch: {name}")
    except (JobCancelled, JobSkipped, ValueError):
        raise
    except Exception as exc:
        token.raise_if_requested(job_id)
        raise ValueError(f"7z streaming validation failed ({type(exc).__name__})") from exc
    return True, f"Streamed and verified {len(sizes)} evidence members.", len(sizes)
