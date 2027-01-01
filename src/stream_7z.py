"""Optional 7z verification using a hash-only writer factory."""
import hashlib
from threading import Lock

from models import JobCancelled, JobSkipped, ProgressEvent


def write_protected(path, records, manifest, password, token, job_id, callbacks):
    """Write encrypted members and headers directly from the strict inventory."""
    if not password:
        raise ValueError("A protected archive requires a password")
    import py7zr

    total = sum(record.size for record in records)
    done = 0
    filters = [{"id": py7zr.FILTER_LZMA2, "preset": 5}, {"id": py7zr.FILTER_CRYPTO_AES256_SHA256}]
    with py7zr.SevenZipFile(path, "x", filters=filters, password=password, header_encryption=True) as archive:
        for record in records:
            token.raise_if_requested(job_id)
            archive.write(record.path, arcname=record.archive_rel)
            done += record.size
            callbacks.emit_progress(ProgressEvent(job_id, "archive", done, max(total, 1), "Encrypting evidence"))
        if manifest is not None:
            token.raise_if_requested(job_id)
            archive.write(manifest, arcname=manifest.name)


def verify_stream(path, expected, sizes, check_name, password, token, job_id, *, protected=False):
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
        if protected:
            if not password:
                raise ValueError("Provide the archive password to verify this protected package")
            # Record encryption only when header access really requires a password.
            try:
                with py7zr.SevenZipFile(path, mode="r"):
                    raise ValueError("The 7z archive header was not encrypted")
            except py7zr.exceptions.PasswordRequired:
                pass
        with py7zr.SevenZipFile(path, mode="r", password=password,
                               max_extract_size=sum(sizes.values()) + metadata_limit) as archive:
            if protected:
                # A password-protected header alone says nothing about the data streams.
                from py7zr.properties import CompressionMethod
                folders = archive.header.main_streams.unpackinfo.folders
                if not folders or any(not any(c["method"] == CompressionMethod.CRYPT_AES256_SHA256
                                              for c in folder.coders) for folder in folders):
                    raise ValueError("Every protected 7z data stream must be encrypted")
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
