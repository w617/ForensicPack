"""Bounded read-only sampling. Signature hints never exclude evidence."""
import os
import stat
import zlib
from collections import Counter
from zipfile import ZIP_DEFLATED, ZIP_STORED

WINDOW = 32768
SIGNATURES = (
    (b"SQLite format 3\x00", "SQLite"), (b"EVF\x09\r\n\xff\x00", "EWF"),
    (b"EVF2\r\n\x81\x00", "EWF2"), (b"PK\x03\x04", "ZIP"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gzip"),
    (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"),
    (b"ElfFile\x00", "EVTX"), (b"Rar!\x1a\x07", "RAR"),
)


def sample(path, size):
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400
            or before.st_size != size):
        raise ValueError("Source type or size changed before sampling")
    spans = [(0, size)] if size <= WINDOW * 3 else [
        (0, WINDOW), ((size - WINDOW) // 2, WINDOW), (size - WINDOW, WINDOW)]
    sampled = compressed = 0
    kind = "unknown"
    with path.open("rb") as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError("Source identity changed before sampling")
        for start, length in spans:
            stream.seek(start)
            data = stream.read(length)
            if len(data) != length:
                raise ValueError("Short source read while sampling")
            if start == 0:
                kind = next((label for magic, label in SIGNATURES if data.startswith(magic)), "unknown")
                if kind == "unknown" and data[4:8] == b"ftyp":
                    kind = "ISO media"
            sampled += length
            compressed += len(zlib.compress(data, 1))
    after = path.lstat()
    if (not os.path.samestat(before, after) or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
        raise ValueError("Source changed while sampling")
    use_deflate = sampled >= 128 and compressed * 100 <= sampled * 95
    estimate = round(size * compressed / sampled) if use_deflate else size
    return ZIP_DEFLATED if use_deflate else ZIP_STORED, kind, sampled, estimate


def profile(source):
    from forensic_inventory import build_forensic_inventory
    from models import CancellationToken
    from verification_center import quiet_callbacks
    records, total, _ = build_forensic_inventory(source, 0, CancellationToken(), quiet_callbacks(),
                                                 scan_error_mode="strict")
    if not records:
        raise ValueError("No regular files to sample")
    kinds, methods = Counter(), Counter()
    groups = {}
    sampled = estimate = 0
    for record in records:
        method, kind, count, predicted = sample(record.path, record.size)
        sampled += count
        estimate += predicted
        kinds[kind] += 1
        name = "deflate" if method == ZIP_DEFLATED else "store"
        methods[name] += 1
        group = groups.setdefault(kind, dict(files=0, source_bytes=0, sampled_bytes=0,
                                            estimated_payload_bytes=0, deflate_bytes=0))
        group["files"] += 1
        group["source_bytes"] += record.size
        group["sampled_bytes"] += count
        group["estimated_payload_bytes"] += predicted
        group["deflate_bytes"] += record.size if method == ZIP_DEFLATED else 0
    return {"files": len(records), "source_bytes": total, "sampled_bytes": sampled,
            "estimated_payload_bytes": estimate, "estimated_savings_bytes": total - estimate,
            "signature_hints": dict(kinds), "methods": dict(methods),
            "signature_breakdown": groups,
            "recommendation": "Adaptive ZIP" if methods["deflate"] and methods["store"] else
                              "ZIP deflate" if methods["deflate"] else "ZIP store",
            "sample_coverage": sampled / total if total else 1.0,
            "scope": "All regular files under selection. Sample estimate excludes ZIP overhead and manifest. "
                     "No integrity verification or disk space guarantee."}
