"""Read an exact, pinned set of 7z volumes as one seekable byte stream."""
import io
import os
import stat
from bisect import bisect_right
from pathlib import Path

from transfer import _identity
from vault import digest
from verification_center import _part_name


def verified_parts(directory, parts, fmt):
    if not isinstance(parts, dict) or not parts:
        raise ValueError("Missing archive part list")
    names = [_part_name(name) for name in parts]
    root = Path(directory)
    if len(names) > 1 or (fmt == "7z" and names[0].endswith(".001")):
        first = next((name for name in names if name.endswith(".001")), None)
        if fmt != "7z" or not first:
            raise ValueError("Split delivery requires numbered 7z volumes starting at .001")
        prefix = first[:-3]
        names = [f"{prefix}{i:03}" for i in range(1, len(parts) + 1)]
        # Literal matching avoids expanding evidence filenames as glob patterns.
        found = {p.name for p in root.iterdir() if p.name[:len(prefix)].casefold() == prefix.casefold()
                 and p.name[len(prefix):].isdecimal()}
        if set(names) != set(parts) or found != set(parts):
            raise ValueError("Missing or unexpected archive volumes")
    paths = [root / n for n in names]
    for path in paths:
        if not path.is_file() or digest(path) != parts[path.name].lower():
            raise ValueError(f"Missing or mismatched archive: {path.name}")
    return paths


class VolumeStream(io.RawIOBase):
    """Read only listed parts and hold at most one volume open at a time."""

    def __init__(self, paths):
        super().__init__()
        self.current = None
        self.paths = paths
        self.identities = [_identity(p) for p in paths]
        self.ends = []
        self.position = 0
        total = 0
        for _, _, mode, size, *_ in self.identities:
            if not stat.S_ISREG(mode) or size <= 0:
                raise ValueError("Invalid split volume")
            total += size
            self.ends.append(total)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=os.SEEK_SET):
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self.position, os.SEEK_END: self.ends[-1]}.get(whence)
        if base is None or base + offset < 0:
            raise ValueError("Invalid split volume offset")
        self.position = base + offset
        return self.position

    def readinto(self, buf):
        i = bisect_right(self.ends, self.position)
        if not len(buf) or i == len(self.paths):
            return 0
        path = self.paths[i]
        if self.current is None or self.current.name != str(path):
            if self.current is not None:
                self.current.close()
            if _identity(path) != self.identities[i]:
                raise ValueError("Volume changed during readback")
            self.current = path.open("rb", buffering=0)
        self.current.seek(self.position - (self.ends[i - 1] if i else 0))
        n = self.current.readinto(memoryview(buf)[:self.ends[i] - self.position])
        if not n:
            raise ValueError("Truncated split volume")
        self.position += n
        return n

    def close(self):
        if self.current is not None:
            self.current.close()
        super().close()
