"""Read-only filesystem listing for the internal evidence browser."""
import os
import stat
from dataclasses import dataclass
from pathlib import Path

MAX_ENTRIES = 5000


@dataclass(frozen=True)
class BrowserEntry:
    path: Path
    kind: str
    size: int | None = None

    @property
    def selectable(self):
        return self.kind in {"Folder", "File"}


def available_locations():
    if os.name != "nt":
        return [Path("/"), Path.home()]
    import ctypes

    mask = ctypes.windll.kernel32.GetLogicalDrives()
    return [Path(f"{chr(65 + i)}:\\") for i in range(26) if mask & (1 << i)]


def list_directory(path, limit=MAX_ENTRIES, *, name_filter=""):
    path = Path(path).expanduser()
    if not path.is_absolute():
        raise ValueError("Enter an absolute folder, drive or UNC share path.")
    if not 1 <= limit <= MAX_ENTRIES:
        raise ValueError("Invalid listing limit.")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Links and reparse points are not browsed.")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Select a directory.")
    rows = []
    truncated = False
    needle = name_filter.casefold()
    with os.scandir(path) as entries:
        for entry in entries:
            if needle and needle not in entry.name.casefold():
                continue
            if len(rows) >= limit:
                truncated = True
                break
            try:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    kind = "Link / reparse"
                elif stat.S_ISDIR(info.st_mode):
                    kind = "Folder"
                elif stat.S_ISREG(info.st_mode):
                    kind = "File"
                else:
                    kind = "Unsupported"
                rows.append(BrowserEntry(Path(entry.path), kind, info.st_size if kind == "File" else None))
            except OSError:
                rows.append(BrowserEntry(Path(entry.path), "Unavailable"))
    rows.sort(key=lambda row: (row.kind != "Folder", row.path.name.casefold()))
    return rows, truncated


def drop_target(x, y, queue_bounds, destination_bounds):
    def inside(bounds):
        left, top, right, bottom = bounds
        return left <= x < right and top <= y < bottom

    if inside(destination_bounds):
        return "destination"
    if inside(queue_bounds):
        return "queue"
    return None
