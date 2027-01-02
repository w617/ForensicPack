"""Local, scalable artwork for the native workspace. No fonts or asset paths."""

import math
import struct
import tkinter as tk
import zlib


def _arc(x, y, radius, start=0, end=360):
    steps = math.ceil((end - start) / 12)
    angles = (math.radians(start + (end - start) * i / steps) for i in range(steps + 1))
    return tuple(c for a in angles for c in (x + radius * math.cos(a), y + radius * math.sin(a)))


def _box(x, y, right, bottom, r=1.5):
    return (
        *_arc(x + r, y + r, r, 180, 270),
        *_arc(right - r, y + r, r, 270, 360),
        *_arc(right - r, bottom - r, r, 0, 90),
        *_arc(x + r, bottom - r, r, 90, 180),
        x,
        y + r,
    )


# Round-ended paths on a 24-unit square. A single point is a dot.
_RING = _arc(12, 12, 9.5)
# fmt: off
_PATHS = {
    "fulltext": ((4, 20, 4, 2, 14, 2, 19, 7, 19, 9), (14, 2, 14, 7, 19, 7),
                 (8, 7, 10, 7), (8, 11, 10, 11), _arc(14, 16, 4), (17, 19, 21, 23)),
    "file": ((5, 2, 13, 2, 19, 8, 19, 22, 5, 22, 5, 2), (13, 2, 13, 8, 19, 8)),
    "sidebar": (_box(2, 3, 22, 21, 2.5), (9, 3, 9, 21)),
    "external": ((11, 4, 4, 4, 4, 20, 20, 20, 20, 13), (10, 14, 21, 3), (14, 3, 21, 3, 21, 10)),
    "settings": ((2, 7, 6, 7), _arc(9, 7, 3), (12, 7, 22, 7),
                 (2, 17, 12, 17), _arc(15, 17, 3), (18, 17, 22, 17)),
    "close": ((6, 6, 18, 18), (18, 6, 6, 18)),
    "plus": ((4, 12, 20, 12), (12, 4, 12, 20)),
    "Dashboard": (_box(2.5, 2.5, 10, 10), _box(14, 2.5, 21.5, 10),
                  _box(2.5, 14, 10, 21.5), _box(14, 14, 21.5, 21.5)),
    "Packaging": ((12, 1.5, 21.5, 6.5, 21.5, 17.5, 12, 22.5, 2.5, 17.5, 2.5, 6.5, 12, 1.5),
                  (2.5, 6.5, 12, 11.5, 21.5, 6.5), (12, 11.5, 12, 22), (7.3, 4, 16.7, 9)),
    "Evidence browser": ((2, 9, 2, 6, 2.5, 4.5, 4, 4, 9, 4, 12, 7, 20, 7, 21.5, 7.5,
                          22, 9, 22, 18, 21.5, 19.5, 20, 20, 4, 20, 2.5, 19.5, 2, 18, 2, 9), (2, 10, 22, 10)),
    "Job history": (_arc(12, 12, 9, 200, 510), (3.5, 3.5, 3.5, 9, 9, 9), (12, 7, 12, 12, 16, 14)),
    "Verification": ((12, 2, 21, 5, 21, 10, 20.5, 13.5, 19, 16.5, 16, 19.5, 12, 22,
                      8, 19.5, 5, 16.5, 3.5, 13.5, 3, 10, 3, 5, 12, 2), (8, 11.5, 11, 14.5, 16, 9)),
    "Chain of custody": ((13, 17, *_arc(7.5, 16.5, 4.8, 45, 225), 7, 11),
                         (11, 7, *_arc(16.5, 7.5, 4.8, 225, 405), 17, 13), (8.5, 15.5, 15.5, 8.5)),
    "Transfers": ((3, 7, 21, 7), (17, 3, 21, 7, 17, 11), (21, 17, 3, 17), (7, 13, 3, 17, 7, 21)),
    "Scheduler": (_box(2.5, 5, 21.5, 21.5, 2.5), (7, 2, 7, 7), (17, 2, 17, 7),
                  (3, 10, 21, 10), (8.5, 15, 11, 17.5, 15.5, 13)),
    "Storage activity": (_box(2, 3, 22, 10, 2), _box(2, 14, 22, 21, 2), (6, 6.5), (6, 17.5)),
    "Operations center": ((3, 21, 21, 21), (5, 16, 5, 10), (12, 16, 12, 3), (19, 16, 19, 7)),
    "Filesystems": (_box(8, 2, 16, 8), (12, 8, 12, 12), (5.5, 16, 5.5, 12, 18.5, 12, 18.5, 16),
                    _box(2, 16, 9, 22), _box(15, 16, 22, 22)),
    "Exceptions": ((11, 4, 12, 3.5, 13, 4, 22, 19, 21, 20.5, 3, 20.5, 2, 19, 11, 4),
                   (12, 9, 12, 13), (12, 16.5)),
    "Drive health": ((2, 15, 5, 5, 6, 4, 18, 4, 19, 5, 22, 15), _box(2, 13, 22, 20, 2),
                     (18, 16.5), (6, 16.5, 10, 16.5)),
    "menu": ((3, 5, 21, 5), (3, 12, 21, 12), (3, 19, 21, 19)),
    "help": (_RING, (*_arc(12, 9.4, 3, 195, 415), 12, 13, 12, 14), (12, 17.5)),
    "sun": (_arc(12, 12, 4.5), *((12+8*math.cos(a), 12+8*math.sin(a), 12+10.5*math.cos(a), 12+10.5*math.sin(a))
                                for a in (math.pi*i/4 for i in range(8)))),
    "moon": ((*_arc(12, 12, 9.5, 19, 251), 8.9, 6, 10.1, 9.5, 12.7, 12.3, 16.5, 14.3, 21, 15),),
    "user": (_arc(12, 7, 4.5), (3.5, 21, 4, 18.5, 5, 17, 7, 15.5, 9, 15, 15, 15, 17, 15.5, 19, 17, 20, 18.5, 20.5, 21)),
    "search": (_arc(10.5, 10.5, 7.5), (16, 16, 21.5, 21.5)),
    "refresh": (_arc(12, 12, 8.5, 10, 330), (20.5, 2.5, 20.5, 8, 15, 8)),
    "copy": (_box(8, 8, 21.5, 21.5, 2), (4.5, 16, 3, 15.5, 2.5, 14, 2.5, 4.5, 3, 3, 4.5, 2.5,
                                            14, 2.5, 15.5, 3, 16, 4.5)),
    "check": (_RING, (7.5, 12, 10.5, 15, 16.5, 9)),
    "failed": (_RING, (8.5, 8.5, 15.5, 15.5), (8.5, 15.5, 15.5, 8.5)),
    "review": (_RING, (12, 7, 12, 12.5), (12, 16.5)),
    "unchecked": (_RING, (8, 12, 16, 12)),
    "next": ((9, 5, 16, 12, 9, 19),),
    "previous": ((15, 5, 8, 12, 15, 19),),
}
# fmt: on


def _stroke(paths, size, radius=1.05):
    """Antialias each pixel by its distance to the nearest segment."""
    opacity = bytearray(size * size)
    scale = size / 24
    edge = radius * scale + 0.5
    for path in paths:
        points = [(x * scale - 0.5, y * scale - 0.5) for x, y in zip(path[::2], path[1::2])]
        for (x, y), (u, v) in zip(points, points[1:] or points):
            dx, dy = u - x, v - y
            length2 = dx * dx + dy * dy or 1
            for j in range(max(0, math.ceil(min(y, v) - edge)), min(size, math.ceil(max(y, v) + edge))):
                for i in range(max(0, math.ceil(min(x, u) - edge)), min(size, math.ceil(max(x, u) + edge))):
                    t = min(1, max(0, ((i - x) * dx + (j - y) * dy) / length2))
                    coverage = min(1, edge - math.hypot(i - x - t * dx, j - y - t * dy))
                    k = j * size + i
                    opacity[k] = max(opacity[k], round(255 * coverage))
    return opacity


def _brand(size):
    """Folded package, seal and check on the right-hand face."""

    def blend(a, b, distance):
        t = min(1, max(0, 0.5 + distance * size / 24))
        return tuple(u + (v - u) * t for u, v in zip(a, b))

    check = _stroke(((14, 15.5, 16.3, 17, 20.4, 10.5),), size, 1)
    for k, ink in enumerate(check):
        y, x = divmod(k, size)
        x, y = (x + 0.5) * 24 / size - 12, (y + 0.5) * 24 / size - 12
        distance = min(10.5 - abs(x), (11.75 - abs(y) - abs(x) * 0.52) / 1.127)
        alpha = min(1, max(0, 0.5 + distance * size / 24))
        top = blend((78, 206, 255), (186, 244, 255), 1.1 - abs(y - 0.52 * x + 5.9))
        front = blend((40, 143, 248), (36, 90, 210), x)
        rgb = blend(front, top, -0.52 * abs(x) - y)
        yield bytes(round(c + (255 - c) * ink / 255) for c in rgb) + bytes([round(255 * alpha)])


def _png(pixels, size):
    # Tk's put command has no partial opacity, but its built-in PNG reader does.
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    rows = b"".join(b"\0" + b"".join(next(pixels) for _ in range(size)) for _ in range(size))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def glyph(master, name, color, size=18):
    """Return a transparent native icon. Keep a reference for the widget's lifetime."""
    if name == "logo":
        pixels = _brand(size)
    else:
        rgb = bytes(channel >> 8 for channel in master.winfo_rgb(color))
        pixels = (rgb + bytes([alpha]) for alpha in _stroke(_PATHS[name], size))
    return tk.PhotoImage(master=master, format="png", data=_png(pixels, size))


def ring(master, size, segments, thickness=6):
    """Native transparent ring of (weight, color) pairs, clockwise from 12 o'clock."""
    colors = [(weight, bytes(c >> 8 for c in master.winfo_rgb(color))) for weight, color in segments if weight > 0]
    total = sum(weight for weight, _ in colors)
    if not total:
        return tk.PhotoImage(master=master, width=size, height=size)
    start = 0.0
    arcs = []
    for weight, color in colors:
        end = start + math.tau * weight / total
        arcs.append((start, end, color))
        start = end

    def pixel(x, y):
        radius = math.hypot(x, y)
        depth = size / 2 - radius
        alpha = min(1, depth + 0.5, thickness - depth + 0.5)
        if alpha <= 0:
            return bytes(4)
        angle = math.atan2(x, -y) % math.tau
        for start, end, color in arcs:
            if angle < end:
                if len(arcs) > 1:
                    # Cap gaps on small slices so a minority outcome stays visible.
                    gap = min(1, (end - start) * radius / 4)
                    edge = min(angle - start, end - angle) * radius
                    alpha = min(alpha, max(0, edge - gap + 0.5))
                return color + bytes([round(alpha * 255)])
        return bytes(4)

    center = (size - 1) / 2
    pixels = (pixel(x - center, y - center) for y in range(size) for x in range(size))
    return tk.PhotoImage(master=master, format="png", data=_png(pixels, size))
