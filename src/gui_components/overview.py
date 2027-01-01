"""Live dashboard for local history, app data volume and host activity."""
from gui_components.icons import ring
from gui_components.themes import theme
from gui_components.design import FACE, SMALL, STRONG


def _panel(c, left, top, right, bottom):
    r = 9
    c.create_polygon(left+r, top, right-r, top, right, top, right, top+r,
                     right, bottom-r, right, bottom, right-r, bottom, left+r, bottom,
                     left, bottom, left, bottom-r, left, top+r, left, top,
                     fill=theme.BG2, outline="", smooth=True, splinesteps=8)


def _meter(c, left, right, y, value, color):
    """No positive mark when the reading is missing or zero."""
    c.create_line(left, y, right, y, fill=theme.BORDER, width=6, capstyle="round")
    if value is not None and value > 0:
        c.create_line(left, y, left + (right-left)*min(1, value), y,
                      fill=color, width=6, capstyle="round")


def _integrity(c, counts, x, y, size):
    # Incomplete overlaps Review/Failed, so it must not add a second slice.
    segments = tuple((counts.get(label, 0), color) for label, color in (
        ("Verified", theme.GREEN), ("Failed", theme.RED), ("Review", theme.YELLOW), ("Unchecked", theme.FG2)))
    total, verified = counts.get("All", 0), counts.get("Verified", 0)
    if not total:
        segments = ((1, theme.BORDER),)
    # A one-second load update doesn't require rasterizing the same chart again.
    if getattr(c, "_ring_key", None) != (size, segments):
        c._ring = ring(c, size, segments, 7 if size > 60 else 5)
        c._ring_key = size, segments
    c.create_image(x, y, image=c._ring)
    # Never round a partial result up to 100%.
    share = (verified*100 + total//2) // total if total else 0
    if verified < total:
        share = min(99, share)
    c.create_text(x, y, text=f"{share}%" if total else "—",
                  fill=theme.WHITE, font=(FACE, 12 if size > 60 else 9, "bold"))


def draw_overview(canvas, counts, usage, samples, *, expanded=False):
    canvas.delete("all")
    canvas.configure(bg=theme.BG)
    width, height = canvas.winfo_width(), canvas.winfo_height()
    if width < 380 or height < 40:
        return
    h = height - 86 if expanded else height
    tight = width < 930 or h < 80
    size, pad = (48, 14) if tight else (62, 22)
    middle = h / 2
    _panel(canvas, 1, 1, width-1, height-1)
    step = width / 3
    for x in (step, step * 2):
        canvas.create_line(x, 17, x, h-17, fill=theme.BORDER)

    def text(x, y, value, color=theme.FG2, face=SMALL, anchor="w", room=None, alternatives=()):
        item = canvas.create_text(x, y, text=value, fill=color, anchor=anchor, font=face)
        if room is None:
            return
        # Counts can reach millions. Prefer the exact values and keep filters authoritative.
        choices = [(value, SMALL)] if face != SMALL else []
        choices.extend((short, SMALL) for short in alternatives)
        for label, font in [*choices, ("", SMALL)]:
            box = canvas.bbox(item)
            if box[2] - box[0] <= room:
                return
            canvas.itemconfigure(item, text=label, font=font)

    total, good = counts.get("All", 0), counts.get("Verified", 0)
    _integrity(canvas, counts, pad+size/2, middle, size)
    left = pad + size + (12 if tight else 18)
    room = step - left - 9
    failed, review = counts.get("Failed", 0), counts.get("Review", 0)
    if failed:
        note, tone = f"{failed:,} failed", theme.RED
        if review:
            note += f"   ·   {review:,} for review"
    elif review:
        note, tone = f"{review:,} for review", theme.YELLOW
    elif counts.get("Unchecked"):
        note, tone = f"{counts['Unchecked']:,} unchecked", theme.FG2
    else:
        note, tone = "", theme.FG2
    face = (FACE, 12 if tight else 14, "bold")
    value = f"{good:,} / {total:,} verified" if total else "No runs" if counts else "—"
    text(left, middle-11 if note else middle, value, theme.WHITE, face, room=room,
         alternatives=(f"{good:,} verified", "Verified share"))
    if note:
        short = (f"{failed:,} failed", "Failed runs") if failed else ("See filters",)
        text(left, middle+13, note, tone, room=room, alternatives=short)

    left, right = step+pad, 2*step-pad
    available = usage and usage.total > 0
    text(left, middle-12, f"{usage.free / 2**30:,.1f} GiB free" if available else "Unavailable",
         theme.WHITE, STRONG, room=right-left-72)
    text(right, middle-12, "App data", anchor="e")
    if available:
        _meter(canvas, left+2, right-2, middle+12, usage.free/usage.total, theme.ACCENT)

    left, right = 2*step+pad, width-pad
    for i, name in enumerate(("CPU", "RAM")):
        current = samples[-1][i] if samples else None
        y = middle + (12 if i else -12)
        text(left, y, name)
        _meter(canvas, left + 46, right-84, y, current/100 if current is not None else None,
               theme.ACCENT if not i else theme.FG2)
        text(right-31, y, "—" if current is None else f"{current:.0f}%", theme.WHITE, STRONG, "e")
    dy = -3 if expanded else 3
    canvas.create_line(right-10, middle-dy, right-5, middle+dy, right, middle-dy,
                       fill=theme.FG2, width=2, joinstyle="round")
    if expanded:
        canvas.create_line(pad, h, width-pad, h, fill=theme.get_color("RULE"))
        _charts(canvas, width, h+4, samples)


def _charts(canvas, width, top, samples):
    for i, (label, color) in enumerate(zip(("CPU", "Memory", "Read", "Write"),
                                           (theme.ACCENT, theme.PURPLE, theme.GREEN, theme.YELLOW))):
        x, space = i * width / 4 + 16, width / 4 - 32
        values = [sample[i] for sample in samples]
        current = values[-1] if values else None
        units = "%" if i < 2 else " MiB/s"
        value = "—" if current is None else f"{current:,.1f}{units}"
        canvas.create_text(x, top+20, anchor="w", text=label, fill=color, font=SMALL)
        canvas.create_text(x+space, top+20, anchor="e", text=value, fill=theme.WHITE, font=SMALL)
        peak = 100 if i < 2 else max([1] + [v for v in values if v is not None])
        canvas.create_line(x, top+66, x+space, top+66, fill=theme.BORDER)
        prev = None
        for n, v in enumerate(values):
            point = (x+(60-len(values)+n)*space/59, top+65-31*v/peak) if v is not None else None
            if prev and point:
                canvas.create_line(*prev, *point, fill=color, width=2)
            prev = point


def draw_checks(canvas, row):
    """Keep original outcomes distinct from the most recent recheck."""
    canvas.delete("all")
    canvas.configure(bg=theme.BG)
    width, height = canvas.winfo_width(), canvas.winfo_height()
    if width < 100:
        return
    _panel(canvas, 1, 1, width-1, height-1)
    for i, (caption, field) in enumerate((("Archive structure", "verification"),
                                        ("Member hashes", "content_verification"),
                                        ("Latest recheck", "last_check"))):
        x = i * width / 3
        raw = (row.get(field) or "Not checked") if row else "—"
        value = raw.upper()
        color = theme.GREEN if value == "PASS" else theme.RED if value.startswith("FAIL") else theme.FG2
        if i:
            canvas.create_line(x, 14, x, height-14, fill=theme.BORDER)
        canvas.create_text(x+18, height/2-11, anchor="w", text=caption, fill=theme.FG2, font=SMALL)
        canvas.create_text(x+18, height/2+12, anchor="w", text=raw if len(raw)<19 else "See details",
                           fill=color, font=STRONG)
