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
    c.create_text(x, y, text=f"{verified*100//total}%" if total else "—",
                  fill=theme.WHITE, font=(FACE, 12 if size > 60 else 9, "bold"))


def draw_overview(canvas, counts, usage, samples, *, expanded=False):
    canvas.delete("all")
    canvas.configure(bg=theme.BG)
    width, height = canvas.winfo_width(), canvas.winfo_height()
    if width < 380 or height < 40:
        return
    if expanded and height < 140:
        _panel(canvas, 1, 1, width-1, height-1)
        canvas.create_text(16, 20, text="System load", anchor="w", fill=theme.WHITE, font=STRONG)
        canvas.create_text(width-16, 20, text="Hide charts  −", anchor="e", fill=theme.ACCENT, font=SMALL)
        _charts(canvas, width, 38, samples)
        return
    h = height - 88 if expanded else height
    narrow = width < 925
    compact = h < 96
    pad = 14 if narrow else 20
    step = (width+10) / 3
    for i in range(3):
        _panel(canvas, 1+i*step, 1, (i+1)*step-11, h-1)

    def text(x, y, value, color=theme.FG2, face=SMALL, anchor="w", room=None, alternatives=()):
        # Use the actual rendered width. Counts may reach millions and fonts differ by OS.
        item = canvas.create_text(x, y, text=value, fill=color, anchor=anchor, font=face)
        if room is None:
            return
        fonts = (STRONG, SMALL) if face != SMALL else ()
        choices = [(value, font) for font in fonts] + [(short, SMALL) for short in alternatives]
        for label, font in [*choices, ("", SMALL)]:
            box = canvas.bbox(item)
            if box[2] - box[0] <= room:
                return
            canvas.itemconfigure(item, text=label, font=font)

    total, good = counts.get("All", 0), counts.get("Verified", 0)
    size = 52 if compact else 64 if narrow else 76
    sub = 19 if compact else 24
    face = (FACE, 14 if narrow else 17, "bold")
    _integrity(canvas, counts, pad+size/2, h/2, size)
    left = pad+size+pad
    room = step-10-left-8
    text(left, sub, "Package integrity", room=room, alternatives=("Integrity",))
    text(left, h/2+1, f"{good:,} / {total:,} verified" if total else "No runs" if counts else "—",
         theme.WHITE, face, room=room, alternatives=(f"{good:,} verified", "Verified share"))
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
        note, tone = ("All verified", theme.GREEN) if total else ("Local history", theme.FG2)
    short = (f"{failed:,} failed", "Failed runs") if failed else ("See filters",)
    text(left, h-sub, note, tone, SMALL, room=room, alternatives=short)

    left, right = step+pad, 2*step-10-pad
    available = usage and usage.total > 0
    text(left, sub, "App data volume")
    if available and not narrow:
        text(right, sub, f"{usage.total / 2**30:,.1f} GiB total", anchor="e",
             room=right-left-canvas.tk.call("font", "measure", SMALL, "App data volume   "))
    text(left, h/2+1, f"{usage.free / 2**30:,.1f} GiB free" if available else "Unavailable",
         theme.WHITE, face, room=right-left)
    _meter(canvas, left+3, right-3, h-sub, usage.free/usage.total if available else None, theme.ACCENT)

    left, right = 2*step+pad, width-pad
    text(left, sub, "System load")
    text(right, sub, "Hide charts  −" if expanded else "Charts  +", theme.ACCENT, SMALL, "e")
    for index, (name, color) in enumerate((("CPU", theme.ACCENT), ("RAM", theme.PURPLE))):
        current = samples[-1][index] if samples else None
        y = h-sub if index else h/2+1
        text(left, y, name, theme.FG, SMALL)
        _meter(canvas, left+50, right-60, y, current/100 if current is not None else None, color)
        text(right, y, "—" if current is None else f"{current:.0f}%", theme.WHITE, STRONG, "e")
    if expanded:
        _panel(canvas, 1, h+7, width-1, height-1)
        _charts(canvas, width, h+7, samples)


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
    width = (canvas.winfo_width() + 12) / 3
    height = canvas.winfo_height()
    for i, (caption, field, hint) in enumerate((
            ("ARCHIVE STRUCTURE", "verification", "At packaging"),
            ("MEMBER HASHES", "content_verification", "At packaging"),
            ("LATEST RECHECK", "last_check", "Most recent recorded event"))):
        x = i * width
        raw = (row.get(field) or "Not checked") if row else "Select a run"
        value = raw.upper()
        color = theme.GREEN if value == "PASS" else theme.RED if value.startswith("FAIL") else theme.FG2
        canvas.create_rectangle(x, 0, x+width-12, height-1, fill=theme.BG2, outline=theme.BORDER)
        canvas.create_rectangle(x, 0, x+4, height-1, fill=color, width=0)
        canvas.create_text(x+18, 19, anchor="w", text=caption, fill=theme.FG2, font=(FACE, 10, "bold"))
        canvas.create_text(x+18, 52, anchor="w", text=raw if len(raw)<19 else "See details",
                           fill=color, font=(FACE, 15, "bold"))
        if height >= 105:
            canvas.create_text(x+18, 96, anchor="w", text=hint, fill=theme.FG, font=SMALL)
