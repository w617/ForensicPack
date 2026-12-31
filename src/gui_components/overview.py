"""Canvas graphics for the examiner workspace. No external fonts or assets."""
import tkinter as tk

from gui_components.themes import theme
from gui_components.design import FACE, SMALL, STRONG


def icon(master, index, color):
    # Simple strokes on an 18-pixel grid.
    shapes = (
        ((2,2,7,7), (11,2,16,7), (2,11,7,16), (11,11,16,16)),
        ((2,5,9,2,16,5,16,13,9,16,2,13,2,5,9,8,16,5), (9,8,9,16)),
        ((2,4,7,4,9,6,16,6,16,15,2,15,2,4), (2,8,16,8)),
        ((2,9,3,5,6,2,12,2,16,6,16,12,12,16,6,16,3,13), (9,5,9,9,12,11)),
        ((2,4,9,2,16,4,15,11,9,16,3,11,2,4), (6,8,8,10,12,6)),
        ((2,2,7,7), (11,11,16,16), (7,5,13,5,13,11), (5,7,5,13,11,13)),
        ((2,5,16,5,12,1), (16,5,12,9), (16,14,2,14,6,10), (2,14,6,18)),
        ((2,4,16,17), (5,1,5,6), (13,1,13,6), (2,8,16,8), (6,12,8,14,12,10)),
        ((2,2,16,7), (2,11,16,16), (5,4,5,5), (5,13,5,14)),
        ((2,16,16,16), (3,12,3,7), (9,12,9,2), (15,12,15,5)),
    )
    image = tk.PhotoImage(master=master, width=21, height=20)
    for path in shapes[index]:
        if len(path) == 4 and path[0] != path[2] and path[1] != path[3]:
            a,b,c,d = path
            path = (a,b,c,b,c,d,a,d,a,b)
        for i in range(0, len(path)-2, 2):
            a,b,c,d = path[i:i+4]
            steps = max(abs(a-c), abs(b-d), 1)
            for n in range(steps+1):
                x, y = round(a+(c-a)*n/steps), round(b+(d-b)*n/steps)
                image.put(color, to=(x,y,x+2,y+2))
    return image


def draw_overview(canvas, counts, usage, samples):
    canvas.delete("all")
    canvas.configure(bg=theme.BG)
    width = canvas.winfo_width()
    if width < 100:
        return
    height = canvas.winfo_height()
    expanded = height > 70
    mid = 20
    total = counts.get("All", 0)
    good = counts.get("Verified", 0)
    # A single optional instrument strip. Status filters carry the breakdown.
    canvas.create_rectangle(0, 0, width, height, fill=theme.BG2, width=0)

    def text(x, y, value, color=theme.FG, face=SMALL, anchor="w"):
        canvas.create_text(x, y, text=value, fill=color, anchor=anchor, font=face)

    text(14, mid, f"{good:,} / {total:,} verified" if total else "Local history", theme.WHITE, STRONG)
    if width > 630:
        text(width * .35, mid, "App data", theme.FG2)
        text(width * .35 + 78, mid, f"{usage.free / 2**30:,.1f} GiB free" if usage and usage.total else "Unavailable")
    text(width-16, mid, "Hide system load  −" if expanded else "Show system load  +", theme.ACCENT, SMALL, "e")
    if not expanded:
        return
    for i, (label, color) in enumerate(zip(("CPU", "Memory", "Read", "Write"),
                                           (theme.ACCENT, theme.PURPLE, theme.GREEN, theme.YELLOW))):
        x, space = i * width / 4 + 14, width / 4 - 30
        values = [sample[i] for sample in samples]
        current = values[-1] if values else None
        units = "%" if i < 2 else " MiB/s"
        value = "—" if current is None else f"{current:,.1f}{units}"
        text(x, 58, label, theme.FG2)
        text(x + space, 58, value, theme.WHITE, SMALL, "e")
        peak = 100 if i < 2 else max([1] + [v for v in values if v is not None])
        canvas.create_line(x, 105, x+space, 105, fill=theme.BORDER)
        prev = None
        for n, v in enumerate(values):
            point = (x+(60-len(values)+n)*space/59, 104-31*v/peak) if v is not None else None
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
