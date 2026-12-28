"""Canvas graphics for the examiner workspace. No external fonts or assets."""
import tkinter as tk

from gui_components.themes import theme


def icon(master, index, color):
    # Simple strokes on an 18-pixel grid.
    shapes = (
        ((2,2,7,7), (11,2,16,7), (2,11,7,16), (11,11,16,16)),
        ((2,5,9,2,16,5,16,13,9,16,2,13,2,5,9,8,16,5), (9,8,9,16)),
        ((2,4,7,4,9,6,16,6,16,15,2,15,2,4), (2,8,16,8)),
        ((2,9,3,5,6,2,12,2,16,6,16,12,12,16,6,16,3,13), (9,5,9,9,12,11)),
        ((2,4,9,2,16,4,15,11,9,16,3,11,2,4), (6,8,8,10,12,6)),
        ((2,2,7,7), (11,11,16,16), (7,5,13,5,13,11), (5,7,5,13,11,13)),
        ((2,2,16,7), (2,11,16,16), (5,4,5,5), (5,13,5,14)),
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
    compact = height < 105
    column = (width + 12) / 3
    face = "Segoe UI"

    def label(x, y, value, color, size=10, bold=False):
        canvas.create_text(x, y, text=value, fill=color, anchor="w",
                           font=(face, size, "bold" if bold else "normal"))

    def bar(x, y, length, segments):
        canvas.create_rectangle(x, y, x+length, y+7, fill=theme.BG3, width=0)
        for share, color in segments:
            end = x + length * share
            if end > x:
                canvas.create_rectangle(x, y, end, y+7, fill=color, width=0)
            x = end

    for n, title in enumerate(("ARCHIVE INTEGRITY", "APP DATA VOLUME", "SYSTEM LOAD")):
        x = n * column
        canvas.create_rectangle(x, 0, x+column-12, height-1, fill=theme.BG2, outline=theme.BORDER)
        label(x+16, 18, title, theme.FG2, 9, True)
    total = counts.get("All", 0)
    good = counts.get("Verified", 0)
    y = 44 if compact else 51
    size = 13 if compact or width < 930 else 17
    length = column-44
    label(16, y, f"{good:,} / {total:,} verified" if total else "No results", theme.WHITE, size, True)
    bar(16, y+21, length, [(counts.get(k,0)/(total or 1), color) for k,color in
                           (("Verified",theme.GREEN), ("Review",theme.YELLOW), ("Failed",theme.RED))])
    if not compact:
        label(16, 102, f"{counts.get('Failed',0)} failed   •   {counts.get('Review',0)} review   •   "
              f"{counts.get('Unchecked',0)} unchecked", theme.FG)
    x = column+16
    if usage and usage.total:
        label(x, y, f"{usage.free / 2**30:,.1f} GiB free", theme.WHITE, size, True)
        ratio = usage.used / usage.total
        bar(x, y+21, length, [(ratio, theme.YELLOW if ratio > .9 else theme.ACCENT)])
        if not compact:
            label(x, 102, f"{ratio:.0%} used   •   {usage.total / 2**30:,.1f} GiB total", theme.FG)
    else:
        label(x, y, "Unavailable", theme.FG2)
    x = 2*column+16
    for i, (title, color) in enumerate((("CPU",theme.ACCENT), ("RAM",theme.PURPLE))):
        val = samples[-1][i] if samples else None
        label(x+i*length/2, y, title + ("  —" if val is None else f"  {val:.1f}%"), color, 11, True)
        prev = None
        for j, sample in enumerate(samples):
            point = None if sample[i] is None else (x+(60-len(samples)+j)*length/59, y+33-sample[i]*.21)
            if prev and point:
                canvas.create_line(*prev, *point, fill=color, width=2)
            prev = point
    if not compact:
        disk = samples[-1][2:] if samples else (None, None)
        label(x, 102, "   •   ".join(k+(" —" if v is None else f" {v:.1f} MiB/s")
                                     for k,v in zip(("Read", "Write"), disk)), theme.FG, 9)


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
        canvas.create_text(x+18, 19, anchor="w", text=caption, fill=theme.FG2, font=("Segoe UI", 9, "bold"))
        canvas.create_text(x+18, 52, anchor="w", text=raw if len(raw)<19 else "See details",
                           fill=color, font=("Segoe UI", 16, "bold"))
        if height >= 105:
            canvas.create_text(x+18, 96, anchor="w", text=hint, fill=theme.FG, font=("Segoe UI", 10))
