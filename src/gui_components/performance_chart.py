"""Select a historical run by its recorded measurement. No live or estimated data."""
import math
import tkinter as tk
from tkinter import ttk
from tkinter.font import Font

from gui_components.themes import theme
from gui_components.design import FACE


METRICS = {
    "Archive speed": ("Archive Creation MiB/s", "MiB/s"),
    "Hash speed": ("Archive Hash MiB/s", "MiB/s"),
    "Verification": ("Verification Seconds", "s"),
    "Source hashing": ("Source Hash Seconds", "s"),
    "Archive creation": ("Archive Creation Seconds", "s"),
    "Archive hashing": ("Archive Hash Seconds", "s"),
    "Inventory": ("Inventory Seconds", "s"),
    "Finalization": ("Finalization Seconds", "s"),
}


def plot_series(rows, metric):
    """Preserve missing positions and real zeroes. Chart order is oldest to newest."""
    field, _ = METRICS[metric]
    series = []
    for row in reversed(rows):
        value = row["metrics"].get(field)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            value = None
        series.append((row["run_id"], value))
    return series


def index_at(x, left, right, count):
    if count > 0 and left <= x < right:
        return min(count - 1, int((x - left) * count / (right - left)))
    return None


def reading(value, unit):
    if value is None:
        return "Unavailable"
    if 0 < value < 0.001:
        return f"<0.001 {unit}"
    return f"{value:,.3f} {unit}"


class PerformanceChart(ttk.Frame):
    """Bars are equally spaced by run, with their original table as the accessible data view."""

    def __init__(self, parent, tree):
        super().__init__(parent)
        self.tree = tree
        self.rows = {}
        self.series = []
        self.active = None
        self.hover = None
        self.bounds = (0, 0)
        self.metric = tk.StringVar(self, next(iter(METRICS)))
        self.heading = ttk.Frame(self)
        self.heading.pack(fill="x", pady=(0, 4))
        selector = ttk.Combobox(self.heading, textvariable=self.metric, values=tuple(METRICS),
                                width=19, state="readonly")
        selector.pack(side="left")
        selector.bind("<<ComboboxSelected>>", self.change_metric)
        self.readout = ttk.Label(self.heading, text="", width=1, anchor="w", style="Heading.TLabel")
        self.readout.pack(side="left", fill="x", expand=True, padx=10)
        self.axis_font = Font(root=self, family=FACE, size=10)
        self.plot = tk.Canvas(self, height=130, width=1, takefocus=True, bd=0, highlightthickness=1)
        self.plot.pack(fill="x")
        self.plot.bind("<Configure>", self.draw)
        self.plot.bind("<<ThemeChanged>>", self.draw)
        self.plot.bind("<Motion>", self.inspect)
        self.plot.bind("<Leave>", self.leave)
        self.plot.bind("<Button-1>", self.click)
        self.plot.bind("<Left>", lambda _: self.step(-1))
        self.plot.bind("<Right>", lambda _: self.step(1))
        self.tree.bind("<<TreeviewSelect>>", self.sync, add="+")

    def set_rows(self, rows):
        self.rows = {row["run_id"]: row for row in rows}
        self.active = None
        self.change_metric()
        if rows:
            self.select(rows[0]["run_id"])

    def change_metric(self, *_):
        self.hover = None
        self.series = plot_series(list(self.rows.values()), self.metric.get())
        self.draw()

    def sync(self, *_):
        selection = self.tree.selection()
        self.active = selection[0] if selection else None
        self.hover = None
        self.draw()

    def select(self, rid):
        self.tree.selection_set(rid)
        self.tree.focus(rid)
        self.tree.see(rid)
        self.sync()

    def inspect(self, event):
        idx = index_at(event.x, *self.bounds, len(self.series))
        if idx != self.hover:
            self.hover = idx
            self.draw()

    def leave(self, *_):
        self.hover = None
        self.draw()

    def click(self, event):
        self.plot.focus_set()
        idx = index_at(event.x, *self.bounds, len(self.series))
        if idx is not None:
            self.select(self.series[idx][0])

    def step(self, delta):
        if self.series:
            ids = [item[0] for item in self.series]
            index = ids.index(self.active) if self.active in ids else len(ids) - 1
            self.select(ids[min(len(ids) - 1, max(0, index + delta))])
        return "break"

    def draw(self, *_):
        c = self.plot
        c.delete("all")
        c.configure(background=theme.BG2, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT)
        width, height = c.winfo_width(), c.winfo_height()
        self.bounds = (0, 0)
        if width < 140 or height < 60:
            return
        _, unit = METRICS[self.metric.get()]
        values = [v for _, v in self.series if v is not None]
        focused = self.series[self.hover][0] if self.hover is not None else self.active
        row = self.rows.get(focused)
        text = ""
        if row:
            name = row["case_id"] or row["case_name"]
            value = dict(self.series)[focused]
            text = f"{reading(value, unit)}    ·    {name}    ·    Run {focused[:10]}"
        self.readout.configure(text=text)

        def label(x, y, anchor, value, color=theme.FG2):
            c.create_text(x, y, text=value, anchor=anchor, fill=color, font=self.axis_font)

        if not values:
            label(width / 2, height / 2, "center", "No recorded measurements for this metric."
                  if self.series else "No completed runs to display.")
            return

        peak = max(values)
        top = f"{peak:,.3g}" if peak else ""
        left = max(48, self.axis_font.measure(top) + 20)
        right = width - 15
        if left >= right:
            return
        self.bounds = (left, right)
        bottom = height - 31
        pitch = (right - left) / len(self.series)
        show_values = pitch >= 115 and height >= 118
        ceiling = 30 if show_values else 15
        c.create_line(left, bottom, right, bottom, fill=theme.BORDER)
        label(left - 9, bottom, "e", "0")
        if peak:
            label(left - 9, ceiling, "e", top)
            c.create_line(left, ceiling, right, ceiling, fill=theme.BORDER, dash=(3, 4))
        radius = min(42, pitch * 0.32)
        for i, (rid, value) in enumerate(self.series):
            x = left + (i + 0.5) * pitch
            color = theme.ACCENT if rid == self.active else theme.WHITE if i == self.hover else theme.FG2
            y = bottom
            if value is None:
                c.create_line(x - radius, bottom - 5, x + radius, bottom - 5, dash=(2, 2), fill=theme.BORDER)
            else:
                # A zero is a tick on the baseline, never an invented positive bar.
                y = bottom - (bottom - ceiling) * (value / peak) if peak else bottom
                if y == bottom:
                    c.create_line(x - radius, y, x + radius, y, fill=color, width=2)
                else:
                    c.create_rectangle(x - radius, y, x + radius, bottom, fill=color, width=0)
            if rid == focused:
                c.create_line(x - radius, bottom + 4, x + radius, bottom + 4, fill=color, width=2)
            if show_values:
                name = self.rows[rid]["case_id"] or self.rows[rid]["case_name"] or rid
                if self.axis_font.measure(name) > pitch - 12:
                    name = rid[:10]
                label(x, height - 13, "center", name, color)
                value_text = reading(value, unit)
                if self.axis_font.measure(value_text) <= pitch - 8:
                    label(x, y - 12, "center", value_text, color)
        if not show_values and len(self.series) > 1:
            label(left, height - 13, "w", "Oldest")
            label(right, height - 13, "e", "Newest")
        if not show_values and width >= 600:
            label(width / 2, height - 13, "center", "Select a run by clicking or using the arrow keys")
