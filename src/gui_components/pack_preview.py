"""A visual summary of the proposed route. Only reads the form's Tk variables."""
from pathlib import Path
import tkinter as tk
from tkinter import font

from gui_components import design
from gui_components.icons import glyph
from gui_components.themes import theme


def _folder_name(value):
    value = value.strip()
    if not value:
        return "Choose path"
    return Path(value).name or value


class RoutePreview(tk.Canvas):
    def __init__(self, parent, app):
        super().__init__(parent, bg=theme.BG2, highlightthickness=0, width=1, height=100)
        self.app = app
        self.icons = {}
        self.value_font = font.Font(root=self, font=design.STRONG)
        self.caption_font = font.Font(root=self, font=design.SMALL)
        self.configure(height=64 + self.caption_font.metrics("linespace") + self.value_font.metrics("linespace"))
        self.bind("<Configure>", self.draw)
        self.bind("<Map>", self.draw)
        for var in (app._src_var, app._dst_var, app._fmt_var, app._run_mode_var):
            var.trace_add("write", self.draw)

    def _caption(self, value, width):
        value = " ".join(value.split())
        if self.value_font.measure(value) <= width:
            return value
        left, right = 0, len(value)
        while left < right:
            mid = (left + right + 1) // 2
            if self.value_font.measure(value[:mid] + "…") <= width:
                left = mid
            else:
                right = mid - 1
        return value[:left] + "…"

    def draw(self, *_):
        if not self.winfo_ismapped():
            return
        self.delete("all")
        verify = self.app._current_run_mode() == "verify"
        steps = (
            ("Input" if verify else "Source", _folder_name(self.app._src_var.get())),
            ("Mode" if verify else "Archive", "Verify" if verify else self.app._fmt_var.get()),
            ("Reports" if verify else "Destination", _folder_name(self.app._dst_var.get())),
        )
        span = min(184, self.winfo_width() // 3)
        center = self.winfo_width() // 2
        for x in (center - span, center):
            self.create_line(x+29, 24, x+span-29, 24, fill=theme.BORDER, width=2, arrow="last")
        for i, (caption, value) in enumerate(steps):
            x = center + (i-1)*span
            self.create_oval(x-22, 2, x+22, 46, fill=theme.get_color("TINT"), outline="")
            self.create_text(x, 52, text=caption, anchor="n", fill=theme.FG2, font=self.caption_font)
            self.create_text(x, 55 + self.caption_font.metrics("linespace"), anchor="n",
                             text=self._caption(value, span-8), fill=theme.WHITE, font=self.value_font)

        names = ("Evidence browser", "Verification" if verify else "Packaging", "Storage activity")
        for x, name in zip((center-span, center, center+span), names):
            key = name, theme.ACCENT
            if key not in self.icons:
                self.icons[key] = glyph(self, name, theme.ACCENT, 24)
            self.create_image(x, 24, image=self.icons[key])
