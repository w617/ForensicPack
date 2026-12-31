"""Shared native control styles. No third-party theme runtime or downloaded fonts."""
import sys
import tkinter as tk
from tkinter import font, ttk

from gui_components.themes import theme

FACE = {"win32": "Segoe UI", "darwin": "Helvetica Neue"}.get(sys.platform, "Liberation Sans")
BODY = (FACE, 11)
STRONG = (FACE, 11, "bold")
SMALL = (FACE, 10)
TITLE = (FACE, 19, "bold")
MONO = ({"win32": "Consolas", "darwin": "Menlo"}.get(sys.platform, "DejaVu Sans Mono"), 10)


def status_color(label):
    return {"Verified": theme.GREEN, "Review": theme.YELLOW, "Failed": theme.RED}.get(label, theme.FG2)


def defaults(root):
    # Set classic Tk defaults before constructing any forms, including future popups.
    for name, value in (("TkDefaultFont", BODY), ("TkTextFont", BODY), ("TkMenuFont", BODY),
                        ("TkHeadingFont", STRONG), ("TkFixedFont", MONO)):
        font.nametofont(name, root=root).configure(family=value[0], size=value[1],
                                                 weight=value[2] if len(value) > 2 else "normal")
    for name in ("Toplevel", "Frame", "Menu", "Label", "Button", "Menubutton", "Text", "Listbox",
                 "Entry", "Spinbox", "Canvas", "Checkbutton", "Radiobutton"):
        base = theme.BG if name in ("Toplevel", "Frame", "Label", "Canvas", "Checkbutton", "Radiobutton") else theme.BG2
        for key, value in (("background", base), ("foreground", theme.FG),
                           ("activeBackground", theme.BG3), ("activeForeground", theme.WHITE),
                           ("selectBackground", theme.ACCENT), ("selectForeground", theme.BG),
                           ("insertBackground", theme.WHITE), ("highlightBackground", theme.BORDER),
                           ("highlightColor", theme.ACCENT), ("disabledForeground", theme.FG2)):
            root.option_add(f"*{name}.{key}", value)
    root.option_add("*Text.font", "TkTextFont")
    root.option_add("*Menu.font", "TkMenuFont")
    root.option_add("*Text.relief", "flat")
    root.option_add("*Text.borderWidth", 0)
    root.option_add("*TCombobox*Listbox.font", "TkTextFont")


def styles(root):
    s = ttk.Style(root)
    s.configure(".", font=BODY, foreground=theme.FG, background=theme.BG, focuscolor=theme.ACCENT)
    s.configure("TLabel", font=BODY, foreground=theme.FG)
    s.configure("Muted.TLabel", foreground=theme.FG2, font=SMALL)
    s.configure("Title.TLabel", foreground=theme.WHITE, font=TITLE)
    s.configure("Heading.TLabel", foreground=theme.WHITE, font=STRONG)
    s.configure("TButton", font=(FACE, 10, "bold"), padding=(9, 7), relief="flat", anchor="center")
    s.configure("Help.TButton", font=STRONG, foreground=theme.ACCENT, width=2, padding=(3, 3))
    s.map("Help.TButton", foreground=[("active", theme.WHITE)], background=[("active", theme.BORDER)])
    s.configure("TMenubutton", font=(FACE, 10, "bold"), padding=(9, 7), relief="flat",
                background=theme.BG3, arrowcolor=theme.FG, bordercolor=theme.BORDER,
                lightcolor=theme.BG3, darkcolor=theme.BG3, foreground=theme.WHITE)
    s.map("TMenubutton", background=[("active", theme.BORDER)], foreground=[("active", theme.WHITE)])
    s.configure("Accent.TButton", foreground=theme.BG, background=theme.ACCENT,
                lightcolor=theme.ACCENT, darkcolor=theme.ACCENT, bordercolor=theme.ACCENT)
    s.map("Accent.TButton", foreground=[("disabled", theme.FG2), ("!disabled", theme.BG)],
          background=[("disabled", theme.BG3), ("pressed", theme.FG), ("active", theme.WHITE)],
          bordercolor=[("disabled", theme.BORDER), ("focus", theme.WHITE)])
    for kind in ("TCheckbutton", "TRadiobutton"):
        s.configure(kind, indicatorbackground=theme.BG2, indicatorforeground=theme.WHITE,
                    bordercolor=theme.FG2, font=BODY, padding=3)
        s.map(kind, background=[("active", theme.BG3)], foreground=[("disabled", theme.FG2), ("active", theme.WHITE)],
              indicatorbackground=[("selected", theme.ACCENT), ("active", theme.BG3)])
    s.configure("TNotebook", borderwidth=0, tabmargins=0)
    s.configure("TNotebook.Tab", padding=(10, 8), font=(FACE, 10, "bold"),
                lightcolor=theme.BG3, darkcolor=theme.BG3, bordercolor=theme.BG)
    s.map("TNotebook.Tab", lightcolor=[("selected", theme.ACCENT)], darkcolor=[("selected", theme.BG2)])
    s.configure("TPanedwindow", background=theme.BG)
    s.configure("Sash", sashthickness=7, gripcount=0, background=theme.BORDER)
    s.configure("Empty.TLabel", background=theme.BG2, foreground=theme.FG2, font=BODY)
    s.configure("Filter.TButton", foreground=theme.FG, background=theme.BG,
                font=SMALL, padding=(3, 7), borderwidth=0, relief="flat", width=-1)
    s.map("Filter.TButton", background=[("active", theme.BG3)], foreground=[("active", theme.WHITE)])
    s.map("Current.Filter.TButton", background=[("disabled", theme.BG3), ("!disabled", theme.BG3)],
          foreground=[("disabled", theme.ACCENT), ("!disabled", theme.ACCENT)])
    s.configure("Current.Filter.TButton", font=(FACE, 10, "bold"))
    s.configure("TSeparator", background=theme.BORDER)
    s.configure("Treeview", rowheight=max(34, font.nametofont("TkTextFont", root=root).metrics("linespace") + 12),
                font=BODY, relief="flat", borderwidth=0, lightcolor=theme.BORDER, darkcolor=theme.BORDER)
    s.configure("Treeview.Heading", font=(FACE, 10, "bold"), padding=(6, 8), relief="flat")
    s.map("Treeview", background=[("selected", theme.BORDER)], foreground=[("selected", theme.WHITE)])
    s.map("TEntry", fieldbackground=[("readonly", theme.BG2), ("disabled", theme.BG3)],
          foreground=[("disabled", theme.FG2), ("readonly", theme.WHITE)])


def recolor(root):
    """Keep explicit severity colors and backgrounds when switching the live theme."""
    before = theme._themes["light" if theme.current_theme_name == "dark" else "dark"]
    palette = {v.lower(): theme.get_color(k) for k, v in before.items()}
    options = {"background", "foreground", "highlightbackground", "highlightcolor", "selectcolor",
               "selectbackground", "selectforeground", "activebackground", "activeforeground",
               "insertbackground", "disabledforeground", "disabledbackground", "troughcolor"}

    def visit(widget):
        if not isinstance(widget, ttk.Widget):
            changes = {}
            for key in options.intersection(widget.keys()):
                value = str(widget.cget(key)).lower()
                if value in palette:
                    changes[key] = palette[value]
            if changes:
                widget.configure(**changes)
            if isinstance(widget, tk.Text):
                for tag in widget.tag_names():
                    value = widget.tag_cget(tag, "foreground").lower()
                    if value in palette:
                        widget.tag_configure(tag, foreground=palette[value])
            if isinstance(widget, tk.Canvas):
                for item in widget.find_all():
                    for key in ("fill", "outline"):
                        if key in widget.itemconfigure(item):
                            value = widget.itemcget(item, key).lower()
                            if value in palette:
                                widget.itemconfigure(item, **{key: palette[value]})
        elif isinstance(widget, ttk.Treeview):
            for tag in widget.tk.splitlist(widget.tk.call(widget, "tag", "names")):
                value = str(widget.tag_configure(tag, "foreground")).lower()
                if value in palette:
                    widget.tag_configure(tag, foreground=palette[value])
        for child in widget.winfo_children():
            visit(child)
    visit(root)
