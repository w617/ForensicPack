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


def scrollbars(widget, *, horizontal=False):
    """Only show scrollbars on a gridded table or text pane when its contents overflow."""
    frame = widget.master
    row = int(widget.grid_info()["row"])

    def connect(axis, row, column, sticky):
        vertical = axis == "y"
        bar = ttk.Scrollbar(frame, orient="vertical" if vertical else "horizontal",
                            command=widget.yview if vertical else widget.xview)
        bar.grid(row=row, column=column, sticky=sticky)

        def update(first, last):
            bar.set(first, last)
            if float(first) <= 0 and float(last) >= 1:
                bar.grid_remove()
            elif not bar.winfo_manager():
                bar.grid()

        widget.configure(**{axis + "scrollcommand": update})

    connect("y", row, 1, "ns")
    if horizontal:
        connect("x", row + 1, 0, "ew")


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


def _button_surfaces(root, style):
    """Stretch a small rounded frame around the native button label and focus states."""
    tint = theme.get_color("TINT")
    primary = theme.get_color("PRIMARY")
    hover = theme.get_color("HOVER")
    if not hasattr(root, "_control_tiles"):
        root._control_tiles = {}

    def tile(fill, border):
        key = fill, border
        if key not in root._control_tiles:
            image = tk.PhotoImage(master=root, width=13, height=13)
            for y, inset in enumerate((4, 2, 1, 1, 0, 0, 0, 0, 0, 1, 1, 2, 4)):
                image.put(border, to=(inset, y, 13-inset, y+1))
                if 0 < y < 12:
                    edge = (0, 4, 3, 2, 1, 1, 1, 1, 1, 2, 3, 4)[y]
                    image.put(fill, to=(edge, y, 13-edge, y+1))
            root._control_tiles[key] = image
        return root._control_tiles[key]

    for name, normal, active in (
            ("TButton", theme.BG3, tint),
            ("Accent.TButton", primary, hover),
            ("Quiet.TButton", theme.BG, theme.BG3),
            ("Toolbar.TButton", theme.BG2, theme.BG3),
            ("Filter.TButton", theme.BG, theme.BG3),
            ("Current.Filter.TButton", theme.BG, theme.BG3),
            ("TMenubutton", theme.BG3, tint)):
        part = "Menubutton" if name == "TMenubutton" else "Button"
        element = f"Pack.{theme.current_theme_name}.{name}.surface"
        if element not in style.element_names():
            disabled = normal if name in ("Current.Filter.TButton", "Quiet.TButton") else theme.BG2
            style.element_create(element, "image", tile(normal, normal),
                                 ("disabled", tile(disabled, disabled)),
                                 ("focus", tile(normal, theme.ACCENT)),
                                 ("active", tile(active, theme.BORDER if normal != primary else hover)),
                                 border=6, padding=2, sticky="nsew")
        inside = [(f"{part}.label", {"sticky": "nsew"})]
        if part == "Menubutton":
            inside.insert(0, ("Menubutton.indicator", {"side": "right", "sticky": "ns"}))
        style.layout(name, [(element, {"sticky": "nsew", "children": [
            (f"{part}.padding", {"sticky": "nsew", "children": inside})]})])


def styles(root):
    s = ttk.Style(root)
    s.configure(".", font=BODY, foreground=theme.FG, background=theme.BG, focuscolor=theme.ACCENT)
    s.configure("TLabel", font=BODY, foreground=theme.FG)
    s.configure("Muted.TLabel", foreground=theme.FG2, font=SMALL)
    s.configure("Title.TLabel", foreground=theme.WHITE, font=TITLE)
    s.configure("Heading.TLabel", foreground=theme.WHITE, font=STRONG)
    s.configure("TButton", background=theme.BG2, font=(FACE, 10, "bold"), padding=(9, 7), relief="flat", anchor="center")
    for name, bg in (("Quiet.TButton", theme.BG), ("Toolbar.TButton", theme.BG2)):
        s.configure(name, foreground=theme.FG, background=bg, font=SMALL, width=-1, padding=(10, 7))
        s.map(name, foreground=[("disabled", theme.FG2), ("active", theme.ACCENT)],
              background=[("disabled", bg), ("active", bg)])
    s.configure("Link.Quiet.TButton", foreground=theme.ACCENT, padding=(4, 5))
    s.configure("Help.TButton", font=STRONG, foreground=theme.ACCENT, width=2, padding=(3, 3))
    s.map("Help.TButton", foreground=[("active", theme.WHITE)], background=[("active", theme.BORDER)])
    s.configure("TMenubutton", font=(FACE, 10, "bold"), padding=(9, 7), relief="flat",
                background=theme.BG2, arrowcolor=theme.FG, bordercolor=theme.BORDER,
                lightcolor=theme.BG3, darkcolor=theme.BG3, foreground=theme.WHITE)
    s.map("TMenubutton", background=[("active", theme.BORDER)], foreground=[("active", theme.WHITE)])
    s.configure("Accent.TButton", foreground="#ffffff", background=theme.BG, padding=(13, 8))
    s.map("Accent.TButton", foreground=[("disabled", theme.FG2), ("!disabled", "#ffffff")],
          background=[("disabled", theme.BG3), ("active", theme.get_color("HOVER"))])
    _button_surfaces(root, s)
    for kind in ("TCheckbutton", "TRadiobutton"):
        s.configure(kind, indicatorbackground=theme.BG2, indicatorforeground=theme.WHITE,
                    bordercolor=theme.FG2, font=BODY, padding=3)
        s.map(kind, background=[("active", theme.BG3)], foreground=[("disabled", theme.FG2), ("active", theme.WHITE)],
              indicatorbackground=[("selected", theme.ACCENT), ("active", theme.BG3)])
    s.configure("TNotebook", borderwidth=0, tabmargins=0, lightcolor=theme.BG, darkcolor=theme.BG, bordercolor=theme.BG)
    s.configure("TNotebook.Tab", padding=(10, 8), font=(FACE, 10, "bold"),
                lightcolor=theme.BG3, darkcolor=theme.BG3, bordercolor=theme.BG)
    s.map("TNotebook.Tab", padding=[("selected", (10, 8))], lightcolor=[("selected", theme.ACCENT)], darkcolor=[("selected", theme.BG2)])
    s.configure("TPanedwindow", background=theme.BG)
    s.configure("Sash", sashthickness=7, gripcount=0, background=theme.BORDER, lightcolor=theme.FG2, gripcolor=theme.BORDER)
    s.configure("Empty.TLabel", background=theme.BG2, foreground=theme.FG2, font=BODY)
    s.configure("Filter.TButton", foreground=theme.FG, background=theme.BG,
                font=SMALL, padding=(8, 7), borderwidth=0, relief="flat", width=-1)
    s.map("Filter.TButton", background=[("active", theme.BG3)], foreground=[("active", theme.WHITE)])
    s.map("Current.Filter.TButton", foreground=[("disabled", theme.ACCENT), ("!disabled", theme.ACCENT)])
    for action, tone in (("Failed", theme.RED), ("Review", theme.YELLOW)):
        s.configure(f"{action}.Filter.TButton", foreground=tone, font=(FACE, 10, "bold"))
    s.configure("Current.Filter.TButton", font=(FACE, 10, "bold"))
    s.configure("TSeparator", background=theme.BORDER)
    for axis in ("Vertical", "Horizontal"):
        s.configure(f"{axis}.TScrollbar", arrowsize=11, gripcount=0, borderwidth=0,
                    background=theme.BORDER, lightcolor=theme.BORDER, darkcolor=theme.BORDER,
                    troughcolor=theme.BG2, bordercolor=theme.BG2)
        s.map(f"{axis}.TScrollbar", background=[("active", theme.FG2)])
    s.configure("Treeview", rowheight=max(34, font.nametofont("TkTextFont", root=root).metrics("linespace") + 12),
                font=BODY, relief="flat", borderwidth=0, lightcolor=theme.BORDER, darkcolor=theme.BORDER)
    s.configure("Treeview.Heading", font=(FACE, 10, "bold"), padding=(6, 8), relief="flat")
    s.map("Treeview", background=[("selected", theme.get_color("TINT"))], foreground=[("selected", theme.WHITE)])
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
