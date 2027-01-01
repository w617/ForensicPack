"""In-process pointer drag/drop; no Windows privilege bypass."""
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from evidence_browser import available_locations, list_directory, drop_target
from gui_components.design import scrollbars
from gui_components.icons import glyph
from gui_components.themes import theme


def evidence_table(panel, **options):
    """Give both lists aligned columns and scrollbars only when needed."""
    # A directory listing has no expandable nodes. Use that space for the name.
    style = ttk.Style(panel)
    style.layout("Files.Runs.Treeview.Item", [
        ("Treeitem.padding", {"sticky": "nswe", "children": [
            ("Treeitem.image", {"side": "left", "sticky": ""}),
            ("Treeitem.text", {"sticky": "nswe"}),
        ]}),
    ])
    style.configure("Files.Runs.Treeview.Item", padding=(8, 0, 10, 0))
    style.configure("Files.Runs.Treeview.Cell", padding=(7, 0))
    tree = ttk.Treeview(panel, style="Files.Runs.Treeview", height=6, **options)
    panel.rowconfigure(0, weight=1)
    panel.columnconfigure(0, weight=1)
    tree.grid(row=0, column=0, sticky="nsew")

    scrollbars(tree, horizontal=True)
    return tree


class EvidenceBrowser(ttk.Frame):
    def __init__(self, master, intake, initial_path=""):
        super().__init__(master, padding=(0, 0, 8, 0))
        self.intake = intake
        self.current = None
        self.rows = {}
        self.pending = False
        self.truncated = False
        self.enabled = True
        self.messages = queue.Queue()
        self.drag = None
        self.address = tk.StringVar(value=initial_path or str(Path.home()))
        self.status = tk.StringVar(self)
        self.totals = tk.StringVar(self)
        locations = ttk.Frame(self)
        locations.pack(fill="x", pady=(0, 8))
        ttk.Label(locations, text="Sources", style="Heading.TLabel").pack(side="left", padx=(0, 12))
        self.drives = ttk.Combobox(locations, values=[str(p) for p in available_locations()],
                                   state="readonly", width=6)
        self.drives.pack(side="left", fill="x", expand=True)
        self.drives.bind("<<ComboboxSelected>>", lambda _e: self.navigate(self.drives.get()))
        self.up = ttk.Button(locations, text="Up", style="Quiet.TButton", command=self.go_up)
        self.up.pack(side="left", padx=(6, 0))
        self.refresh_icon = glyph(self, "refresh", theme.FG2, 16)
        self.refresh_button = ttk.Button(locations, text="Refresh", image=self.refresh_icon, compound="left",
                                         style="Quiet.TButton", command=lambda: self.navigate(self.address.get()))
        self.refresh_button.pack(side="left")
        nav = ttk.Frame(self)
        nav.pack(fill="x", pady=(0, 8))
        self.entry = ttk.Entry(nav, textvariable=self.address, width=8)
        self.entry.pack(side="left", fill="x", expand=True, ipady=2)
        self.entry.bind("<Return>", lambda _e: self.navigate(self.address.get()))
        self.go = ttk.Button(nav, text="Go", width=4, command=lambda: self.navigate(self.address.get()))
        self.go.pack(side="right", padx=(6, 0))

        actions = ttk.Frame(self)
        actions.pack(fill="x", side="bottom", pady=(8, 0))
        self.add = ttk.Button(actions, text="Add selected", width=-1, command=self.add_selected)
        self.add.pack(side="left", expand=True, fill="x")
        self.add_current = ttk.Button(actions, text="Add this folder", width=-1, command=self.add_folder)
        self.add_current.pack(side="left", padx=5, expand=True, fill="x")
        self.use_dest = ttk.Button(actions, text="Set destination", style="Quiet.TButton", command=self.set_destination)
        self.use_dest.pack(side="left", expand=True, fill="x")
        filters = ttk.Frame(self)
        filters.pack(fill="x", side="bottom", pady=(8, 0))
        self.filter_text = tk.StringVar(self)
        self.applied = ""
        self.order = None
        self.descending = False
        ttk.Label(filters, text="Name", style="Muted.TLabel").pack(side="left", padx=(0, 8))
        self.filter_entry = ttk.Entry(filters, textvariable=self.filter_text, width=8)
        self.filter_entry.pack(side="left", fill="x", expand=True, ipady=2)
        self.filter_entry.bind("<Return>", lambda _: self.filter_names())
        self.filter_entry.bind("<Escape>", lambda _: self.filter_names(True))
        self.filter_button = ttk.Button(filters, text="Find", width=5, command=self.filter_names)
        self.filter_button.pack(side="left", padx=(6, 0))
        self.clear_button = ttk.Button(filters, text="Clear", style="Quiet.TButton", command=lambda: self.filter_names(True))
        self.clear_button.pack(side="left", padx=(4, 0))
        self.info = ttk.Label(self, textvariable=self.status, style="Muted.TLabel", wraplength=350)
        self.info.pack(side="bottom", fill="x", pady=(6, 0))
        self.info.bind("<Configure>", lambda e: self.info.configure(wraplength=max(100, e.width - 4)))

        panel = ttk.Frame(self)
        panel.pack(fill="both", expand=True)
        self.tree = evidence_table(panel, columns=("kind", "size"), show="tree headings", selectmode="extended")
        self.icons = {
            "Folder": glyph(self, "Evidence browser", theme.ACCENT, 18),
            "File": glyph(self, "file", theme.FG2, 18),
            "excluded": glyph(self, "review", theme.YELLOW, 18),
        }
        for col, title, width in [("name", "Name", 175), ("kind", "Type", 106), ("size", "Bytes", 108)]:
            anchor = "e" if col == "size" else "w"
            key = "#0" if col == "name" else col
            self.tree.heading(key, text=title, anchor=anchor, command=lambda c=col: self.sort(c))
            self.tree.column(key, width=width, minwidth=90, anchor=anchor, stretch=col == "name")
        self.tree.bind("<<TreeviewSelect>>", self.summary)
        self.tree.bind("<Double-1>", self.open_selected)
        self.tree.bind("<Return>", self.open_focused)
        self.tree.bind("<Alt-Up>", lambda _: self.go_up())
        self.tree.bind("<ButtonPress-1>", self.press)
        self.tree.bind("<B1-Motion>", self.motion)
        self.tree.bind("<ButtonRelease-1>", self.release)
        self.tree.bind("<Escape>", lambda _e: self.cancel_drag())
        self.controls = [self.filter_entry, self.filter_button, self.clear_button, self.up, self.refresh_button, self.go, self.add, self.use_dest, self.add_current]
        self.poll_id = self.after(80, self.poll)
        self.bind("<Destroy>", self.on_destroy, add="+")
        self.navigate(self.address.get())

    def on_destroy(self, event):
        if event.widget is self:
            try:
                self.after_cancel(self.poll_id)
            except tk.TclError:
                pass

    def set_enabled(self, enabled):
        self.enabled = enabled
        self.cancel_drag()
        self.update_controls()

    def update_controls(self):
        active = self.enabled and not self.pending
        for button in self.controls:
            button.configure(state="normal" if active else "disabled")
        self.entry.configure(state="normal" if active else "disabled")
        self.drives.configure(state="readonly" if active else "disabled")
        if active:
            paths = self.selected_paths()
            if not paths:
                self.add.state(["disabled"])
            if self.current is None:
                self.add_current.state(["disabled"])
            if self.current is None or self.current.parent == self.current:
                self.up.state(["disabled"])
            if not self.destination_paths():
                self.use_dest.state(["disabled"])

    def navigate(self, raw):
        if not self.enabled or self.pending:
            return
        self.cancel_drag()
        try:
            path = Path(raw.strip()).expanduser()
        except (RuntimeError, ValueError) as exc:
            self.status.set(str(exc))
            self.info.configure(textvariable=self.status)
            return
        term = self.filter_text.get() if path == self.current else ""
        self.pending = True
        self.update_controls()
        self.status.set("Loading…")
        self.info.configure(textvariable=self.status)

        def work():
            try:
                rows, truncated = list_directory(path, name_filter=term)
                self.messages.put((path, rows, truncated, None, term))
            except (OSError, ValueError) as exc:
                self.messages.put((path, [], False, str(exc), term))

        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        try:
            path, entries, truncated, error, term = self.messages.get_nowait()
        except queue.Empty:
            pass
        else:
            self.pending = False
            self.update_controls()
            if error:
                self.filter_text.set(self.applied)
                self.status.set(f"Cannot open {path}: {error}")
                self.info.configure(textvariable=self.status)
                if self.current is not None:
                    self.address.set(str(self.current))
            else:
                self.truncated = truncated
                self.applied = term
                self.filter_text.set(term)
                self.current = path
                self.address.set(str(path))
                self.entry.xview_moveto(1)
                self.drives.set(path.anchor)
                self.tree.delete(*self.tree.get_children())
                self.rows = {str(i): entry for i, entry in enumerate(entries)}
                for iid, entry in self.rows.items():
                    self.tree.insert("", "end", iid=iid, text="  " + entry.path.name,
                                     image=self.icons.get(entry.kind, self.icons["excluded"]),
                                     values=(entry.kind, "" if entry.size is None else f"{entry.size:,}"))
                if self.order:
                    self.sort(self.order, toggle=False)
                scope = "matches" if term else "entries"
                if len(entries) == 1:
                    scope = "match" if term else "entry"
                self.status.set(f"{len(entries):,} {scope}" +
                                (" shown. Narrow the name filter for more." if truncated else ""))
                self.summary()
        self.poll_id = self.after(80, self.poll)

    def filter_names(self, clear=False):
        if self.current is not None and self.enabled and not self.pending:
            if clear:
                self.filter_text.set("")
            self.navigate(str(self.current))

    def sort(self, column, toggle=True):
        if self.pending or not self.enabled:
            return
        self.cancel_drag()
        if toggle:
            self.descending = not self.descending if column == self.order else False
        self.order = column
        for key, title in (("name", "Name"), ("kind", "Type"), ("size", "Bytes")):
            arrow = (" ↓" if self.descending else " ↑") if key == column else ""
            self.tree.heading("#0" if key == "name" else key, text=title + arrow)

        def value(iid):
            row = self.rows[iid]
            name = row.path.name.casefold()
            if column == "size":
                return (row.size if row.size is not None else -1, name)
            if column == "kind":
                return (row.kind, name)
            return (name,)

        self.tree.set_children("", *sorted(self.rows, key=value, reverse=self.descending))

    def summary(self, *_):
        selected = [self.rows[i] for i in self.tree.selection() if i in self.rows]
        self.update_controls()
        files = [r for r in selected if r.kind == "File"]
        folders = sum(r.kind == "Folder" for r in selected)
        skipped = len(selected) - len(files) - folders
        if not selected:
            self.totals.set("")
            self.info.configure(textvariable=self.status)
            return
        parts = []
        if files:
            parts.extend((f"Files {len(files):,}", f"File bytes {sum(r.size or 0 for r in files):,}"))
        if folders:
            parts.append(f"Folders {folders:,}")
        if skipped:
            parts.append(f"{skipped:,} excluded")
        if self.truncated:
            parts.append("Partial list")
        self.totals.set("  ·  ".join(parts))
        self.info.configure(textvariable=self.totals)

    def go_up(self):
        if self.current is not None:
            self.navigate(str(self.current.parent))

    def selected_paths(self):
        return [self.rows[i].path for i in self.tree.selection() if i in self.rows and self.rows[i].selectable]

    def open_selected(self, event):
        if not self.enabled or self.pending:
            return
        entry = self.rows.get(self.tree.identify_row(event.y))
        self.cancel_drag()
        if entry is not None and entry.kind == "Folder":
            self.navigate(str(entry.path))

    def open_focused(self, _event):
        if self.enabled and not self.pending:
            entry = self.rows.get(self.tree.focus())
            if entry and entry.kind == "Folder":
                self.navigate(str(entry.path))
            else:
                self.add_selected()
        return "break"

    def add_selected(self):
        if self.enabled and not self.pending:
            self.intake.add_paths(self.selected_paths())

    def add_folder(self):
        if self.enabled and not self.pending and self.current is not None:
            self.intake.add_paths([self.current])

    def destination_paths(self):
        selection = self.tree.selection()
        if not selection:
            return [self.current] if self.current else []
        if len(selection) == 1:
            item = self.rows.get(selection[0])
            if item and item.selectable and item.kind == "Folder":
                return [item.path]
        return []

    def set_destination(self):
        if self.enabled and not self.pending:
            paths = self.destination_paths()
            if paths:
                self.intake.drop_destination(paths)

    @staticmethod
    def bounds(widget):
        return (widget.winfo_rootx(), widget.winfo_rooty(),
                widget.winfo_rootx() + widget.winfo_width(), widget.winfo_rooty() + widget.winfo_height())

    def target(self, event):
        return drop_target(event.x_root, event.y_root, self.bounds(self.intake.queue_drop_zone),
                           self.bounds(self.intake.destination_drop_zone))

    def press(self, event):
        self.cancel_drag()
        if not self.enabled or self.pending or self.intake.busy():
            return "break"
        iid = self.tree.identify_row(event.y)
        entry = self.rows.get(iid)
        if self.tree.identify_region(event.x, event.y) not in {"cell", "tree"} or entry is None or not entry.selectable:
            return
        if event.state & 0x5:
            return  # Tk handles Ctrl/Shift selection.
        if iid not in self.tree.selection():
            self.tree.selection_set(iid)
        self.tree.focus(iid)
        self.tree.focus_set()
        self.drag = (event.x_root, event.y_root, tuple(self.selected_paths()), False)
        # Tk's implicit button grab delivers motion/release to this tree even
        # when the pointer is over the sibling queue or destination widgets.
        return "break"

    def motion(self, event):
        if self.drag is None:
            return
        x, y, paths, active = self.drag
        if not active and max(abs(event.x_root - x), abs(event.y_root - y)) < 6:
            return "break"
        self.drag = (x, y, paths, True)
        self.tree.configure(cursor="hand2")
        self.intake.drag_feedback(self.target(event), len(paths))
        return "break"

    def release(self, event):
        if self.drag is None:
            return
        _, _, paths, active = self.drag
        target = self.target(event) if active else None
        if not active:
            iid = self.tree.identify_row(event.y)
            if iid in self.rows:
                self.tree.selection_set(iid)
        self.cancel_drag()
        if self.enabled and not self.pending and not self.intake.busy():
            if target == "queue":
                self.intake.add_paths(paths)
            elif target == "destination":
                self.intake.drop_destination(paths)
        return "break"

    def cancel_drag(self):
        self.drag = None
        try:
            self.tree.configure(cursor="")
            self.intake.drag_feedback(None, 0)
        except (tk.TclError, AttributeError):
            pass
