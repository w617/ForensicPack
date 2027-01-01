"""Read-only physical drive review. Tk stays on the UI thread, including clipboard access."""
import json
import queue
import threading
import tkinter as tk
from collections import Counter
from pathlib import Path
from tkinter import ttk

from gui_components.design import FACE, BODY, SMALL, STRONG
from gui_components.icons import glyph
from gui_components.themes import theme


STATUS = ("critical", "warning", "unknown", "healthy")
INVENTORY = (("status", "Status", 120), ("roles", "Role", 174), ("id", "Drive", 150),
             ("product", "Model", 185), ("bus", "Bus", 93), ("size", "Capacity", 121),
             ("temperature_c", "Temp.", 92), ("wear_percent", "Wear", 90))
SMART = (
    ("predict_failure", "Failure predicted"), ("temperature_c", "Temperature"),
    ("wear_percent", "Endurance used"), ("power_on_hours", "Power-on hours"),
    ("reallocated_sectors", "Reallocated sectors"), ("pending_sectors", "Pending sectors"),
    ("uncorrectable_sectors", "Uncorrectable sectors"), ("ata_threshold_failed", "ATA threshold failed"),
    ("crc_errors", "CRC errors"), ("critical_warning", "NVMe critical warning bits"),
    ("media_errors", "Media errors"), ("available_spare_percent", "Available spare"),
    ("spare_threshold_percent", "Spare threshold"), ("error_log_entries", "Error log entries"),
    ("read_errors_uncorrected", "Uncorrected read errors"),
    ("write_errors_uncorrected", "Uncorrected write errors"),
    ("unsafe_shutdowns", "Unsafe shutdowns"), ("power_cycles", "Power cycles"),
    ("total_bytes_written", "Bytes written"), ("total_bytes_read", "Bytes read"),
    ("ata_threshold_history", "Past threshold violation"), ("device_error_log", "Error log flag"),
    ("self_test_errors", "Prior self-test errors"),
)
DEVICE = (("id", "Drive"), ("name", "Device path"), ("product", "Model"), ("vendor", "Vendor"),
          ("serial", "Serial number"), ("firmware", "Firmware"), ("size", "Capacity"), ("bus", "Bus"),
          ("protocol", "Protocol"), ("media_type", "Media type"), ("removable", "Removable"),
          ("health", "OS health"), ("operational", "Operational status"), ("smart_source", "SMART source"))
HISTORY = (("checked_at", "Checked (UTC)", 186), ("status", "Status", 98), ("temperature_c", "Temp.", 90),
           ("wear_percent", "Wear", 92), ("pending_sectors", "Pending", 92),
           ("uncorrectable_sectors", "Uncorrectable", 126), ("reallocated_sectors", "Reallocated", 116),
           ("media_errors", "Media errors", 115), ("power_on_hours", "Hours", 84))
GUIDANCE = "Write blockers can hide telemetry. Unknown confirms neither drive health nor write protection."
NEXT_STEP = {
    "critical": "Preserve the source and review this drive before continuing.",
    "warning": "Review these indicators before packaging.",
    "unknown": "Confirm drive condition independently before relying on this result.",
}


def _status(row):
    return row.get("status") if row.get("status") in STATUS else "unknown"


def _display(row, key):
    value = row.get(key)
    if key == "status":
        return _status(row).title()
    if key == "roles":
        return " + ".join(role.title() for role in value) if value else "—"
    if value is None or value == "" or value == "unknown":
        return "Unknown"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if key == "checked_at":
        return value[:19].replace("T", " ")
    if key == "size":
        return f"{value / 2**30:,.1f} GiB" if value > 0 else "Unknown"
    if key == "temperature_c":
        return f"{value} °C"
    if key.endswith("_percent"):
        return f"{value}%"
    if key == "critical_warning":
        return f"0x{value:02X}"
    if isinstance(value, int):
        return f"{value:,}"
    return " ".join(str(value).splitlines())


def _ordered(rows, key, descending):
    """Sort actual values, leaving unavailable fields at the bottom in both directions."""
    def value(index):
        row = rows[index]
        if key == "status":
            return STATUS.index(_status(row))
        raw = row.get(key)
        return raw if isinstance(raw, (int, float)) else _display(row, key).casefold()

    known, missing = [], []
    for index, row in enumerate(rows):
        unavailable = key != "status" and _display(row, key) in ("Unknown", "—")
        (missing if unavailable else known).append(index)
    return sorted(known, key=value, reverse=descending) + missing


def _advisories(report):
    """Keep global issues visible without repeating the assessment for every disk."""
    from drive_review import summary_line
    per_drive = {summary_line(row) for row in report["drives"] if row.get("reasons")}
    return [line for line in report.get("warnings", ()) if line not in per_drive]


def summary(report):
    """Portable text from an already redacted report, without serials or drive history."""
    lines = ["ForensicPack • Drive Health Center", f"Checked (UTC)  {_display(report, 'checked_at')}",
             report.get("scope") or GUIDANCE]
    lines.extend(f"Warning  {note}" for note in _advisories(report))
    for row in report["drives"]:
        lines.extend(("", "  •  ".join(_display(row, k) for k in ("status", "roles", "id", "product"))))
        lines.extend(row.get("reasons", ()))
        lines.extend(row.get("changes", ()))
        if row.get("smart_note"):
            lines.append(row["smart_note"])
        for key, label in (("size", "Capacity"), ("health", "OS health"), ("smart_source", "SMART source"), *SMART):
            lines.append(f"{label}    {_display(row, key)}")
    if not report["drives"]:
        lines.append("No drive data available.")
    return "\n".join(lines)


def _scroll(bar):
    """Keep native scrollbars available only while content overflows."""
    def update(first, last):
        bar.set(first, last)
        if float(first) <= 0 and float(last) >= 1:
            bar.grid_remove()
        else:
            bar.grid()
    return update


def _table(parent, columns):
    """A native, keyboard-navigable table with scrolling at larger system font sizes."""
    frame = ttk.Frame(parent)
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], selectmode="browse", show="headings", height=3)
    for key, label, width in columns:
        tree.column(key, width=width, minwidth=width, anchor="w")
        tree.heading(key, text=label, anchor="w")
    vertical = ttk.Scrollbar(frame, command=tree.yview)
    horizontal = ttk.Scrollbar(frame, command=tree.xview, orient="horizontal")
    tree.configure(xscrollcommand=_scroll(horizontal), yscrollcommand=_scroll(vertical))
    tree.grid(row=0, column=0, sticky="nsew")
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")
    return tree


def _meter(parent, color):
    """A proportional rail supplements the exact count and textual severity."""
    box = tk.Frame(parent, bg=theme.BG2, padx=14, pady=10)
    label = tk.Label(box, bg=theme.BG2, fg=color, font=(FACE, 13, "bold"), anchor="w", padx=0, pady=0)
    label.pack(fill="x")
    track = tk.Frame(box, height=4, bg=theme.BORDER)
    track.pack(fill="x", pady=(9, 0))
    fill = tk.Frame(track, bg=color)
    return label, fill


def open_drive_health(parent, *, packaging=False):
    root = parent._root()
    center = getattr(root, "_drive_center", None)
    if center is None or not center.winfo_exists():
        center = root._drive_center = DriveHealthCenter(parent)
    center.deiconify()
    center.lift()
    center.refresh(packaging)
    return center


def _probe(paths, response):
    """Keep Tk references out of the worker, even if the window closes during a query."""
    try:
        import drive_review
        report = drive_review.preflight(*paths) if paths else drive_review.snapshot()
        response.put((report, None))
    except Exception as exc:
        response.put((None, f"Drive check unavailable. {exc}"))


def packaging_review(config, response):
    """Preview the selected volumes off the UI thread. The engine always checks again."""
    import drive_review
    import engine

    try:
        items, _ = engine.classify_source_items(config.source_dir, config)
        if config.selected_item_names is not None:
            selected = set(config.selected_item_names)
            items = [item for item in items if item.name in selected]
        if not items:
            raise ValueError("No eligible source items found.")
        sources = drive_review.source_volumes(items, config.source_dir, config.selected_item_names is not None)
        review = drive_review.preflight(sources, config.output_dir)
        lines = [drive_review.summary_line(row) for row in review["drives"]]
        lines.extend(_advisories(review))
        lines.append(GUIDANCE)
        try:
            drive_review.enforce(review, config.drive_health_policy, config.delete_source)
        except drive_review.DriveHealthStop:
            lines.insert(0, "Review the affected drive and preserve the source.")
            response.put((True, True, "\n".join(lines)))
        else:
            response.put((False, bool(review["warnings"]), "\n".join(lines)))
    except Exception as exc:
        response.put((True, True, f"Cannot complete the drive check. {exc}"))


class DriveHealthCenter(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("ForensicPack • Drive Health Center")
        self.geometry(f"{min(1130, self.winfo_screenwidth()-30)}x{min(764, self.winfo_screenheight()-80)}")
        self.minsize(820, 540)
        self.bind("<Escape>", lambda _: self.destroy())
        self.report = None
        self.pending = None
        self.paths = None
        self.order = ("status", False)
        root = self._root()
        self.fields = [getattr(root, name) for name in ("_src_var", "_dst_var") if hasattr(root, name)]
        self.traces = [(var, var.trace_add("write", self._changed)) for var in self.fields]
        self.bind("<Destroy>", self._destroyed, add="+")

        body = ttk.Frame(self, padding=(16, 14))
        body.pack(fill="both", expand=True)
        header = ttk.Frame(body)
        header.pack(fill="x")
        ttk.Label(header, text="Drive Health Center", style="Title.TLabel").pack(side="left")
        tk.Label(header, text="READ ONLY", font=(FACE, 9, "bold"), fg=theme.ACCENT,
                 bg=theme.get_color("TINT"), padx=9, pady=4).pack(side="left", padx=12)
        self.check = ttk.Button(header, text="Check packaging paths", style="Accent.TButton",
                                command=lambda: self.refresh(True))
        self.check.pack(side="right")
        self.scan = ttk.Button(header, text="Refresh all drives", command=self.refresh)
        self.scan.pack(side="right", padx=8)
        ttk.Label(body, text=GUIDANCE, style="Muted.TLabel").pack(anchor="w", pady=(3, 12))
        cards = ttk.Frame(body)
        cards.pack(fill="x")
        self.cards = {}
        self.meters = {}
        for rank, (name, color) in enumerate(zip(STATUS, (theme.RED, theme.YELLOW, theme.FG2, theme.GREEN))):
            cards.columnconfigure(rank, weight=1, uniform="count")
            self.cards[name], self.meters[name] = _meter(cards, color)
            self.cards[name].master.grid(column=rank, row=0, sticky="ew", padx=(10 if rank else 0, 0))
        self.note = tk.StringVar(self)
        ttk.Label(body, textvariable=self.note, style="Heading.TLabel", anchor="w",
                  width=1).pack(fill="x", pady=(11, 6))

        footer = ttk.Frame(body)
        footer.pack(side="bottom", fill="x", pady=(10, 0))
        self.feedback = tk.StringVar(self)
        ttk.Label(footer, textvariable=self.feedback, style="Muted.TLabel",
                  width=1).pack(side="left", fill="x", expand=True)
        ttk.Button(footer, text="Close", command=self.destroy).pack(side="right")
        self.copy_json = ttk.Button(footer, text="Copy JSON", command=lambda: self.copy_report(True))
        self.copy_json.pack(side="right", padx=6)
        self.copy_text = ttk.Button(footer, text="Copy summary", command=self.copy_report)
        self.copy_text.pack(side="right")

        sections = self.sections = ttk.Panedwindow(body, orient="vertical")
        sections.pack(fill="both", expand=True)
        self.tree = _table(sections, INVENTORY)
        self.tree.configure(height=2, show="tree headings", displaycolumns=[key for key, *_ in INVENTORY[1:]])
        self.tree.column("#0", width=INVENTORY[0][2], minwidth=INVENTORY[0][2], stretch=False)
        self.tree.heading("#0", anchor="w", text="Status", command=lambda: self.sort("status"))
        sections.add(self.tree.master, weight=0)
        for key, _, _ in INVENTORY[1:]:
            self.tree.heading(key, command=lambda k=key: self.sort(k))
        self._symbols()
        self.tree.bind("<<ThemeChanged>>", self._symbols)
        self.tree.bind("<<TreeviewSelect>>", self._select)
        detail = ttk.Frame(sections, padding=(0, 6, 0, 0))
        sections.add(detail, weight=1)
        detail.columnconfigure(0, weight=4, uniform="detail")
        detail.columnconfigure(1, weight=6, uniform="detail")
        detail.rowconfigure(1, weight=1)
        ttk.Label(detail, text="Drive assessment", style="Heading.TLabel").grid(row=0, column=0, sticky="w", pady=8)
        left = ttk.Frame(detail)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        self.details = tk.Text(left, bg=theme.BG2, fg=theme.FG, wrap="word", height=3, width=1, relief="flat",
                               padx=16, pady=12, spacing3=4, font=BODY, state="disabled", highlightthickness=0)
        self.details.tag_configure("heading", font=STRONG, foreground=theme.WHITE, spacing1=10)
        self.details.tag_configure("drive", font=(FACE, 13, "bold"), foreground=theme.WHITE)
        self.details.tag_configure("step", font=STRONG, spacing1=3)
        for name, card in self.cards.items():
            self.details.tag_configure("status_" + name, font=(FACE, 13, "bold"), foreground=card.cget("fg"))
        self.details.tag_configure("warning", foreground=theme.YELLOW)
        self.details.tag_configure("muted", foreground=theme.FG2, font=SMALL)
        scroll = ttk.Scrollbar(left, command=self.details.yview)
        self.details.configure(yscrollcommand=_scroll(scroll))
        scroll.grid(row=0, column=1, sticky="ns")
        self.details.grid(row=0, column=0, sticky="nsew")

        tabs = ttk.Notebook(detail)
        tabs.grid(row=0, column=1, rowspan=2, sticky="nsew")
        self.smart = _table(tabs, (("metric", "Indicator", 225), ("value", "Reading", 184)))
        self.device = _table(tabs, (("field", "Property", 174), ("value", "Reading", 242)))
        self.history = _table(tabs, HISTORY)
        for table, title in ((self.smart, "SMART & wear"), (self.device, "Device"), (self.history, "History")):
            table.tag_configure("missing", foreground=theme.FG2)
            tabs.add(table.master, text=title)
        self.auto_size = True
        sections.bind("<B1-Motion>", lambda _: setattr(self, "auto_size", False))
        sections.bind("<Configure>", self._fit_inventory)
        self.tree.bind("<Configure>", self._fit_inventory)
        self._reset()

    def _fit_inventory(self, *_):
        """Keep two paths compact, and show more disks on taller inventory views."""
        if not self.auto_size or not self.report:
            return
        extra = min(4, max(0, len(self.report["drives"]) - 2))
        row_height = max(1, self.winfo_pixels(ttk.Style(self).lookup("Treeview", "rowheight") or 24))
        base = self.tree.master.winfo_reqheight()
        room = max(0, self.sections.winfo_height() - base - 240)
        height = base + row_height * min(extra, room // row_height)
        if self.sections.sashpos(0) != height:
            self.sections.sashpos(0, height)

    def _symbols(self, *_):
        if getattr(self, "_symbol_theme", None) == theme.current_theme_name:
            return
        self._symbol_theme = theme.current_theme_name
        self.symbols = {}
        for name, icon, color in zip(STATUS, ("failed", "review", "help", "check"),
                                     (theme.RED, theme.YELLOW, theme.FG2, theme.GREEN)):
            self.symbols[name] = glyph(self.tree, icon, color, 18)
            self.tree.tag_configure(name, image=self.symbols[name])

    def _destroyed(self, event):
        if event.widget is self:
            if self.pending:
                self.after_cancel(self.pending)
            for var, trace in self.traces:
                var.trace_remove("write", trace)
            self._root()._drive_center = None

    def _reset(self):
        self.report = None
        self.tree.delete(*self.tree.get_children())
        self._select()
        for name, card in self.cards.items():
            card.configure(text=f"—   {name.title()}")
            self.meters[name].place_forget()
        self.copy_text.configure(state="disabled")
        self.copy_json.configure(state="disabled")
        self.feedback.set("")

    def _changed(self, *_):
        if self.paths:
            self.paths = None
            self._reset()
            self.note.set("Packaging folders changed. Check the paths again.")

    def refresh(self, packaging=False):
        if self.pending:
            return
        self._reset()
        self.paths = None
        if packaging:
            values = [var.get().strip() for var in self.fields]
            if len(values) != 2 or not all(values):
                self.note.set("Set both folders in Packaging to check their drives, or refresh all drives.")
                return
            self.paths = tuple(Path(path) for path in values)
        self.note.set("Reading source and destination health…" if self.paths else "Reading local drive health…")
        self.check.configure(state="disabled")
        self.scan.configure(state="disabled")
        response = queue.Queue()
        threading.Thread(target=_probe, args=(self.paths, response), daemon=True).start()
        self.pending = self.after(75, self._poll, self.paths, response)

    def _poll(self, paths, response):
        try:
            report, error = response.get_nowait()
        except queue.Empty:
            self.pending = self.after(75, self._poll, paths, response)
            return
        self.pending = None
        self.check.configure(state="normal")
        self.scan.configure(state="normal")
        if paths != self.paths:
            return
        if error:
            self.note.set(error)
            return
        self.report = report
        self._fit_inventory()
        counts = Counter(_status(row) for row in report["drives"])
        for name, card in self.cards.items():
            card.configure(text=f"{counts[name]:,}   {name.title()}")
            if counts[name]:
                self.meters[name].place(relwidth=counts[name] / len(report["drives"]), relheight=1)
        mode = "Packaging paths" if paths else "Local inventory"
        count = len(report.get("warnings", ()))
        info = f"   •   {count} alert{'s' if count != 1 else ''}" if count else ""
        if not report["drives"]:
            info += "   •   No drive data available"
        self.note.set(f"{mode}   •   {_display(report, 'checked_at')} UTC{info}")
        self.feedback.set("Clipboard reports omit serial numbers.")
        self.copy_text.configure(state="normal")
        self.copy_json.configure(state="normal")
        for index, row in enumerate(report["drives"]):
            self.tree.insert("", "end", iid=str(index), text="  " + _display(row, "status"), tags=(_status(row),),
                             values=[_display(row, key) for key, _, _ in INVENTORY])
        self.sort(*self.order)
        if self.tree.get_children():
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            self.tree.focus(first)
            self.tree.see(first)
        self._select()

    def sort(self, key, descending=None):
        if not self.report:
            return
        if descending is None:
            descending = key == self.order[0] and not self.order[1]
        self.order = key, descending
        for column, label, _ in INVENTORY:
            arrow = (" ▼" if descending else " ▲") if column == key else ""
            self.tree.heading("#0" if column == "status" else column, text=label + arrow)
        for position, index in enumerate(_ordered(self.report["drives"], *self.order)):
            self.tree.move(str(index), "", position)
        if self.tree.selection():
            self.tree.see(self.tree.selection()[0])

    def _select(self, *_):
        text = self.details
        text.configure(state="normal")
        text.delete("1.0", "end")
        for table in (self.smart, self.device, self.history):
            table.delete(*table.get_children())
        selection = self.tree.selection()
        if selection and self.report:
            row = self.report["drives"][int(selection[0])]
            status = _status(row)
            text.insert("end", _display(row, "status"), "status_" + status)
            text.insert("end", f"   ·   {_display(row, 'id')}\n", "drive")
            if status in NEXT_STEP:
                text.insert("end", NEXT_STEP[status] + "\n", "step")
            for line in row.get("reasons", ()):
                text.insert("end", "•   " + line + "\n")
            if row.get("smart_note") and not any(row["smart_note"] in reason for reason in row.get("reasons", ())):
                text.insert("end", row["smart_note"] + "\n", "muted")
            for table, fields in ((self.smart, SMART), (self.device, DEVICE)):
                readings = [(label, _display(row, key)) for key, label in fields]
                if table is self.smart:
                    readings.sort(key=lambda item: item[1] == "Unknown")
                for label, value in readings:
                    table.insert("", "end", values=(label, value), tags=("missing",) if value == "Unknown" else ())
            for sample in reversed(row.get("history", ())):
                self.history.insert("", "end", values=[_display(sample, key) for key, _, _ in HISTORY])
            if not row.get("history"):
                self.history.insert("", "end", values=("No prior readings",))
            if row.get("changes"):
                text.insert("end", "Changes since last check\n", "heading")
                for change in row["changes"]:
                    text.insert("end", change + "\n")
        if self.report:
            for warning in _advisories(self.report):
                text.insert("end", warning + "\n", "warning")
            if self.paths:
                text.insert("end", "Packaging paths\n", "heading")
                for label, path in zip(("Source", "Destination"), self.paths):
                    text.insert("end", f"{label}   ", "muted")
                    text.insert("end", f"{path}\n")
                text.insert("end", "Folder preview only. Packaging checks source volumes again.\n", "muted")
            text.insert("end", "Check limitations\n", "heading")
            if selection and not row.get("history") and row.get("history_note"):
                text.insert("end", row["history_note"] + "\n", "muted")
            text.insert("end", self.report.get("scope") or GUIDANCE, "muted")
        text.yview_moveto(0)
        text.configure(state="disabled")

    def copy_report(self, as_json=False):
        if not self.report:
            return
        from drive_review import export_report
        report = export_report(self.report)
        data = json.dumps(report, ensure_ascii=False, indent=2) if as_json else summary(report)
        try:
            self.clipboard_clear()
            self.clipboard_append(data)
            self.feedback.set("Copied JSON." if as_json else "Copied summary.")
        except tk.TclError:
            self.feedback.set("Clipboard unavailable.")
