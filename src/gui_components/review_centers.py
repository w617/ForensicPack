"""Examiner controls for read-only preflight, explicit exports and exception review."""
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox, simpledialog
from uuid import uuid4

from gui_components import design
from gui_components.icons import glyph
from gui_components.themes import theme

PAGE = 100


def _display(value):
    # Make control characters, embedded newlines and invalid path bytes visible in Tk.
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def _size(count):
    if count is None:
        return "Unknown"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if count < 1024 or unit == "PiB":
            return f"{count:,} B" if unit == "B" else f"{count:,.1f} {unit}"
        count /= 1024


def failure_detail(phase, error, path=""):
    """Show the original error even when local history is unavailable."""
    detail = "\n".join(_display(line) for line in str(error).splitlines()) or type(error).__name__
    if not getattr(error, "_fp_recorded", False) and phase != "Search exceptions":
        try:
            import exception_log
            cancelled = isinstance(error, InterruptedError)
            logged = exception_log.record(phase, error, path=path, severity="info" if cancelled else "error",
                                          state="cancelled" if cancelled else "failed")
        except Exception:
            # A fault in the history service cannot turn a failed job into a success.
            logged = False
        if not logged:
            detail += "\nException history unavailable."
    return detail


def _perform(replies, phase, fn, kwargs, protected):
    """Worker operates on plain data. Tk's main thread handles all dialog state."""
    try:
        # Unsaved form selections may not be in the run history yet.
        if protected:
            target = kwargs.get("destination") or kwargs.get("path") or kwargs["output"]
            location = Path(target).resolve()
            if any(location.is_relative_to(Path(source).resolve()) for source in protected):
                raise ValueError("Choose a destination outside the selected evidence.")
        result = fn(**kwargs)
    except Exception as exc:
        detail = failure_detail(phase, exc, kwargs.get("source", kwargs.get("path", "")))
        replies.put((False, detail))
    else:
        replies.put((True, result))


def _enable(widget, available):
    widget.state(["!disabled"] if available else ["disabled"])


def _new_folder(owner, label):
    base = filedialog.askdirectory(parent=owner, title=f"Parent folder for {label}", mustexist=True)
    if base:
        return Path(base) / f"ForensicPack-{label}-{uuid4().hex[:12]}"


class _Review(tk.Toplevel):
    def __init__(self, app, title):
        super().__init__(app)
        self.title(f"ForensicPack — {title}")
        self.transient(app)
        self.geometry(f"{min(1050, self.winfo_screenwidth()-40)}x{min(700, self.winfo_screenheight()-85)}")
        self.minsize(850, 540)
        self.app = app
        self.worker = None
        self.cancel = None
        self._after = None
        self.rows, self.offset = [], 0
        self.inputs = []
        self.body = ttk.Frame(self, padding=(20, 16))
        self.body.pack(fill="both", expand=True)
        self.top = ttk.Frame(self.body)
        self.top.pack(fill="x", pady=(0, 12))
        ttk.Label(self.top, text=title, style="Title.TLabel").pack(side="left")
        self.foot = ttk.Frame(self.body)
        self.foot.pack(side="bottom", fill="x", pady=(12, 0))
        self.dismiss = ttk.Button(self.foot, text="Close", command=self.close, width=8)
        self.dismiss.pack(side="right", padx=(8, 0))
        self.status = ttk.Label(self.foot, style="Muted.TLabel", anchor="w", width=1)
        self.status.pack(side="left", expand=True, fill="x")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda _: self.close())
        self.bind("<Destroy>", self._destroyed)
        self.grab_set()

    def _list(self, fields):
        self.pagebar = ttk.Frame(self.body)
        self.pagebar.pack(side="bottom", fill="x", pady=(8, 0))
        self.count = ttk.Label(self.pagebar, style="Muted.TLabel")
        self.count.pack(side="left")
        self.next = ttk.Button(self.pagebar, text="Next", width=7, command=lambda: self.page(1))
        self.prev = ttk.Button(self.pagebar, text="Prev", width=7, command=lambda: self.page(-1))
        for widget in (self.next, self.prev):
            widget.state(["disabled"])
        panes = ttk.Panedwindow(self.body, orient="vertical")
        panes.pack(fill="both", expand=True)
        table, inspect = ttk.Frame(panes), ttk.Frame(panes)
        for frame, weight in ((table, 3), (inspect, 1)):
            frame.columnconfigure(0, weight=1)
            frame.rowconfigure(0, weight=1)
            panes.add(frame, weight=weight)
        self.tree = ttk.Treeview(table, show="headings", selectmode="browse", height=4, style="Runs.Treeview")
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.columns(fields)
        design.scrollbars(self.tree, horizontal=True)
        self.tree.bind("<<TreeviewSelect>>", self.inspect)
        self.icons = {}
        for key, name, color in (("critical", "Exceptions", theme.RED), ("error", "failed", theme.RED),
                                 ("warning", "review", theme.YELLOW), ("info", "unchecked", theme.FG2)):
            self.icons[key] = glyph(self.tree, name, color, 18)
            self.tree.tag_configure(key, image=self.icons[key])
        self.empty = ttk.Label(table, style="Empty.TLabel")
        self.detail = tk.Text(inspect, width=1, height=5, bg=theme.BG2, fg=theme.FG, wrap="word",
                              padx=12, pady=8, spacing1=3, relief="flat", highlightthickness=0,
                              font=design.BODY, state="disabled",
                              tabs=(self.tk.call("font", "measure", design.SMALL, "Bytes processed      "),))
        self.detail.grid(row=0, column=0, sticky="nsew")
        self.detail.tag_configure("label", foreground=theme.FG2, font=design.SMALL)
        self.detail.tag_configure("action", foreground=theme.ACCENT, font=design.STRONG)
        design.scrollbars(self.detail)

    def columns(self, fields):
        self.with_severity = fields[0][0] == "Severity"
        if self.with_severity:
            fields = fields[1:]
            self.tree.heading("#0", text="Severity", anchor="w")
            self.tree.column("#0", width=122, minwidth=104, stretch=False)
        self.tree.configure(columns=[key for key, _ in fields],
                            show="tree headings" if self.with_severity else "headings")
        for key, width in fields:
            self.tree.heading(key, text=key, anchor="w")
            self.tree.column(key, width=width, anchor="w", minwidth=min(width, 105))

    def populate(self, rows, total, empty):
        self.rows = rows
        self.tree.delete(*self.tree.get_children())
        self.empty.place_forget()
        for i, row in enumerate(rows):
            severity = row.get("severity", "")
            self.tree.insert("", "end", iid=str(i), tags=(severity,), text="  " + severity.capitalize(),
                             values=tuple(_display(x) for x in self.values(row)))
        if rows:
            self.tree.selection_set("0")
            self.tree.focus("0")
            self.tree.see("0")
        else:
            self.empty.configure(text=empty)
            self.empty.place(relx=.5, rely=.5, anchor="center", y=14)
        for button in (self.next, self.prev):
            if total > PAGE:
                button.pack(side="right", padx=(6, 0))
            else:
                button.pack_forget()
        label = f"{total:,} result" + ("s" if total != 1 else "")
        if total > PAGE:
            label = f"{self.offset+1:,}–{self.offset+len(rows):,} of {total:,}"
        self.count.configure(text=label if rows else "")
        self.total = total
        self.inspect()

    def selected(self):
        selected = self.tree.selection()
        if selected:
            return self.rows[int(selected[0])]

    def inspect(self, *_):
        row = self.selected()
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if row:
            for label, value in self.fields(row):
                if value is None or value == "":
                    continue
                self.detail.insert("end", label + "\t", "label")
                self.detail.insert("end", _display(value) + "\n", "action" if label == "Action" else ())
        self.detail.configure(state="disabled")
        self.update_buttons()

    def update_buttons(self):
        for widget in self.inputs:
            _enable(widget, not self.worker)
        _enable(self.prev, not self.worker and self.offset > 0)
        _enable(self.next, not self.worker and self.offset + len(self.rows) < self.total)

    def _start(self, phase, fn, callback, *, cancellable=False, writes=False, **kwargs):
        if self.worker:
            return
        self.phase, self.callback = phase, callback
        self.replies = queue.SimpleQueue()
        self.latest = []
        if cancellable:
            self.cancel = threading.Event()
            self.dismiss.configure(text="Cancel")
            # Coalesce progress to one pending update even for large trees.
            pending = self.latest
            def progress(*args):
                pending[:] = [args]
            kwargs.update(cancel=self.cancel, progress=progress)
        self.status.configure(text=phase + "…", foreground=theme.FG2)
        protected = set()
        if writes:
            protected.add(self.app._src_var.get())
            if hasattr(self, "source"):
                protected.add(self.source.get())
            protected.discard("")
        self.worker = threading.Thread(target=_perform, args=(self.replies, phase, fn, kwargs, protected),
                                       name="ForensicPack " + phase)
        self.update_buttons()
        try:
            self.worker.start()
        except RuntimeError as exc:
            self.replies.put((False, str(exc)))
        self._after = self.after(65, self._poll)

    def _poll(self):
        self._after = None
        try:
            ok, result = self.replies.get_nowait()
        except queue.Empty:
            if self.latest and self.cancel and not self.cancel.is_set():
                args = self.latest[-1]
                if len(args) == 2:
                    text = f"{args[0]:,} files   ·   {_size(args[1])}"
                else:
                    phase, done, total = args
                    text = f"{phase}   {done/total:.0%}" if total else phase
                self.status.configure(text=text)
            self._after = self.after(85, self._poll)
            return
        self.worker = self.cancel = None
        self.dismiss.configure(text="Close", state="normal")
        self.update_buttons()
        if ok:
            self.status.configure(text="")
            self.callback(result)
        else:
            self.status.configure(text="Action stopped", foreground=theme.YELLOW)
            if self.phase == "Search exceptions":
                self.populate([], 0, "Exception history unavailable")
            messagebox.showwarning(self.title(), result, parent=self)

    def _destroyed(self, event):
        if event.widget is self:
            if self._after:
                self.after_cancel(self._after)
            if self.cancel:
                self.cancel.set()

    def close(self):
        if not self.worker:
            self.destroy()
        elif self.cancel:
            self.cancel.set()
            self.dismiss.state(["disabled"])
            self.status.configure(text="Cancelling…")
        else:
            self.status.configure(text="Wait for the current action to finish.")


class Exceptions(_Review):
    def __init__(self, app):
        super().__init__(app, "Error and Exception Center")
        self.export_button = ttk.Button(self.top, text="Export…", command=self.export)
        self.export_button.pack(side="right")
        bar = ttk.Frame(self.body)
        bar.pack(fill="x", pady=(0, 12))
        self.query = tk.StringVar(self)
        self.severity = tk.StringVar(self, "All")
        self.status_filter = tk.StringVar(self, "All")
        ttk.Label(bar, text="Search").pack(side="left")
        entry = ttk.Entry(bar, width=14, textvariable=self.query)
        entry.pack(side="left", fill="x", expand=True, padx=(7, 12), ipady=3)
        self.inputs.append(entry)
        for label, var, choices in (
                ("Severity", self.severity, ("All", "Critical", "Error", "Warning", "Info")),
                ("Status", self.status_filter, ("All", "Open", "Acknowledged", "Pending"))):
            ttk.Label(bar, text=label).pack(side="left")
            combo = ttk.Combobox(bar, textvariable=var, values=choices, state="readonly", width=max(map(len, choices)))
            combo.pack(side="left", padx=(6, 10), ipady=3)
            combo.bind("<<ComboboxSelected>>", lambda _: self.page(0))
            self.inputs.append(combo)
        self.refresh = ttk.Button(bar, text="Refresh", command=lambda: self.page(0))
        self.refresh.pack(side="right")
        self.inputs.append(self.refresh)
        entry.bind("<Return>", lambda _: self.page(0))
        self.bind("<Command-f>" if self.tk.call("tk", "windowingsystem") == "aqua" else "<Control-f>",
                  lambda _: entry.focus_set())
        self.ack = ttk.Button(self.foot, text="Acknowledge", command=self.acknowledge)
        self.ack.pack(side="right")
        self.retry = ttk.Button(self.foot, text="Retry file…", command=self.retry_file, style="Accent.TButton")
        self.retry.pack(side="right", padx=(0, 8))
        self.filters = None
        self._list([("Severity", 122), ("UTC", 162), ("Phase", 115), ("Status", 116), ("Path", 285)])
        self.query.trace_add("write", self._edited)
        self.page(0)

    def _edited(self, *_):
        self.update_buttons()
        if self.filters != self._filters():
            self.status.configure(text="Press Enter to search.", foreground=theme.FG2)

    def _filters(self):
        return dict(query=self.query.get().strip(), severity=self.severity.get().lower(), status=self.status_filter.get().lower())

    def page(self, delta):
        import exception_log
        if self.worker:
            return
        self.filters = self._filters()
        self.offset = max(0, self.offset + PAGE * delta) if delta else 0
        self.populate([], 0, "Loading exceptions…")
        self._start("Search exceptions", exception_log.search, self._loaded, limit=PAGE, offset=self.offset, **self.filters)

    def _loaded(self, result):
        rows, total = result
        if not rows and self.offset:
            self.page(0)
        else:
            self.populate(rows, total, "No matching exceptions" if any(v not in ("", "all") for v in self.filters.values())
                          else "No recorded exceptions")

    def values(self, row):
        return (row["utc"][:19].replace("T", " "), row["phase"],
                "Acknowledged" if row["acknowledged_utc"] else row["state"].capitalize(), row["path"])

    def fields(self, row):
        return (("Action", row["action"]), ("Details", row["detail"]), ("Path", row["path"]),
                ("Code", row["code"]), ("OS code", row["os_code"]), ("Type", row["error_type"]),
                ("State", row["state"]), ("Bytes processed", row["bytes_done"]), ("Run", row["run_id"]),
                ("Transfer", row["transfer_id"]), ("Recorded", row["utc"]),
                ("Acknowledged", row["acknowledged_utc"]), ("Event", row["id"]))

    def update_buttons(self):
        super().update_buttons()
        clean = self.filters == self._filters() and not self.worker
        if not clean:
            self.prev.state(["disabled"])
            self.next.state(["disabled"])
        row = self.selected() if clean else None
        _enable(self.ack, row and not row["acknowledged_utc"] and row["state"] != "pending")
        _enable(self.retry, row and row["retryable"] and row["state"] != "pending")
        _enable(self.export_button, clean and self.total)

    def acknowledge(self):
        import exception_log
        row = self.selected()
        if row and messagebox.askyesno("Acknowledge exception", f"{row['phase']}   ·   {row['code']}\n"
                                      f"{_display(row['path'])}\n\nMark this event reviewed? The record is retained.",
                                      parent=self, default="no"):
            self._start("Acknowledge", exception_log.acknowledge, lambda _: self.page(0), event_id=row["id"])

    def export(self):
        import exception_log
        selected = filedialog.asksaveasfilename(parent=self, title="Export all matching exceptions",
                                                initialfile="ForensicPack-exceptions.json", defaultextension=".json",
                                                filetypes=[("JSON", "*.json"), ("CSV", "*.csv")])
        if selected:
            self._start("Export exceptions", exception_log.export,
                        lambda n: self.status.configure(text=f"Exported {n:,} events", foreground=theme.GREEN),
                        path=Path(selected), writes=True, **self.filters)

    def retry_file(self):
        from safe_retry import retry_file
        row = self.selected()
        if not row or not row["retryable"]:
            return
        dest = _new_folder(self, "retry")
        if dest and messagebox.askyesno("Retry file", f"Create a separate package?\n\n{_display(row['path'])}\n"
                    f"→ {_display(dest)}\n\nThe original run and evidence stay unchanged.", parent=self, default="no"):
            def finished(run_id):
                messagebox.showinfo("New package", f"Run {run_id}\n{_display(dest)}", parent=self)
                self.page(0)
            self._start("Retry file", retry_file, finished, event_id=row["id"], destination=dest, writes=True)


class Filesystems(_Review):
    TABLES = {
        "Findings": [("Severity", 92), ("Check", 205), ("Path", 450)],
        "Short names": [("Status", 108), ("Short name", 135), ("Long name", 202), ("Path", 300)],
        "Name mapping": [("Original path", 370), ("Proposed path", 370)],
    }

    def __init__(self, app):
        super().__init__(app, "Filesystem Compatibility Center")
        self.scan = ttk.Button(self.top, text="Scan", style="Accent.TButton", command=self.scan_now)
        self.scan.pack(side="right")
        self.source, self.destination = tk.StringVar(self), tk.StringVar(self)
        self.report = None
        self.all_rows = []
        self.tab = "Findings"
        locations = ttk.Frame(self.body)
        locations.pack(fill="x")
        locations.columnconfigure(1, weight=1)
        self.volumes = []
        for i, (label, field, initial) in enumerate((("Source", self.source, app._src_var.get()),
                                                      ("Destination", self.destination, app._dst_var.get()))):
            field.set(initial)
            field.trace_add("write", self.reset)
            ttk.Label(locations, text=label).grid(row=i, column=0, sticky="w", padx=(0, 12), pady=3)
            path = ttk.Entry(locations, textvariable=field)
            path.grid(row=i, column=1, sticky="ew", ipady=3, pady=3)
            self.inputs.append(path)
            vol = ttk.Label(locations, style="Muted.TLabel", width=13, anchor="center")
            vol.grid(row=i, column=2)
            self.volumes.append(vol)
            choose = ttk.Button(locations, text="Folder…", width=8, command=lambda v=field: self.pick(v))
            choose.grid(row=i, column=3, sticky="ew", pady=3)
            self.inputs.append(choose)
        filepick = ttk.Button(locations, text="File…", command=lambda: self.pick(self.source, True), width=6)
        filepick.grid(row=0, column=4, padx=(6, 0))
        self.inputs.append(filepick)
        tabbar = ttk.Frame(self.body)
        tabbar.pack(fill="x", pady=(10, 8))
        self.tabs = {}
        for key in self.TABLES:
            tab = ttk.Button(tabbar, text=key, style="Filter.TButton", command=lambda t=key: self.select_tab(t))
            tab.pack(side="left", padx=(0, 8))
            self.tabs[key] = tab
        self.summary = ttk.Label(tabbar, anchor="e", style="Muted.TLabel", width=1)
        self.summary.pack(side="right", fill="x", expand=True)
        self.tools = ttk.Menubutton(self.foot, text="Preservation")
        self.tools.pack(side="right")
        self.menu = tk.Menu(self.tools, tearoff=False)
        self.tools.configure(menu=self.menu)
        self.menu.add_command(label="Capture metadata…", command=self.capture)
        self.menu.add_command(label="Verify metadata…", command=lambda: self.verify(metadata=True))
        self.menu.add_separator()
        self.menu.add_command(label="Verify mapped ZIP…", command=self.verify)
        self.menu.add_command(label="Restore original names…", command=lambda: self.verify(restore=True))
        self.export = ttk.Button(self.foot, text="Export report…", command=self.save)
        self.export.pack(side="right", padx=(0, 7))
        self.mapping = ttk.Button(self.foot, text="Mapped ZIP…", command=self.mapped)
        self._list(self.TABLES[self.tab])
        self.reset()

    def pick(self, var, file=False):
        path = (filedialog.askopenfilename(parent=self, title="Choose source file") if file else
                filedialog.askdirectory(parent=self, title="Choose folder", mustexist=True))
        if path:
            var.set(path)

    def reset(self, *_):
        self.report = None
        for vol in self.volumes:
            vol.configure(text="")
        self.summary.configure(text="")
        self.status.configure(text="Read-only scan", foreground=theme.FG2)
        self.select_tab("Findings")

    def scan_now(self):
        import fs_compat
        self.reset()
        self._start("Scanning", fs_compat.scan, self._result, source=Path(self.source.get()),
                    destination=Path(self.destination.get()), cancellable=True)

    def _result(self, report):
        self.report = report
        src, dst = report["source"], report["destination"]
        for vol, row in zip(self.volumes, (src, dst)):
            vol.configure(text=row["filesystem"] or "Unknown")
        self.select_tab("Findings")
        findings = report["findings"]
        errors = sum(item["severity"] == "error" for item in findings)
        warnings = sum(item["severity"] == "warning" for item in findings)
        self.summary.configure(text=f"{report['files']:,} files   ·   {_size(report['bytes'])}   ·   "
                                    f"{errors:,} errors   ·   {warnings:,} warnings")
        state = "Incomplete scan" if not report["complete"] else (
            "Review conflicts" if errors else "Review warnings" if warnings else "Scan complete")
        self.status.configure(text=state, foreground=theme.RED if errors or not report["complete"] else
                              theme.YELLOW if warnings else theme.GREEN)

    def select_tab(self, tab):
        self.tab = tab
        for key, button in self.tabs.items():
            button.configure(style="Current.Filter.TButton" if tab == key else "Filter.TButton")
        self.columns(self.TABLES[tab])
        self.export.configure(text="Export mapping…" if tab == "Name mapping" else "Export report…")
        if tab == "Name mapping":
            self.mapping.pack(side="right", padx=(0, 7))
        else:
            self.mapping.pack_forget()
        self.all_rows = []
        if self.report:
            if tab == "Findings":
                order = {"error": 0, "warning": 1}
                self.all_rows = sorted(self.report["findings"], key=lambda row: order.get(row["severity"], 2))
            elif tab == "Short names":
                self.all_rows = self.report["aliases"]
            else:
                mapping = self.report["proposed_mapping"]
                self.all_rows = sorted(mapping.items(), key=lambda pair: pair[0] == pair[1])
        self.page(0)

    def page(self, delta):
        self.offset = max(0, self.offset + PAGE * delta) if delta else 0
        rows = self.all_rows[self.offset:self.offset+PAGE]
        if self.tab == "Name mapping":
            rows = [dict(original=a, proposed=b) for a, b in rows]
        empty = {"Findings": "No findings", "Short names": "No recorded short names",
                 "Name mapping": "No proposed name changes"}[self.tab]
        if not self.report:
            empty = "Choose source and destination, then scan."
        elif not self.report["complete"]:
            empty = "Scan incomplete. Review findings."
        self.populate(rows, len(self.all_rows), empty)

    def values(self, row):
        if self.tab == "Short names":
            return (row["status"].capitalize(), row["short_name"] or "—", row["long_name"], row["path"])
        if self.tab == "Name mapping":
            return row["original"], row["proposed"]
        return (row["code"].replace("_", " ").capitalize(), row["path"])

    def fields(self, row):
        if self.tab == "Short names":
            return (("Path", row["path"]), ("Long name", row["long_name"]), ("Short name", row["short_name"]),
                    ("Status", row["status"]), ("Details", row.get("detail")))
        if self.tab == "Name mapping":
            return (("Original", row["original"]), ("Proposed", row["proposed"]),
                    ("Action", "Review changes before exporting a mapped ZIP. Source names stay unchanged."))
        return (("Action", row["action"]), ("Details", row["detail"]), ("Path", row["path"]))

    def inspect(self, *_):
        super().inspect()
        if self.report and self.tab == "Findings":
            dst = self.report["destination"]
            self.detail.configure(state="normal")
            self.detail.insert("end", "Destination\t", "label")
            self.detail.insert("end", f"{_size(dst['free_bytes'])} free   ·   "
                               f"File limit {_size(dst['max_file_bytes'])}")
            self.detail.configure(state="disabled")

    def update_buttons(self):
        super().update_buttons()
        idle = not self.worker
        _enable(self.scan, idle and self.source.get().strip() and self.destination.get().strip())
        for tab in self.tabs.values():
            _enable(tab, idle and self.report)
        ready = self.report and idle and self.report["complete"]
        _enable(self.tools, idle)
        self.menu.entryconfigure(0, state="normal" if ready else "disabled")
        _enable(self.export, idle and self.report and (self.tab != "Name mapping" or self.report["proposed_mapping"]))
        _enable(self.mapping, ready and self.tab == "Name mapping" and self.all_rows)

    def save(self):
        import fs_compat
        mapping = self.tab == "Name mapping"
        name = "ForensicPack-mapping.json" if mapping else "ForensicPack-compatibility.json"
        dest = filedialog.asksaveasfilename(parent=self, title="Export to a new file", initialfile=name,
                                            defaultextension=".json", filetypes=[("JSON", "*.json")])
        if dest:
            self._start("Export", fs_compat.export_report, self._exported, report=self.report,
                        output=Path(dest), mapping_only=mapping, writes=True)

    def _exported(self, result):
        self.status.configure(text="Export saved", foreground=theme.GREEN)

    def capture(self):
        from metadata_bundle import capture
        dest = _new_folder(self, "metadata")
        if dest and messagebox.askyesno("Capture metadata",
                f"Save a separate metadata companion?\n\n{_display(dest)}\n\n"
                "Includes hashes and available metadata, possibly alternate streams and access controls. "
                "Primary file contents are excluded. Choose protected storage.",
                parent=self, default="no"):
            self._start("Capture metadata", capture, lambda result: self._saved("Metadata", dest, result),
                        source=Path(self.source.get()), destination=dest, cancellable=True, writes=True)

    def mapped(self):
        from portable_export import create
        if not self.report or not self.report["complete"] or self.tab != "Name mapping" or not self.all_rows:
            return
        changed = sum(a != b for a, b in self.all_rows)
        question = (f"Apply {changed:,} proposed name changes to a new ZIP?" if changed else
                    "Preserve all original names and directory entries in a new ZIP?")
        dest = _new_folder(self, "mapped")
        if dest and messagebox.askyesno("Create mapped ZIP",
                f"{question}\n\n{_display(dest)}\n\n"
                "Source files stay unchanged. Keep the name index. Preserve metadata separately.",
                parent=self, default="no"):
            self._start("Mapped ZIP", create, lambda result: self._saved("Mapped ZIP", dest, result),
                        source=Path(self.source.get()), destination=dest, mapping=self.report["proposed_mapping"],
                        preview=self.report, cancellable=True, writes=True)

    def verify(self, *, metadata=False, restore=False):
        if restore:
            from portable_export import restore as run
        elif metadata:
            from metadata_bundle import verify as run
        else:
            from portable_export import verify as run
        title = "metadata companion" if metadata else "mapped ZIP"
        directory = filedialog.askdirectory(parent=self, title=f"Choose {title} folder", mustexist=True)
        if not directory:
            return
        pin = simpledialog.askstring("Verify " + title, "Trusted SHA-256 of index.json", parent=self)
        if not pin:
            return
        options = dict(directory=Path(directory), pin=pin.strip())
        phase = "Verify " + title
        if restore:
            phase = "Restore original names"
            destination = _new_folder(self, "restored")
            if not destination or not messagebox.askyesno(phase,
                    f"Restore logical names and bytes to a new folder?\n\n{_display(destination)}\n\n"
                    "Filesystem metadata and short aliases are not restored.", parent=self, default="no"):
                return
            options["destination"] = destination

        def finished(result):
            if restore:
                message = f"Restored files to {_display(destination)}"
                if result.get("aliases_changed"):
                    message += f"\n{len(result['aliases_changed']):,} short names differ from the originals."
            elif metadata:
                message = "Metadata companion verified. Source files were not checked."
            else:
                message = "Mapped ZIP and member hashes verified."
            messagebox.showinfo(phase, message, parent=self)
            self.status.configure(text="Restored" if restore else "Verified", foreground=theme.GREEN)

        self._start(phase, run, finished, cancellable=True, writes=restore, **options)

    def _saved(self, title, dest, result):
        # A selectable receipt lets examiners keep the pin independently of the bundle.
        receipt = tk.Toplevel(self)
        receipt.title(f"{title} saved")
        receipt.transient(self)
        panel = ttk.Frame(receipt, padding=18)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="Retain the index SHA-256 separately for verification.", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(panel, text=_display(dest), wraplength=600).pack(anchor="w", pady=(6, 12))
        for label, key in (("Index SHA-256", "index_sha256"), ("Archive SHA-256", "archive_sha256")):
            if result.get(key):
                ttk.Label(panel, text=label, style="Muted.TLabel").pack(anchor="w")
                entry = ttk.Entry(panel, width=68, font=design.MONO)
                entry.insert(0, result[key])
                entry.configure(state="readonly")
                entry.pack(fill="x", pady=(3, 12))
        ttk.Button(panel, text="Close", command=receipt.destroy).pack(anchor="e")
        receipt.grab_set()
        self.wait_window(receipt)
        if self.winfo_exists():
            self.grab_set()
            self.status.configure(text=f"{title} saved", foreground=theme.GREEN)


def open_center(app, kind):
    active = getattr(app, "_review_center", None)
    if active and active.winfo_exists():
        active.lift()
        return active
    app._review_center = kind(app)
    return app._review_center
