"""Search and act on retained runs without blocking the Tk event loop."""
import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
import tkinter as tk
from gui_components.themes import theme
from gui_components.design import BODY, SMALL, STRONG, MONO, scrollbars
from tkinter import filedialog, messagebox, simpledialog, ttk

from history import HistoryStore
from models import CancellationToken
from verification_center import export_records, reverify_run
from gui_components.help_window import open_help


def open_file(path: str):
    if not path or not Path(path).is_file():
        raise ValueError("The selected record is missing or was not generated.")
    if os.name == "nt":
        os.startfile(path)
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", path])


def _record_text(panel, key_width):
    text = tk.Text(panel, bg=theme.BG2, fg=theme.FG, relief="flat", highlightthickness=0,
                   font=BODY, padx=14, pady=8, width=1, height=6, wrap="word", state="disabled",
                   spacing1=4, tabs=(panel.tk.call("font", "measure", SMALL, key_width),))
    text.grid(row=0, column=0, sticky="nsew")
    scrollbars(text)
    text.tag_configure("key", foreground=theme.FG2, font=SMALL)
    text.tag_configure("id", font=MONO)
    text.tag_configure("pass", foreground=theme.GREEN, font=STRONG)
    text.tag_configure("fail", foreground=theme.RED, font=STRONG)
    text.tag_configure("warning", foreground=theme.YELLOW, font=STRONG)
    return text


def _recheck(row):
    value = row["last_check"]
    return value.upper() if value and value.lower() in {"pass", "failed", "fail"} else value or "Not run"


def _result_tag(value):
    value = (value or "").lower()
    if value.startswith("fail"):
        return "fail"
    if value == "pass":
        return "pass"
    return "warning" if value == "warning" else ""


class HistoryWindow(tk.Toplevel):
    def __init__(self, parent, verify_temp_dir=None):
        super().__init__(parent)
        self.title("ForensicPack — Job History & Verification")
        self.configure(bg=theme.BG)
        self.geometry(f"{min(1220, self.winfo_screenwidth()-24)}x{min(740, self.winfo_screenheight()-72)}")
        self.minsize(820, 480)
        self.store = HistoryStore()
        self.verify_temp_dir = verify_temp_dir
        self.offset = 0
        self.rows = {}
        self.messages = queue.Queue()
        self.worker = None
        self.token = None
        self.closing = False
        self.query = tk.StringVar()
        self.filter = tk.StringVar(value="All")
        self.status = tk.StringVar(value="Ready")
        self._search_timer = None
        self.busy = False
        self.buttons = []
        self._header()
        self._records()
        self._inspector()
        self._footer()
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        self.bind("<F1>", lambda _: open_help(self, "Job History"))
        key = "<Command-f>" if self.tk.call("tk", "windowingsystem") == "aqua" else "<Control-f>"
        self.bind(key, self._find)
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()
        self._poll_id = self.after(100, self.poll)

    def _header(self):
        header = ttk.Frame(self)
        header.grid(row=0, sticky="ew", padx=16, pady=(14, 10))
        ttk.Label(header, text="Job history", style="Title.TLabel").pack(side="left")
        self.export_button = ttk.Button(header, text="Export records…", command=self.export)
        self.export_button.pack(side="right")
        tools = ttk.Menubutton(header, text="Tools", takefocus=True, width=-1)
        tools.pack(side="right", padx=8)
        self.tools = tk.Menu(tools, tearoff=False)
        tools.configure(menu=self.tools)
        self.tools.add_command(label="Replicate archive…", command=self.replicate)
        self.tools.add_command(label="Source recovery…", command=self.source_recovery)
        self.tools.add_separator()
        self.tools.add_command(label="Import prior runs", command=self.import_previous)
        self.tools.add_command(label="Storage benchmark…", command=self.benchmark)
        self.tools.add_command(label="Inspect file lock…", command=self.inspect_lock)

        help_button = ttk.Menubutton(header, text="Help", takefocus=True, width=-1)
        help_button.pack(side="right")
        self.help_menu = tk.Menu(help_button, tearoff=False)
        help_button.configure(menu=self.help_menu)
        for topic in ("Job History", "Reverify", "Verification Details", "Export Records",
                      "Replicate Archive", "Source Recovery", "Storage Benchmark", "File Locks"):
            self.help_menu.add_command(label=topic, accelerator="F1" if topic == "Job History" else "",
                                       command=lambda key=topic: open_help(self, key))

        search = ttk.Frame(self)
        search.grid(row=1, sticky="ew", padx=16, pady=(0, 10))
        ttk.Label(search, text="Search", style="Muted.TLabel").pack(side="left")
        refresh = ttk.Button(search, text="Refresh", style="Quiet.TButton", command=self.refresh)
        refresh.pack(side="right")
        self.entry = ttk.Entry(search, textvariable=self.query, width=10)
        self.entry.pack(side="left", fill="x", expand=True, padx=(10, 16), ipady=2)
        ttk.Label(search, text="Original run", style="Muted.TLabel").pack(side="left")
        choices = ["All", "success", "warning", "failed", "cancelled", "skipped", "running/incomplete"]
        self.combo = ttk.Combobox(search, textvariable=self.filter, values=choices, state="readonly", width=19)
        self.combo.pack(side="left", padx=(8, 6), ipady=2)
        self.query.trace_add("write", self._search_changed)
        self.combo.bind("<<ComboboxSelected>>", self._search_changed)
        self.entry.bind("<Escape>", lambda _: self.query.set(""))
        self.entry.bind("<Return>", lambda _: self.refresh())
        self.buttons.extend((tools, refresh, self.export_button))

    def _find(self, _):
        self.entry.focus_set()
        self.entry.selection_range(0, "end")
        return "break"

    def _records(self):
        frame = ttk.Frame(self)
        frame.grid(row=2, sticky="nsew", padx=16)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        columns = (("item", "Evidence item", 140), ("case", "Case ID", 83),
                   ("evidence", "Evidence ID", 98), ("started", "Started (UTC)", 164),
                   ("status", "Original run", 145), ("verify", "Member hashes", 133),
                   ("last", "Latest recheck", 123))
        self.tree = ttk.Treeview(frame, style="Runs.Treeview", columns=[key for key, _, _ in columns],
                                 show="headings", selectmode="extended", height=4)
        for key, label, width in columns:
            self.tree.heading(key, text=label, anchor="w")
            self.tree.column(key, width=width, minwidth=width, anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        scrollbars(self.tree, horizontal=True)
        # At laptop widths, keep both outcomes visible. Member hashes remain in the inspector.
        full_width = sum(width for _, _, width in columns) + 6
        compact = tuple(key for key, _, _ in columns if key != "verify")

        def fit_columns(event):
            desired = compact if event.width < full_width else ("#all",)
            if tuple(self.tree["displaycolumns"]) != desired:
                self.tree.configure(displaycolumns=desired)

        self.tree.bind("<Configure>", fit_columns)
        self.tree.tag_configure("failed", foreground=theme.RED)
        self.tree.tag_configure("warning", foreground=theme.YELLOW)
        self.tree.bind("<<TreeviewSelect>>", self.show_details)
        self.tree.bind("<Return>", self._inspect)
        self.tree.bind("<Double-1>", self._inspect)
        self.empty = ttk.Label(frame, style="Empty.TLabel", anchor="center")

    def _inspect(self, event):
        if event.type == tk.EventType.ButtonPress and not self.tree.identify_row(event.y):
            return
        if not self.busy and len(self.tree.selection()) == 1:
            self.verification_details()

    def _inspector(self):
        heading = ttk.Frame(self)
        heading.grid(row=3, sticky="ew", padx=16, pady=(9, 6))
        self.single = []
        for label, callback, style in (("Reverify", self.reverify, "Accent.TButton"),
                                       ("Verification details", self.verification_details, "TButton"),
                                       ("Open report", self.open_report, "Quiet.TButton"),
                                       ("Open log", self.open_log, "Quiet.TButton")):
            button = ttk.Button(heading, text=label, command=callback, style=style, width=-1)
            button.pack(side="right", padx=(6, 0))
            self.single.append(button)
        self.buttons.extend(self.single)
        self.title_label = ttk.Label(heading, style="Heading.TLabel", width=1)
        self.title_label.pack(fill="x", expand=True, side="left")

        panel = ttk.Frame(self, style="Card.TFrame")
        panel.grid(row=4, sticky="ew", padx=16)
        panel.columnconfigure(0, weight=1)
        self.inspector_heading = heading
        self.inspector_panel = panel
        self.details = _record_text(panel, "Latest recheck      ")
        self.bind("<Configure>", self.fit_details, add="+")

    def _footer(self):
        footer = ttk.Frame(self)
        footer.grid(row=5, sticky="ew", padx=16, pady=(6, 8))
        self.next = ttk.Button(footer, text="Next", style="Quiet.TButton", command=lambda: self.page(200))
        self.previous = ttk.Button(footer, text="Previous", style="Quiet.TButton", command=lambda: self.page(-200))
        self.buttons.extend((self.previous, self.next))
        self.cancel_button = ttk.Button(footer, text="Cancel", command=self.cancel)
        ttk.Label(footer, textvariable=self.status, style="Muted.TLabel").pack(side="left")

    def fit_details(self, event):
        if event.widget is self:
            height = max(3, min(7, (event.height - 360) // 45))
            if int(self.details.cget("height")) != height:
                self.details.configure(height=height)

    def _search_changed(self, *_):
        if self._search_timer:
            self.after_cancel(self._search_timer)
        self.offset = 0
        self._search_timer = self.after(250, self.refresh)

    def page(self, change):
        self.offset = max(0, self.offset + change)
        self.refresh()

    def refresh(self):
        if self._search_timer:
            self.after_cancel(self._search_timer)
            self._search_timer = None
        if self.busy:
            return
        try:
            rows, total = self.store.search(self.query.get(), self.filter.get(), offset=self.offset)
            if not rows and self.offset:
                self.offset = max(0, self.offset - 200)
                rows, total = self.store.search(self.query.get(), self.filter.get(), offset=self.offset)
            self.rows = {r["run_id"]: r for r in rows}
            keep = [run for run in self.tree.selection() if run in self.rows]
            self.tree.delete(*self.tree.get_children())
            for row in rows:
                flags = [row["status"], row["verification"], row["content_verification"], row["last_check"]]
                failed = any((value or "").lower().startswith("fail") for value in flags)
                tags = ("failed",) if failed else ("warning",) if "warning" in flags else ()
                self.tree.insert("", "end", iid=row["run_id"], tags=tags, values=(
                    row["case_name"], row["case_id"] or "—", row["evidence_id"] or "—",
                    row["started_utc"][:19].replace("T", " "), row["status"].capitalize(),
                    row["content_verification"] or "—", _recheck(row)))
            if keep:
                self.tree.selection_set(keep)
                self.tree.focus(keep[0])
                self.tree.see(keep[0])
            if rows:
                self.inspector_heading.grid()
                self.inspector_panel.grid()
                self.empty.place_forget()
            else:
                self.inspector_heading.grid_remove()
                self.inspector_panel.grid_remove()
                filtered = self.query.get() or self.filter.get() != "All"
                self.empty.configure(text="No matching runs" if filtered else "No recorded runs")
                self.empty.place(relx=.5, rely=.5, y=15, anchor="center")
            self.previous.configure(state="normal" if self.offset else "disabled")
            self.next.configure(state="normal" if self.offset + len(rows) < total else "disabled")
            if total > 200:
                self.next.pack(side="right")
                self.previous.pack(side="right")
                self.status.set(f"{self.offset + 1:,}–{self.offset + len(rows):,} of {total:,}")
            else:
                self.next.pack_forget()
                self.previous.pack_forget()
                self.status.set("1 run" if total == 1 else f"{total:,} runs")
            self.show_details()
        except Exception as exc:
            messagebox.showerror("History unavailable", str(exc), parent=self)

    def focus_run(self, run_id):
        if self.busy:
            return
        self.filter.set("All")
        self.query.set(run_id)
        self.refresh()
        if self.tree.exists(run_id):
            self.tree.selection_set(run_id)
            self.tree.focus(run_id)
            self.tree.see(run_id)

    def selected(self):
        selected = self.tree.selection()
        if len(selected) != 1:
            raise ValueError("Select one run.")
        return self.store.get(selected[0])

    def show_details(self, *_):
        selection = self.tree.selection()
        single = len(selection) == 1
        state = "normal" if single and not self.busy else "disabled"
        for button in self.single:
            button.configure(state=state)
        for i in (0, 1):
            self.tools.entryconfigure(i, state=state)
        self.export_button.configure(state="normal" if selection and not self.busy else "disabled")
        text = self.details
        text.configure(state="normal")
        text.delete("1.0", "end")
        if not single:
            self.title_label.configure(text=f"{len(selection):,} selected" if selection else "Run details")
            if selection:
                for run in selection:
                    row = self.rows[run]
                    text.insert("end", row["case_name"] + "    ")
                    text.insert("end", run + "\n", "id")
            elif self.rows:
                text.insert("end", "Select a run.", "key")
        else:
            row = self.rows[selection[0]]
            self.title_label.configure(text=row["case_name"])
            self._write_record(row)
        text.configure(state="disabled")

    def _write_record(self, row):
        text = self.details
        try:
            warnings = json.loads(row["warnings_json"] or "[]")
            if not isinstance(warnings, list):
                raise ValueError
        except ValueError:
            warnings = ["Unreadable warnings record."]
        for warning in warnings:
            text.insert("end", "Warning\t", "warning")
            text.insert("end", str(warning) + "\n")
        text.insert("end", "At packaging\t", "key")
        for name, value in (("Structure", row["verification"]), ("Member hashes", row["content_verification"])):
            text.insert("end", name + "   ", "key")
            text.insert("end", value or "—", _result_tag(value))
            text.insert("end", "        ")
        text.insert("end", "\nLatest recheck\t", "key")
        text.insert("end", _recheck(row), _result_tag(row["last_check"]))
        for name, key in (("Source", "source_path"), ("Archive", "archive_path"), ("Records", "run_dir"),
                          ("Run ID", "run_id")):
            text.insert("end", "\n" + name + "\t", "key")
            text.insert("end", row[key] or "—", "id" if key == "run_id" else "")

    def open_log(self):
        try:
            open_file(self.selected()["audit_path"])
        except Exception as exc:
            messagebox.showerror("Open Log", str(exc), parent=self)

    def open_report(self):
        try:
            row = self.selected()
            events = self.store.events(row["run_id"])
            reports = json.loads(row["reports_json"])
            # Prefer latest reverification report; otherwise the original TXT report.
            path = events[-1]["report_path"] if events else next((p for p in reports if p.endswith(".txt")), "")
            open_file(path)
        except Exception as exc:
            messagebox.showerror("Open Report", str(exc), parent=self)

    def inspect_lock(self):
        from windows_locks import inspect_file_locks

        path = filedialog.askopenfilename(parent=self, title="Choose the file that cannot be released")
        if path:
            self.start_task("Inspecting file locks (read-only)…", lambda _token: inspect_file_locks(path))

    def source_recovery(self):
        from source_retirement import recovery_details

        try:
            row = self.selected()
        except ValueError as exc:
            messagebox.showinfo("Source Recovery", str(exc), parent=self)
            return
        self.start_task("Inspecting retirement journal (read-only)…", lambda _token: recovery_details(row))

    def verification_details(self):
        try:
            row = self.selected()
            events = self.store.events(row["run_id"])
            report = json.loads(row["result_json"] or "{}")
            if not isinstance(report, dict):
                raise ValueError("Unreadable performance record.")
            metrics = [(k, v) for k, v in report.items()
                       if k.endswith(("Seconds", "MiB/s")) or k == "Slowest Measured Phase"]
            copies = sorted((Path(row["run_dir"]) / "Replication").glob("*.json"))
        except (OSError, ValueError) as exc:
            messagebox.showerror("Verification Details", str(exc), parent=self)
            return

        window = tk.Toplevel(self)
        window.title("Verification details")
        window.geometry(f"{min(840, self.winfo_screenwidth()-24)}x{min(520, self.winfo_screenheight()-72)}")
        window.bind("<Escape>", lambda _: window.destroy())
        ttk.Label(window, text=row["case_name"], style="Title.TLabel").pack(anchor="w", padx=16, pady=12)
        ttk.Button(window, text="Close", command=window.destroy).pack(side="bottom", anchor="e", padx=16, pady=10)
        panel = ttk.Frame(window)
        panel.pack(fill="both", expand=True, padx=16)
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(0, weight=1)
        text = _record_text(panel, "Slowest Measured Phase      ")
        text.configure(state="normal")
        text.tag_configure("section", font=STRONG, foreground=theme.WHITE, spacing1=16, spacing3=4)
        text.insert("end", "Run ID\t", "key")
        text.insert("end", row["run_id"] + "\n", "id")
        text.insert("end", "At packaging\n", "section")
        for key, value in (("Structure", row["verification"]), ("Member hashes", row["content_verification"])):
            text.insert("end", key + "\t", "key")
            text.insert("end", (value or "—") + "\n", _result_tag(value))
        text.insert("end", "Independent rechecks (UTC)\n", "section")
        if not events:
            text.insert("end", "Not run\n", "key")
        for event in reversed(events):
            when = event["checked_utc"].replace("T", " ").removesuffix("+00:00").removesuffix("Z")
            text.insert("end", when + "\t", "key")
            text.insert("end", event["status"].upper() + "    ", _result_tag(event["status"]))
            text.insert("end", event["report_path"] + "\n")
        if metrics:
            text.insert("end", "Completed phases\n", "section")
            for key, value in metrics:
                text.insert("end", key + "\t", "key")
                text.insert("end", str(value) + "\n")
        if copies:
            text.insert("end", "Replication reports\n", "section")
            for path in copies:
                text.insert("end", str(path) + "\n")
        text.configure(state="disabled")
        text.focus_set()

    def replicate(self):
        from lab_tools import replicate_run
        try:
            row = self.selected()
        except ValueError as exc:
            messagebox.showinfo("Replication", str(exc), parent=self)
            return
        folder = filedialog.askdirectory(parent=self, title="Current archive folder",
                                          initialdir=str(Path(row["archive_path"]).parent), mustexist=True)
        if not folder:
            return
        destinations = []
        while True:
            target = filedialog.askdirectory(parent=self, title="Select separate delivery destination", mustexist=True)
            if not target:
                break
            if Path(target) not in destinations:
                destinations.append(Path(target))
            if not messagebox.askyesno("Replication", "Add another destination?", parent=self):
                break
        if not destinations:
            return
        resume = messagebox.askyesnocancel("Resumable replication",
            "Keep partial archive data on the destination if interrupted? Yes resumes an existing copy "
            "or verifies a completed delivery. No creates a fresh copy with temporary staging.", parent=self)
        if resume is None:
            return
        if messagebox.askyesno("Replication",
                f"Copy and read-back verify all recorded archive volumes to {len(destinations)} destination(s)? "
                "Original evidence and archive will remain unchanged.", parent=self):
            self.start_task("Replicating and verifying archive volumes…", lambda token: replicate_run(
                row["run_id"], destinations, archive_dir=Path(folder), token=token, store=self.store, resume=resume))

    def benchmark(self):
        from lab_tools import benchmark_storage
        folder = filedialog.askdirectory(parent=self, title="Select writable NON-EVIDENCE scratch storage", mustexist=True)
        if not folder:
            return
        mib = simpledialog.askinteger("Storage Benchmark", "Synthetic file size in MiB (1–512):",
                                      initialvalue=64, minvalue=1, maxvalue=512, parent=self)
        if mib and messagebox.askyesno("Storage Benchmark",
                "Create and remove a synthetic temporary file on this scratch volume? Do not use original evidence media.",
                parent=self):
            self.start_task("Benchmarking scratch storage…", lambda token: benchmark_storage(Path(folder), mib, token=token))

    def start_task(self, description, action):
        if self.busy:
            return
        self.busy = True
        self.token = CancellationToken()
        for button in self.buttons:
            button.configure(state="disabled")
        self.cancel_button.pack(side="right", padx=6)
        self.entry.configure(state="disabled")
        self.combo.configure(state="disabled")
        self.status.set(description)
        token = self.token

        def work():
            try:
                self.messages.put((True, action(token)))
            except Exception as exc:
                self.messages.put((False, str(exc) or type(exc).__name__))

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def reverify(self):
        try:
            row = self.selected()
        except ValueError as exc:
            messagebox.showinfo("Reverify", str(exc), parent=self)
            return
        folder = filedialog.askdirectory(parent=self, title="Archive folder (choose its new location if moved)",
                                          initialdir=str(Path(row["archive_path"]).parent), mustexist=True)
        if not folder:
            return
        password = None
        if row["archive_format"] == "7z":
            password = simpledialog.askstring("Archive password", "Password, or leave blank for an unencrypted archive:",
                                             show="*", parent=self)
            if password is None:
                return
        self.start_task("Reverifying archive and retained records…", lambda token: reverify_run(
            row["run_id"], archive_dir=Path(folder), verify_temp_dir=self.verify_temp_dir,
            password=password or None, token=token, store=self.store))

    def export(self):
        ids = list(self.tree.selection())
        if not ids:
            messagebox.showinfo("Export Records", "Select one or more runs first.", parent=self)
            return
        destination = filedialog.asksaveasfilename(parent=self, title="Export verification records (no evidence archives)",
            defaultextension=".zip", initialfile="ForensicPack_Verification_Records.zip", filetypes=[("ZIP", "*.zip")])
        if destination:
            self.start_task("Exporting retained records and session reports…", lambda token: str(export_records(
                ids, Path(destination), store=self.store, token=token)))

    def import_previous(self):
        self.start_task("Indexing prior retained runs…", lambda token: f"Imported {self.store.import_previous_runs(token)} runs.")

    def cancel(self):
        if self.token:
            self.token.request_cancel()
            self.status.set("Cancelling; waiting for temporary-file cleanup…")

    def poll(self):
        try:
            ok, result = self.messages.get_nowait()
        except queue.Empty:
            pass
        else:
            for button in self.buttons:
                button.configure(state="normal")
            self.busy = False
            self.cancel_button.pack_forget()
            self.entry.configure(state="normal")
            self.combo.configure(state="readonly")
            self.refresh()
            if not self.closing:
                if ok:
                    detail = json.dumps(result, indent=2) if isinstance(result, dict) else str(result)
                    messagebox.showinfo("Verification Center", detail, parent=self)
                else:
                    messagebox.showerror("Task did not complete", result, parent=self)
        if self.closing and (not self.worker or not self.worker.is_alive()):
            self.destroy()
            return
        self._poll_id = self.after(100, self.poll)

    def close(self):
        if self._search_timer:
            self.after_cancel(self._search_timer)
        if self.worker and self.worker.is_alive():
            self.closing = True
            self.cancel()
        else:
            self.after_cancel(self._poll_id)
            self.destroy()
