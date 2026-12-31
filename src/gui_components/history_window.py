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
from gui_components.design import FACE
from tkinter import filedialog, messagebox, simpledialog, ttk

from history import HistoryStore
from models import CancellationToken
from verification_center import export_records, reverify_run
from gui_components.help_window import open_help, attach_tooltip


def open_file(path: str):
    if not path or not Path(path).is_file():
        raise ValueError("The selected record is missing or was not generated.")
    if os.name == "nt":
        os.startfile(path)
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", path])


class HistoryWindow(tk.Toplevel):
    def __init__(self, parent, verify_temp_dir=None):
        super().__init__(parent)
        self.title("ForensicPack — Job History & Verification")
        self.configure(bg=theme.BG)
        self.geometry("1220x740")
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
        ttk.Label(self, text="Job history", style="Title.TLabel").pack(anchor="w", padx=14, pady=(14, 2))
        search = ttk.Frame(self, padding=10)
        search.pack(fill="x")
        ttk.Label(search, text="Find a run").pack(side="left")
        entry = ttk.Entry(search, textvariable=self.query)
        entry.pack(side="left", fill="x", expand=True, padx=8)
        choices = ["All", "success", "warning", "failed", "cancelled", "skipped", "running/incomplete"]
        combo = ttk.Combobox(search, textvariable=self.filter, values=choices, state="readonly", width=20)
        combo.pack(side="right")
        self.query.trace_add("write", self._search_changed)
        combo.bind("<<ComboboxSelected>>", self._search_changed)
        columns = ("started", "case", "evidence", "item", "status", "verify", "last")
        frame = ttk.Frame(self, padding=(10, 0))
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, style="Runs.Treeview", columns=columns, show="headings", selectmode="extended")
        for key, label, width in zip(columns, ["Started (UTC)", "Case ID", "Evidence ID", "Item", "Original status", "Content verify", "Latest check"],
                                     [175, 100, 100, 190, 115, 115, 100]):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=70)
        bar = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.tag_configure("failed", foreground=theme.RED)
        self.tree.bind("<<TreeviewSelect>>", self.show_details)
        self.details = tk.Text(self, bg=theme.BG2, fg=theme.FG, relief="flat", padx=14, pady=10, font=(FACE, 11), height=7, wrap="word", state="disabled")
        self.details.pack(fill="x", padx=10, pady=8)
        self.bind("<Configure>", self.fit_details, add="+")
        actions = ttk.Frame(self, padding=(10, 0))
        actions.pack(fill="x")
        self.buttons = []
        for label, action in [("Open Log", self.open_log), ("Open Report", self.open_report),
                              ("Reverify", self.reverify), ("Export Records", self.export),
                              ("Import Prior Runs", self.import_previous), ("Refresh", self.refresh)]:
            button = ttk.Button(actions, text=label, command=action,
                                style="Accent.TButton" if label == "Reverify" else "TButton")
            button.pack(side="left", padx=(0, 6))
            self.buttons.append(button)
            if label in {"Reverify", "Export Records"}:
                info = ttk.Button(actions, text="?", style="Help.TButton", command=lambda topic=label: open_help(self, topic))
                info.pack(side="left", padx=(0, 6))
                attach_tooltip(info, label)
        tools = ttk.Frame(self, padding=(10, 4))
        tools.pack(fill="x")
        for label, action in [("Verification Details", self.verification_details),
                              ("Replicate Archive", self.replicate), ("Storage Benchmark", self.benchmark),
                              ("Source Recovery", self.source_recovery)]:
            button = ttk.Button(tools, text=label, command=action)
            button.pack(side="left", padx=(0, 6))
            self.buttons.append(button)
            info = ttk.Button(tools, text="?", style="Help.TButton", command=lambda topic=label: open_help(self, topic))
            info.pack(side="left", padx=(0, 8))
            attach_tooltip(info, label)
        lock_row = ttk.Frame(self, padding=(10, 2))
        lock_row.pack(fill="x")
        lock_button = ttk.Button(lock_row, text="Inspect File Lock", command=self.inspect_lock)
        lock_button.pack(side="left")
        self.buttons.append(lock_button)
        lock_help = ttk.Button(lock_row, text="?", style="Help.TButton", command=lambda: open_help(self, "File Locks"))
        lock_help.pack(side="left", padx=6)
        attach_tooltip(lock_help, "File Locks")
        self.cancel_button = ttk.Button(actions, text="Cancel Task", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="right")
        footer = ttk.Frame(self, padding=10)
        footer.pack(fill="x")
        ttk.Label(footer, textvariable=self.status).pack(side="left")
        ttk.Button(footer, text="Next", command=lambda: self.page(200)).pack(side="right")
        ttk.Button(footer, text="Previous", command=lambda: self.page(-200)).pack(side="right", padx=6)
        self.bind("<F1>", lambda _event: open_help(self, "Job History"))
        help_button = ttk.Button(footer, text="Help (F1)", command=lambda: open_help(self, "Job History"))
        help_button.pack(side="right", padx=6)
        attach_tooltip(help_button, "Job History")
        # Keep controls reachable when the desktop uses larger fonts or a small viewport.
        for widget in (footer, lock_row, tools, actions, self.details):
            widget.pack_configure(side="bottom", before=frame)
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()
        self._poll_id = self.after(100, self.poll)

    def fit_details(self, event):
        if event.widget is self:
            height = max(2, min(7, (event.height - 480) // 32))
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
        self._search_timer = None
        try:
            rows, total = self.store.search(self.query.get(), self.filter.get(), offset=self.offset)
            if not rows and self.offset:
                self.offset = max(0, self.offset - 200)
                rows, total = self.store.search(self.query.get(), self.filter.get(), offset=self.offset)
            self.rows = {r["run_id"]: r for r in rows}
            self.tree.delete(*self.tree.get_children())
            for row in rows:
                failed = (row["last_check"] or "").lower() in ("fail", "failed") or row["status"] == "failed"
                self.tree.insert("", "end", iid=row["run_id"], tags=("failed",) if failed else (), values=(row["started_utc"][:19].replace("T", " "), row["case_id"],
                    row["evidence_id"], row["case_name"], row["status"], row["content_verification"], row["last_check"] or "Not checked"))
            self.status.set(f"Showing {len(rows)} of {total} runs")
        except Exception as exc:
            messagebox.showerror("History unavailable", str(exc), parent=self)

    def selected(self):
        selected = self.tree.selection()
        if not selected:
            raise ValueError("Select a run first.")
        return self.store.get(selected[0])

    def show_details(self, *_):
        try:
            row = self.selected()
            warnings = "\n".join(json.loads(row["warnings_json"]))
            text = (f"Run: {row['run_id']}\nArchive: {row['archive_path']}\nSource: {row['source_path']}\n"
                    f"Original verification: {row['verification']}\nRecords: {row['run_dir']}\n{warnings}")
            self.details.configure(state="normal")
            self.details.delete("1.0", "end")
            self.details.insert("1.0", text)
            self.details.configure(state="disabled")
        except ValueError:
            pass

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
            lines = [f"Run: {row['run_id']}", f"Original result: {row['verification']}",
                     f"Member verification: {row['content_verification']}",
                     f"Latest independent check: {events[-1]['status'] if events else 'Not checked'}", "",
                     "Completed-phase performance:"]
            lines.extend(f"{key}: {value}" for key, value in report.items()
                         if key.endswith(("Seconds", "MiB/s")) or key == "Slowest Measured Phase")
            lines.append("\nIndependent verification history:")
            for event in events:
                lines.append(f"{event['checked_utc']} | {event['status']} | {event['report_path']}")
            lines.append("\nReplication reports:")
            lines.extend(str(path) for path in sorted((Path(row["run_dir"]) / "Replication").glob("*.json")))
            window = tk.Toplevel(self)
            window.title("Verification & Performance Details")
            window.geometry("840x520")
            text = tk.Text(window, wrap="word")
            text.pack(fill="both", expand=True)
            text.insert("1.0", "\n".join(lines))
            text.configure(state="disabled")
            ttk.Button(window, text="Close", command=window.destroy).pack(pady=6)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Verification Details", str(exc), parent=self)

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
        if self.worker and self.worker.is_alive():
            return
        self.token = CancellationToken()
        for button in self.buttons:
            button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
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
            self.cancel_button.configure(state="disabled")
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
