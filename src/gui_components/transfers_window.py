"""Native local transfer manager. A worker may outlive the view, never the application."""
import json
import sqlite3
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from gui_components.themes import theme
from history import HistoryStore
from remote_storage import rclone_executable
from transfer_profiles import list_profiles, probe_profile, remove_profile, run_profile, save_profile


class TransferSession:
    def __init__(self):
        self.running = self.failed = False
        self.status = "Select a verified package to send. Nothing transfers automatically."
        self.progress = ("", 0, 0)
        self.version = 0

    def start(self, title, action):
        if self.running:
            return
        self.running, self.failed = True, False
        self.status, self.progress = title, ("", 0, 0)

        def update(phase, current, total):
            self.progress = (phase, current, total)

        def work():
            try:
                result = action(update)
                self.status = result if isinstance(result, str) else f"SHA-256 readback verified  ·  Transfer {result['id']}"
            except Exception as exc:
                self.failed = True
                reason = str(exc) if isinstance(exc, (ValueError, RuntimeError, OSError)) else "Check local records."
                self.status = f"Review required  ·  {reason}"
            finally:
                self.progress = ("", 0, 0)
                self.running = False
                self.version += 1
        try:
            threading.Thread(target=work, name="ForensicPack transfer").start()
        except RuntimeError:
            self.running = False
            self.failed = True
            self.status = "Unable to start the transfer worker."


def edit_connection(parent, selected, refresh):
    win = tk.Toplevel(parent)
    win.title("Edit connection" if selected else "New connection")
    win.transient(parent)
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    existing = selected or {}
    fields, entries = {}, {}
    defaults = dict(port=22, aws_profile="default", region="us-east-1", retries=2, bandwidth=0, backend="sftp")
    for i, (key, title) in enumerate((
            ("name", "Connection name"), ("backend", "Protocol"), ("destination", "Folder or bucket/prefix"),
            ("host", "Host"), ("port", "Port"), ("user", "SSH user"), ("known_hosts", "Known hosts file"),
            ("region", "Region"), ("endpoint", "Custom HTTPS endpoint"), ("aws_profile", "AWS profile"),
            ("credential", "Credential file"), ("bandwidth", "MiB/s limit (0 = unlimited)"),
            ("retries", "Extra attempts (0–5)"))):
        var = fields[key] = tk.StringVar(win, str(existing.get(key, defaults.get(key, ""))))
        label = ttk.Label(frame, text=title)
        label.grid(row=i, column=0, sticky="w", pady=4, padx=(0, 12))
        button = None
        if key == "backend":
            entry = ttk.Combobox(frame, textvariable=var, values=("sftp", "s3"), state="readonly")
        else:
            entry = ttk.Entry(frame, textvariable=var, width=38)
        if key == "name" and selected:
            entry.configure(state="readonly")
        entry.grid(row=i, column=1, sticky="ew", pady=4)
        if key in ("known_hosts", "credential"):
            def browse(target=var):
                path = filedialog.askopenfilename(parent=win)
                if path:
                    target.set(path)
            button = ttk.Button(frame, text="Browse…", command=browse, width=8)
            button.grid(row=i, column=2, padx=(8, 0))
        entries[key] = (label, entry, button)

    note = ttk.Label(frame, style="Muted.TLabel", wraplength=555)
    note.grid(row=13, columnspan=3, sticky="w", pady=(8, 10))

    def protocol(*_):
        sftp = fields["backend"].get() == "sftp"
        for key in ("host", "port", "user", "known_hosts", "region", "endpoint", "aws_profile"):
            visible = sftp == (key in ("host", "port", "user", "known_hosts"))
            for widget in entries[key]:
                if widget is not None:
                    widget.grid() if visible else widget.grid_remove()
        entries["credential"][0].configure(text="SSH private key" if sftp else "AWS credentials file")
        note.configure(text=("Use a private key usable without a prompt and independently verified host keys. "
                             if sftp else "Use an AWS shared credentials file. Leave the endpoint empty for AWS. ")
                       + "Only file references are saved. Changes to credentials require review and a new schedule.")

    def save():
        options = {key: value.get().strip() for key, value in fields.items()}
        try:
            for key in ("port", "bandwidth", "retries"):
                options[key] = int(options[key]) if key != "port" or options["backend"] == "sftp" else 22
            item = save_profile(previous=existing.get("fingerprint"), **options)
        except (ValueError, OSError, sqlite3.Error) as exc:
            messagebox.showerror("Connection not saved", str(exc), parent=win)
            return
        win.destroy()
        refresh(item["name"])

    fields["backend"].trace_add("write", protocol)
    protocol()
    buttons = ttk.Frame(frame)
    buttons.grid(row=14, columnspan=3, sticky="e")
    ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="left", padx=6)
    ttk.Button(buttons, text="Save connection", style="Accent.TButton", command=save).pack(side="left")
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    entries["destination" if selected else "name"][1].focus_set()
    return win


def recent_attempts(store):
    with store.connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_attempts'").fetchone():
            return []
        return [dict(json.loads(r["details"]), updated=r["updated"], status=r["status"], attempt=r["attempt"])
                for r in db.execute("SELECT * FROM remote_attempts ORDER BY updated DESC,rowid DESC LIMIT 100")]


def table(parent, columns):
    holder = ttk.Frame(parent)
    tree = ttk.Treeview(holder, columns=[col[0] for col in columns], show="headings",
                        style="Runs.Treeview", selectmode="browse", height=3)
    for label, width in columns:
        tree.heading(label, text=label, anchor="w")
        tree.column(label, width=width, minwidth=74)
    for tag, color in (("verified", theme.GREEN), ("review", theme.RED), ("incomplete", theme.YELLOW)):
        tree.tag_configure(tag, foreground=color)
    vertical = ttk.Scrollbar(holder, command=tree.yview)
    vertical.pack(side="right", fill="y")
    horizontal = ttk.Scrollbar(holder, orient="horizontal", command=tree.xview)
    horizontal.pack(side="bottom", fill="x")
    tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    tree.pack(fill="both", expand=True)
    holder.pack(fill="both", expand=True)
    return tree


class TransfersWindow(ttk.Frame):
    def __init__(self, parent, app, selected=None):
        super().__init__(parent)
        self.pack(fill="both", expand=True)
        self.app = app
        if not hasattr(app, "transfer_session"):
            app.transfer_session = TransferSession()
        self.session = app.transfer_session
        self.version = self.session.version
        self.name = tk.StringVar(self, getattr(app, "last_connection", ""))
        self.query = tk.StringVar(self)
        self.chunked = tk.BooleanVar(self, True)
        self.store = HistoryStore()
        self.offset = 0
        self.profiles, self.attempts = {}, {}
        self.eligible = set()
        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 10))
        ttk.Label(top, text="Transfers", style="Title.TLabel").pack(side="left")
        try:
            rclone_executable()
            self.available = True
            info = "SFTP and S3  ·  SHA-256 readback required"
        except (RuntimeError, OSError, ValueError):
            self.available = False
            info = "Transfer engine unavailable"
        ttk.Label(top, text=info, style="Muted.TLabel").pack(side="left", padx=14)
        self.add = ttk.Button(top, text="New connection", command=lambda: edit_connection(app, None, self.refresh))
        self.add.pack(side="right")
        row = ttk.Frame(self)
        row.pack(fill="x")
        ttk.Label(row, text="Connection").pack(side="left")
        self.selector = ttk.Combobox(row, textvariable=self.name, state="readonly", width=13)
        self.selector.pack(side="left", fill="x", expand=True, padx=10)
        self.selector.bind("<<ComboboxSelected>>", self.selected)
        self.test = ttk.Button(row, text="Test connection", command=self.probe)
        self.edit = ttk.Button(row, text="Edit", command=lambda: edit_connection(app, self.connection(), self.refresh))
        self.remove = ttk.Button(row, text="Remove", command=self.delete)
        for button in (self.test, self.edit, self.remove):
            button.pack(side="left", padx=(4, 0))
        self.summary = ttk.Label(self, style="Muted.TLabel", anchor="w", width=1)
        self.summary.pack(fill="x", pady=(6, 10))
        status = ttk.Frame(self)
        status.pack(side="bottom", fill="x", pady=(8, 0))
        self.status = ttk.Label(status, wraplength=670, anchor="w")
        self.status.pack(fill="x", pady=(0, 6))
        self.bar = ttk.Progressbar(status, mode="determinate", maximum=100)
        self.bar.pack(fill="x")
        panes = ttk.Panedwindow(self, orient="vertical")
        panes.pack(fill="both", expand=True)
        packages, history = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(packages, weight=1)
        panes.add(history, weight=1)
        search = ttk.Frame(packages)
        search.pack(fill="x", pady=(0, 6))
        ttk.Label(search, text="Packages", style="Heading.TLabel").pack(side="left")
        entry = ttk.Entry(search, width=10, textvariable=self.query)
        entry.pack(side="left", fill="x", expand=True, padx=8)
        entry.bind("<Return>", lambda _: self.search())
        ttk.Button(search, text="Find", width=5, command=self.search).pack(side="left")
        self.back = ttk.Button(search, text="Prev", width=5, command=lambda: self.search(-1))
        self.next = ttk.Button(search, text="Next", width=5, command=lambda: self.search(1))
        self.back.pack(side="left", padx=4)
        self.next.pack(side="left")
        self.send = ttk.Button(search, text="Send package", style="Accent.TButton", command=lambda: self.run("send"))
        self.send.pack(side="right")
        ttk.Checkbutton(search, text="64 MiB chunks", variable=self.chunked).pack(side="right", padx=8)
        self.packages = table(packages, [("Case ID", 118), ("Evidence", 188), ("Item ID", 110),
                                         ("Created (UTC)", 164), ("Last check", 112)])
        controls = ttk.Frame(history)
        controls.pack(fill="x", pady=(10, 6))
        ttk.Label(controls, text="Recent transfers", style="Heading.TLabel").pack(side="left")
        ttk.Button(controls, text="Refresh", command=self.refresh).pack(side="left", padx=10)
        self.actions = {}
        for mode, label in (("restore", "Restore"), ("check", "Verify copy"), ("resume", "Resume")):
            button = ttk.Button(controls, text=label, command=lambda m=mode: self.run(m))
            button.pack(side="right", padx=(5, 0))
            self.actions[mode] = button
        self.history = table(history, [("Updated (UTC)", 164), ("Destination", 177), ("Operation", 102),
                                       ("Status", 100), ("Transfer ID", 182)])
        self.history.bind("<<TreeviewSelect>>", self.enable)
        self.packages.bind("<<TreeviewSelect>>", self.enable)
        if selected:
            self.query.set(selected)
        self.refresh()
        self.poll()
        self.bind("<Destroy>", lambda e: self.after_cancel(self.timer) if e.widget is self else None, add="+")

    def connection(self):
        return self.profiles.get(self.name.get())

    def refresh(self, preferred=None):
        try:
            self.profiles = {p["name"]: p for p in list_profiles()}
            self.selector.configure(values=list(self.profiles))
            name = preferred or self.name.get()
            self.name.set(name if name in self.profiles else next(iter(self.profiles), ""))
            self.attempts = {r["attempt"]: r for r in recent_attempts(self.store)}
            self.history.delete(*self.history.get_children())
            for key, item in self.attempts.items():
                self.history.insert("", "end", iid=key, tags=(item["status"],), values=(
                    item["updated"][:19].replace("T", " "), item["remote"], item["operation"],
                    item["status"], item["id"]))
            self.selected()
            self.search()
        except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
            self.session.status = f"History unavailable  ·  {exc}"
            self.session.failed = True

    def search(self, delta=0):
        self.offset = max(0, self.offset + delta * 50) if delta else 0
        rows, count = self.store.search(self.query.get().strip(), "success", limit=50, offset=self.offset)
        self.packages.delete(*self.packages.get_children())
        self.eligible = set()
        for row in rows:
            if (row["content_verification"] == "PASS" and row["verification"] == "PASS"
                    and (row["last_check"] or "pass").lower() == "pass"):
                self.eligible.add(row["run_id"])
            ready = row["run_id"] in self.eligible
            self.packages.insert("", "end", iid=row["run_id"], tags=() if ready else ("review",), values=(
                row["case_id"], row["case_name"], row["evidence_id"], row["started_utc"][:19].replace("T", " "),
                row["last_check"] or ("At packaging" if ready else "Review")))
        self.back.configure(state="normal" if self.offset else "disabled")
        self.next.configure(state="normal" if self.offset + len(rows) < count else "disabled")
        if rows:
            self.packages.selection_set(rows[0]["run_id"])
        self.enable()

    def selected(self, *_):
        data = self.connection()
        self.app.last_connection = self.name.get()
        if data:
            speed = f"{data['bandwidth']} MiB/s" if data["bandwidth"] else "Unrestricted"
            location = data.get("host") or data.get("endpoint") or data.get("region")
            message = f"{data['backend'].upper()}   ·   {location}   /   {data['destination']}   ·   {speed}   ·   {data['retries']} retries"
        else:
            message = "Add an SFTP or S3 connection to send packages. Credentials stay in external files."
        self.summary.configure(text=message)
        self.enable()

    def enable(self, *_):
        ready = self.connection() and not self.session.running
        self.add.configure(state="disabled" if self.session.running else "normal")
        self.selector.configure(state="disabled" if self.session.running else "readonly")
        for button in (self.edit, self.remove):
            button.configure(state="normal" if ready else "disabled")
        ready = ready and self.available
        self.test.configure(state="normal" if ready else "disabled")
        eligible = self.eligible.intersection(self.packages.selection())
        self.send.configure(state="normal" if ready and eligible else "disabled")
        choice = self.history.selection()
        record = self.attempts.get(choice[0]) if choice else None
        for operation, button in self.actions.items():
            valid = ready and record and record["remote"] == self.connection()["remote"]
            if operation == "resume":
                valid = valid and record["status"] in ("incomplete", "review") and record["operation"] in ("send", "resume")
            button.configure(state="normal" if valid else "disabled")

    def delete(self):
        data = self.connection()
        if messagebox.askyesno("Remove connection", f"Remove {data['name']}? Dependent schedules will require review. "
                               "Remote objects and credential files will remain unchanged.", parent=self.app):
            try:
                remove_profile(data["name"], data["fingerprint"])
                self.refresh()
            except (ValueError, sqlite3.Error) as exc:
                messagebox.showerror("Connection", str(exc), parent=self.app)

    def probe(self):
        data = self.connection()
        self.session.start("Testing list access…", lambda _: probe_profile(data["name"], data["fingerprint"]))
        self.enable()

    def run(self, operation):
        profile = self.connection()
        output = transfer_id = None
        if operation == "send":
            run = self.packages.selection()[0]
        else:
            row = self.attempts[self.history.selection()[0]]
            run, transfer_id = row["run"], row["id"]
        if operation == "restore":
            path = filedialog.askdirectory(parent=self.app, title="Parent folder for a new verified recovery")
            if not path:
                return
            output = Path(path) / f"restored-{transfer_id}"
        details = self.store.get(run)
        endpoint = profile.get("host") or profile.get("endpoint") or profile.get("region")
        text = (f"{details['case_name']}   ·   {details['case_id']}\nRun {run}\n\n"
                f"{profile['backend'].upper()}  {endpoint}\n{profile['destination']}\n")
        if output:
            text += f"\nRestore into {output}"
        if operation == "resume":
            text += "\nContinue only after all previous writers and rclone processes have stopped."
        text += "\n\nContinue with SHA-256 readback?"
        if not messagebox.askyesno(operation.title() + " package", text, parent=self.app, default="no"):
            return
        chunks = operation == "send" and self.chunked.get()
        self.session.start(operation.title() + " in progress…", lambda progress: run_profile(
            profile["name"], run, expected_fingerprint=profile["fingerprint"], operation=operation,
            transfer_id=transfer_id, output=output, chunked=chunks, progress=progress))
        self.enable()

    def poll(self):
        if self.version != self.session.version:
            self.version = self.session.version
            self.refresh()
        phase, done, total = self.session.progress
        status = self.session.status
        if phase:
            if "volume" in phase:
                status = f"{phase}   {done} of {total}"
            else:
                status = f"{phase}   {done / 1048576:,.1f} MiB" + (f" of {total / 1048576:,.1f} MiB" if total else "")
        self.status.configure(text=status, foreground=theme.RED if self.session.failed else theme.FG)
        self.bar.configure(value=min(100, 100 * done / total) if total else 0)
        self.timer = self.after(250, self.poll)
