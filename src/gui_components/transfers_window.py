"""Native local transfer manager. A worker may outlive the view, never the application."""
import json
import queue
import sqlite3
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from gui_components.themes import theme
from gui_components.design import scrollbars
from history import HistoryStore
from remote_storage import rclone_executable
from transfer_profiles import list_profiles, probe_profile, remove_profile, run_profile, save_profile


FTP_WARNING = "Plain FTP sends the username, password and files without encryption. Use FTPS when available."


def protocol_label(profile):
    backend = profile["backend"]
    if backend == "ftp":
        return "FTP (unencrypted)"
    if backend == "ftps":
        return f"FTPS ({profile['tls_mode']})"
    return backend.upper()


def connection_address(profile):
    if profile.get("backend") == "s3" or "host" not in profile:
        return profile.get("endpoint") or profile["region"]
    # A new FTP profile can reach the plaintext warning before form validation.
    return f"{profile['host']}:{profile['port']}" if profile["host"] else "Host required"


def confirm_ftp(parent, profile, question):
    return messagebox.askyesno("Unencrypted FTP",
                               f"{FTP_WARNING}\n\n{profile['name']}   ·   {connection_address(profile)}\n\n{question}",
                               icon="warning", parent=parent, default="no")


def confirm_scheduled_ftp(parent, profile, args):
    """Add consent to this specific pinned job only after an affirmative operator decision."""
    if profile.get("backend") == "ftp":
        if not confirm_ftp(parent, profile, "Allow unencrypted transfers on every run of this schedule?"):
            return False
        args.append("--allow-plaintext-ftp")
    return True


def destination_summary(result):
    """Display verification and cleanup separately, even for an interrupted attempt."""
    stamp = (result.get("finished_utc") or result["started_utc"])[:19].replace("T", " ") + " UTC"
    if not result["current"]:
        outcome, color = "Stale", theme.YELLOW
    elif result["status"] == "incomplete":
        outcome, color = "Incomplete", theme.YELLOW
    elif result["verified"]:
        outcome = "SHA-256 matched"
        color = theme.GREEN if result["status"] == "verified" and result["cleanup"] == "removed" else theme.YELLOW
    else:
        outcome, color = "Readback not verified", theme.RED
    cleanup = {"removed": "test file removed", "not_needed": "no cleanup needed"}.get(
        result["cleanup"], "check for a remaining file")
    return f"Destination test   ·   {stamp}   ·   {outcome}   ·   {cleanup}", color


def show_destination_result(parent, result):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Destination test")
    win.transient(parent)
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    text, color = destination_summary(result)
    ttk.Label(panel, text=result["name"], style="Heading.TLabel").pack(anchor="w")
    ttk.Label(panel, text=text, foreground=color, wraplength=600).pack(anchor="w", pady=(4, 12))
    body = ScrolledText(panel, wrap="char", width=76, height=19, bg=theme.BG2, fg=theme.FG,
                        selectbackground=theme.ACCENT, selectforeground=theme.BG, relief="flat", padx=8, pady=8)
    body.pack(fill="both", expand=True)
    if not result["current"]:
        body.insert("end", "This record no longer matches the connection, credentials or trust files. "
                    "Review the connection before testing again.\n\n")
    for title, value in (
        ("Result", result["detail"]),
        ("Tested destination", f"{protocol_label(result)}   ·   {connection_address(result)}   ·   {result['remote']}"),
        ("Test object", result["object"]),
        ("Generated data SHA-256", result.get("sha256")),
        ("Downloaded data SHA-256", result.get("restored_sha256")),
        ("Connection fingerprint", result["fingerprint"]),
    ):
        if value:
            body.insert("end", title + "\n", "label")
            body.insert("end", value + "\n\n")
    body.tag_config("label", foreground=theme.ACCENT)
    body.configure(state="disabled")
    ttk.Button(panel, text="Close", command=win.destroy).pack(anchor="e", pady=(10, 0))
    win.bind("<Escape>", lambda _: win.destroy())
    return win


def create_password_file(win, field):
    from transfer_profiles import write_ftp_password

    path = filedialog.asksaveasfilename(parent=win, title="Create a new FTP password file",
                                       defaultextension=".pass", confirmoverwrite=False)
    if not path:
        return
    password = simpledialog.askstring("FTP password",
                                      "Enter the FTP password. Protect the file like the original password.",
                                      show="*", parent=win)
    if password is None:
        return
    try:
        write_ftp_password(Path(path), password)
    except (ValueError, OSError, RuntimeError):
        messagebox.showerror("Password file not created",
                             "Use a nonempty, single-line password and a new file path. Check folder permissions "
                             "and the transfer engine.", parent=win)
        return
    finally:
        password = None
    field.set(path)


class TransferSession:
    def __init__(self):
        self.running = self.failed = False
        self.status = ""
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
            self.version += 1


def standard_port(backend, mode):
    if backend == "sftp":
        return 22
    if backend == "ftps" and mode == "implicit":
        return 990
    return 21


def connection_options(values, overrides):
    """Only take editable values for the selected protocol. Rebuild locked defaults."""
    backend = values["backend"]
    options = {key: values[key].strip() for key in ("name", "backend", "destination", "credential")}
    options["bandwidth"] = 0
    if "bandwidth" in overrides:
        limit = values["bandwidth"].strip()
        if not limit.isdecimal() or len(limit) > 7 or not 1 <= int(limit) <= 1048576:
            raise ValueError("Enter a positive whole number up to 1048576 MiB/s or turn off Limit speed.")
        options["bandwidth"] = int(limit)
    options["retries"] = int(values["retries"])
    if backend == "s3":
        options.update(region=values["region"].strip(), aws_profile=values["aws_profile"].strip())
        if "endpoint" in overrides:
            options["endpoint"] = values["endpoint"].strip()
            if not options["endpoint"]:
                raise ValueError("Enter a custom HTTPS endpoint or turn off Custom endpoint.")
    else:
        mode = values["tls_mode"] if backend == "ftps" else None
        options.update(host=values["host"].strip(), user=values["user"].strip(), port=standard_port(backend, mode))
        if "port" in overrides:
            port = values["port"].strip()
            if not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535:
                raise ValueError("Enter a port between 1 and 65535 or turn off Custom port.")
            options["port"] = int(port)
        if backend == "sftp":
            options["known_hosts"] = values["known_hosts"].strip()
        if backend == "ftps":
            options["tls_mode"] = mode
    return options


def edit_connection(parent, selected, refresh):
    win = tk.Toplevel(parent)
    win.title("Edit connection" if selected else "New connection")
    win.transient(parent)
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    existing = selected or {}
    fields, entries = {}, {}
    defaults = dict(port=22, aws_profile="default", region="us-east-1", retries=2, bandwidth=0,
                    backend="sftp", tls_mode="explicit")
    choices = {"backend": ("sftp", "s3", "ftps", "ftp"), "tls_mode": ("explicit", "implicit"),
               "retries": tuple(str(n) for n in range(6))}
    for i, (key, title) in enumerate((
            ("name", "Connection name"), ("backend", "Protocol"), ("destination", "Folder or bucket/prefix"),
            ("host", "Host"), ("tls_mode", "TLS mode"), ("port", "Port"), ("user", "SSH user"),
            ("known_hosts", "Known hosts file"),
            ("region", "Region"), ("endpoint", "HTTPS endpoint"), ("aws_profile", "AWS profile"),
            ("credential", "Credential file"), ("bandwidth", "Speed limit (MiB/s)"),
            ("retries", "Extra attempts (0–5)"))):
        var = fields[key] = tk.StringVar(win, str(existing.get(key, defaults.get(key, ""))))
        label = ttk.Label(frame, text=title)
        label.grid(row=i, column=0, sticky="w", pady=4, padx=(0, 12))
        button = None
        if key in choices:
            entry = ttk.Combobox(frame, textvariable=var, values=choices[key], state="readonly")
        else:
            entry = ttk.Entry(frame, textvariable=var, width=38)
        if key in ("credential", "known_hosts") or (key == "name" and selected):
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

    create = ttk.Button(frame, text="Create…", command=lambda: create_password_file(win, fields["credential"]),
                        width=8)
    create.grid(row=11, column=3, padx=(6, 0))
    note = ttk.Label(frame, wraplength=630)
    note.grid(row=14, columnspan=4, sticky="w", pady=(8, 10))
    visibility = {"host": ("sftp", "ftp", "ftps"), "port": ("sftp", "ftp", "ftps"),
                  "user": ("sftp", "ftp", "ftps"), "known_hosts": ("sftp",), "tls_mode": ("ftps",),
                  "region": ("s3",), "endpoint": ("s3",), "aws_profile": ("s3",)}
    custom = {}
    last = None

    def toggle(key, focus=True):
        entry = entries[key][1]
        active = custom[key].get()
        if not active:
            default = {"port": standard_port(fields["backend"].get(), fields["tls_mode"].get()),
                       "endpoint": "", "bandwidth": "Unlimited"}[key]
            fields[key].set(str(default))
        elif key == "bandwidth" and fields[key].get() == "Unlimited":
            fields[key].set("")
        entry.configure(state="normal" if active else "disabled")
        if focus and active:
            entry.focus_set()
            entry.selection_range(0, "end")

    port_default = standard_port(fields["backend"].get(), fields["tls_mode"].get())
    for key, label, enabled in (("port", "Custom port", existing.get("port", port_default) != port_default),
                                ("endpoint", "Custom endpoint", bool(existing.get("endpoint"))),
                                ("bandwidth", "Limit speed", bool(existing.get("bandwidth")))):
        custom[key] = tk.BooleanVar(win, enabled)
        check = ttk.Checkbutton(frame, text=label, variable=custom[key], command=lambda k=key: toggle(k))
        check.grid(row=entries[key][1].grid_info()["row"], column=2, columnspan=2, sticky="w", padx=(8, 0))
        entries[key] = (*entries[key][:2], check)
        toggle(key, focus=False)

    def protocol(*_):
        nonlocal last
        backend, mode = fields["backend"].get(), fields["tls_mode"].get()
        if last and last != (backend, mode):
            if last[0] != backend:
                fields["credential"].set("")
                fields["known_hosts"].set("")
                custom["port"].set(False)
                custom["endpoint"].set(False)
                toggle("endpoint", focus=False)
            toggle("port", focus=False)
        last = (backend, mode)
        for key, protocols in visibility.items():
            for widget in entries[key]:
                if widget is not None:
                    widget.grid() if backend in protocols else widget.grid_remove()
        create.grid() if backend in ("ftps", "ftp") else create.grid_remove()
        entries["user"][0].configure(text="SSH user" if backend == "sftp" else "FTP user")
        entries["destination"][0].configure(text="Bucket/prefix" if backend == "s3" else "Remote folder")
        if backend == "sftp":
            title = "SSH private key"
            hint = "Use a private key usable without a prompt and independently verified host keys."
        elif backend == "s3":
            title = "AWS credentials file"
            hint = "Use an AWS shared credentials file. Leave the endpoint empty for AWS."
        else:
            title = "Password file"
            hint = FTP_WARNING if backend == "ftp" else "FTPS requires a trusted certificate for the server name."
            hint += " Choose or create an rclone-obscured password file. Protect it like the original password."
        entries["credential"][0].configure(text=title)
        note.configure(text=hint + " Credential changes require a new schedule.",
                       foreground=theme.YELLOW if backend == "ftp" else theme.FG2)

    def save():
        backend = fields["backend"].get()
        try:
            options = connection_options({k: var.get() for k, var in fields.items()},
                                         {k for k, var in custom.items() if var.get()})
            if backend == "ftp":
                if not confirm_ftp(win, options, "Save this unencrypted connection?"):
                    return
                options["allow_plaintext"] = True
            item = save_profile(previous=existing.get("fingerprint"), **options)
        except (ValueError, OSError, sqlite3.Error) as exc:
            messagebox.showerror("Connection not saved", str(exc), parent=win)
            return
        win.destroy()
        refresh(item["name"])

    fields["backend"].trace_add("write", protocol)
    fields["tls_mode"].trace_add("write", protocol)
    protocol()
    buttons = ttk.Frame(frame)
    buttons.grid(row=15, columnspan=4, sticky="e")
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
    for tag, color in (("review", theme.RED), ("incomplete", theme.YELLOW)):
        tree.tag_configure(tag, foreground=color)
    holder.columnconfigure(0, weight=1)
    holder.rowconfigure(0, weight=1)
    tree.grid(row=0, column=0, sticky="nsew")
    scrollbars(tree, horizontal=True)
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
            info = "SHA-256 readback required"
        except (RuntimeError, OSError, ValueError):
            self.available = False
            info = "rclone unavailable"
        ttk.Label(top, text=info, style="Muted.TLabel").pack(side="left", padx=14)
        self.add = ttk.Button(top, text="New connection", command=lambda: edit_connection(app, None, self.refresh))
        self.add.pack(side="right")
        self.direct = ttk.Button(top, text="Direct transfer", command=self.open_direct)
        self.direct.pack(side="right", padx=(0, 8))
        row = ttk.Frame(self)
        row.pack(fill="x")
        ttk.Label(row, text="Connection").pack(side="left")
        self.selector = ttk.Combobox(row, textvariable=self.name, state="readonly", width=13)
        self.selector.pack(side="left", fill="x", expand=True, padx=10)
        self.selector.bind("<<ComboboxSelected>>", self.selected)
        self.test = ttk.Button(row, text="Test connection", command=self.probe)
        self.destination = ttk.Button(row, text="Test destination", command=self.check_destination)
        self.edit = ttk.Button(row, text="Edit", width=6,
                               command=lambda: edit_connection(app, self.connection(), self.refresh))
        self.remove = ttk.Button(row, text="Remove", width=8, command=self.delete)
        for button in (self.test, self.destination, self.edit, self.remove):
            button.pack(side="left", padx=(4, 0))
        details = ttk.Frame(self)
        details.pack(fill="x", pady=(6, 10))
        self.last_check = self.check_queue = None
        self.view_check = ttk.Button(details, text="View result", state="disabled",
                                     command=lambda: show_destination_result(self.app, self.last_check))
        self.view_check.pack(side="right", padx=(8, 0))
        self.summary = ttk.Label(details, style="Muted.TLabel", anchor="w", width=1)
        self.summary.pack(fill="x")
        self.check_summary = ttk.Label(details, style="Muted.TLabel", anchor="w", width=1)
        self.check_summary.pack(fill="x", pady=(3, 0))
        status = ttk.Frame(self)
        self.status_frame = status
        self.status = ttk.Label(status, wraplength=670, anchor="w")
        self.status.pack(fill="x", pady=(0, 6))
        self.bar = ttk.Progressbar(status, mode="determinate", maximum=100)

        self.panes = panes = ttk.Panedwindow(self, orient="vertical")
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
        self.send = ttk.Button(search, text="Send package", style="Accent.TButton", command=lambda: self.run("send"))
        self.send.pack(side="right")
        self.chunks = ttk.Checkbutton(search, text="64 MiB chunks", variable=self.chunked)
        self.chunks.pack(side="right", padx=8)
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

    def open_direct(self):
        from gui_components.direct_window import DirectWindow

        if self.session.running:
            return
        selected = self.packages.selection()
        run = selected[0] if selected and selected[0] in self.eligible else None
        values = self.packages.item(run, "values") if run else ()
        return DirectWindow(self.app, self.session, run, "   ·   ".join(v for v in values[:3] if v))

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
                    item["updated"][:19].replace("T", " "), item["remote"], item["operation"].capitalize(),
                    item["status"].capitalize(), item["id"]))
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
                (row["last_check"] or "").capitalize() or ("At packaging" if ready else "Review")))
        if count > 50 or self.offset:
            self.back.pack(side="left", padx=4)
            self.next.pack(side="left")
        else:
            self.back.pack_forget()
            self.next.pack_forget()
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
            retry = "retry" if data["retries"] == 1 else "retries"
            message = (f"{protocol_label(data)}   ·   {connection_address(data)}   /   {data['destination']}"
                       f"   ·   {speed}   ·   {data['retries']} {retry}")
        else:
            message = "Use Direct transfer for another ForensicPack computer or add a server connection."
        self.summary.configure(text=message, foreground=theme.YELLOW if data and data["backend"] == "ftp" else theme.FG2)
        self.load_check(data)
        self.enable()

    def load_check(self, profile):
        """Resolve file pins off Tk. A new selection disconnects the previous result queue."""
        self.last_check = self.check_queue = None
        self.view_check.configure(state="disabled")
        self.check_summary.configure(text="Checking local test record…" if profile else "", foreground=theme.FG2)
        if not profile:
            return
        replies = self.check_queue = queue.SimpleQueue()

        def read():
            try:
                from destination_check import latest_check
                replies.put(latest_check(profile["name"], profile["fingerprint"]))
            except Exception:
                replies.put(False)
        try:
            threading.Thread(target=read, name="Destination history", daemon=True).start()
        except RuntimeError:
            replies.put(False)

    def display_check(self):
        if self.check_queue is None or self.check_queue.empty():
            return
        result = self.check_queue.get_nowait()
        self.check_queue = None
        if result is None:
            text, color = "No destination test yet. Test connection only checks list access.", theme.FG2
        elif result is False:
            text, color = "Destination test history unavailable. Refresh to try again.", theme.YELLOW
        else:
            self.last_check = result
            text, color = destination_summary(result)
            self.view_check.configure(state="normal")
        self.check_summary.configure(text=text, foreground=color)

    def enable(self, *_):
        ready = self.connection() and not self.session.running
        for button in (self.direct, self.add):
            button.configure(state="disabled" if self.session.running else "normal")
        self.selector.configure(state="disabled" if self.session.running else "readonly")
        for button in (self.edit, self.remove):
            button.configure(state="normal" if ready else "disabled")
        ready = ready and self.available
        self.test.configure(state="normal" if ready else "disabled")
        self.destination.configure(state="normal" if ready else "disabled")
        eligible = self.eligible.intersection(self.packages.selection())
        for button in (self.send, self.chunks):
            button.configure(state="normal" if ready and eligible else "disabled")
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
        if data["backend"] == "ftp" and not confirm_ftp(self.app, data, "Send the login to test folder access?"):
            return
        self.session.start("Testing list access…", lambda _: probe_profile(data["name"], data["fingerprint"]))
        self.enable()

    def check_destination(self):
        profile = self.connection()
        if not profile or self.session.running or not self.available:
            return
        plaintext = profile["backend"] == "ftp"
        prompt = (f"{profile['name']}   ·   {protocol_label(profile)}   ·   {connection_address(profile)}\n"
                  f"{profile['destination']}\n\n"
                  "Upload 16 KiB of generated data, download it and compare SHA-256? "
                  "No evidence files will be sent.\n\n"
                  "ForensicPack will try to remove only its verified test file and empty test folder. "
                  "A failed check or retention policy may leave test data on the server.")
        if plaintext:
            prompt = FTP_WARNING + "\n\n" + prompt
        if not messagebox.askyesno("Test destination", prompt, parent=self.app, default="no",
                                   icon="warning" if plaintext else "question"):
            return

        def perform(progress):
            from destination_check import test_destination
            result = test_destination(profile["name"], profile["fingerprint"],
                                      allow_plaintext=plaintext, progress=progress)
            if result["status"] != "verified" or not result["verified"] or result["cleanup"] != "removed":
                raise ValueError(f"Destination test for {profile['name']} needs review. See the test result.")
            return f"Destination test completed for {profile['name']}. See the test result."

        self.check_queue = self.last_check = None
        self.view_check.configure(state="disabled")
        self.check_summary.configure(text="Testing destination…", foreground=theme.ACCENT)
        self.session.start("Testing destination…", perform)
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
        text = (f"{details['case_name']}   ·   {details['case_id']}\nRun {run}\n\n"
                f"{protocol_label(profile)}  {connection_address(profile)}\n{profile['destination']}\n")
        if profile["backend"] == "ftp":
            text = FTP_WARNING + "\n\n" + text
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
        self.display_check()
        phase, done, total = self.session.progress
        status = self.session.status
        if phase:
            if "volume" in phase:
                status = f"{phase}   {done} of {total}"
            elif 0 < total < 1048576:
                status = f"{phase}   {done / 1024:,.1f} of {total / 1024:,.1f} KiB"
            elif not total and not done:
                status = phase
            else:
                status = f"{phase}   {done / 1048576:,.1f} MiB" + (f" of {total / 1048576:,.1f} MiB" if total else "")
        if status and not self.status_frame.winfo_manager():
            self.status_frame.pack(side="bottom", before=self.panes, fill="x", pady=(8, 0))
        elif not status:
            self.status_frame.pack_forget()
        if total and not self.bar.winfo_manager():
            self.bar.pack(fill="x")
        elif not total:
            self.bar.pack_forget()
        self.status.configure(text=status, foreground=theme.RED if self.session.failed else theme.FG)
        self.bar.configure(value=min(100, 100 * done / total) if total else 0)
        self.timer = self.after(250, self.poll)
