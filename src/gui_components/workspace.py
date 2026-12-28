"""Local examiner workspace. Original package controls stay alive across navigation."""
import queue
import threading
import sqlite3
import time
import tkinter as tk
from collections import deque
from tkinter import ttk, messagebox

from gui_components.themes import theme
from gui_components.case_actions import case_action
from history import HistoryStore, utc_now
from storage_activity import monitor


def disposition(row):
    """A good historical result never hides a later failed or partial check."""
    status = row["status"]
    check = (row.get("last_check") or "").lower()
    member = (row.get("content_verification") or "").upper()
    structure = (row.get("verification") or "").upper()
    if status == "failed" or check in {"fail", "failed"} or any(v.startswith("FAIL") for v in (member, structure)):
        return "Failed"
    if status != "success" or check not in {"", "pass"}:
        return "Review"
    if check == "pass" or (member == "PASS" and structure == "PASS"):
        return "Verified"
    return "Unchecked"


FILTERS = ("All", "Failed", "Review", "Incomplete", "Unchecked", "Verified")


def dashboard_page(store, query, selected, offset):
    """Count the entire search and fetch one consistent page, excluding bulky report JSON."""
    if selected not in FILTERS:
        raise ValueError("Unknown dashboard filter")
    pattern = "%" + query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    with store.connect() as db:
        db.execute("BEGIN")
        # Avoid crossing the Python boundary for every historical run. Keep the
        # count query unordered and load full report fields only for visible IDs.
        matches = "" if not query else """WHERE case_name LIKE :term ESCAPE '\\'
            OR case_id LIKE :term ESCAPE '\\' OR evidence_id LIKE :term ESCAPE '\\'
            OR archive_path LIKE :term ESCAPE '\\' OR run_id LIKE :term ESCAPE '\\'"""
        latest = """(SELECT status FROM verification_events v WHERE v.run_id=runs.run_id
                     ORDER BY checked_utc DESC, v.rowid DESC LIMIT 1)"""
        # Mirrors disposition(), including precedence of failed checks over warnings.
        category = """CASE
            WHEN status='failed' OR upper(verification) LIKE 'FAIL%' OR upper(content_verification) LIKE 'FAIL%'
                THEN 'Failed'
            ELSE CASE lower(coalesce(last_check,''))
                WHEN 'failed' THEN 'Failed' WHEN 'fail' THEN 'Failed'
                WHEN 'pass' THEN CASE WHEN status='success' THEN 'Verified' ELSE 'Review' END
                WHEN '' THEN CASE WHEN status!='success' THEN 'Review'
                    WHEN upper(verification)='PASS' AND upper(content_verification)='PASS' THEN 'Verified'
                    ELSE 'Unchecked' END
                ELSE 'Review' END END"""
        source = f"""SELECT run_id,started_utc,status,verification,content_verification,
                    {latest} AS last_check FROM runs {matches}"""
        args = {"term": pattern, "label": selected, "offset": offset}
        totals = dict.fromkeys(FILTERS, 0)
        for label, count, incomplete in db.execute(
                f"""SELECT {category}, count(*), sum(status='running/incomplete')
                    FROM ({source}) GROUP BY 1""", args):
            totals[label] = count
            totals["All"] += count
            totals["Incomplete"] += incomplete
        if offset >= totals[selected]:
            return [], totals
        predicate = {"All": "", "Incomplete": "WHERE status='running/incomplete'"}.get(
            selected, f"WHERE {category}=:label")
        page = dict(db.execute(f"""SELECT run_id,last_check FROM ({source}) {predicate}
                         ORDER BY started_utc DESC,run_id DESC LIMIT 50 OFFSET :offset""", args))
        rows = {}
        if page:
            params = ",".join("?" for _ in page)
            for row in db.execute(f"SELECT * FROM runs WHERE run_id IN ({params})", tuple(page)):
                rows[row["run_id"]] = dict(row, last_check=page[row["run_id"]])
        return [rows[key] for key in page], totals


def transfer(store, run_id, sender, recipient, purpose):
    values = [s.strip() for s in (sender, recipient, purpose)]
    if any(not s or len(s) > 250 or not s.isprintable() for s in values):
        raise ValueError("Enter 1–250 printable characters in each field.")
    if values[0].casefold() == values[1].casefold():
        raise ValueError("Specify distinct releasing and receiving custodians.")
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT finished_utc,manifest_sha256 FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not row or not row[0] or not row[1]:
            raise ValueError("Select a completed run with a retained manifest digest.")
        db.execute("""CREATE TABLE IF NOT EXISTS custody_notes (
            id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, recorded TEXT NOT NULL,
            digest TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL, purpose TEXT NOT NULL)""")
        db.execute("INSERT INTO custody_notes(run_id,recorded,digest,sender,recipient,purpose) VALUES(?,?,?,?,?,?)",
                   (run_id, utc_now(), row[1], *values))


def timeline(store, row):
    rid = row["run_id"]
    events = [(row["started_utc"], "Run started", row["case_name"])]
    if row["finished_utc"]:
        events.append((row["finished_utc"], "Run closed", row["status"]))
    events.extend((e["checked_utc"], "Reverification", e["status"]) for e in store.events(rid))
    with store.connect() as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='custody_notes'").fetchone():
            for stamp, digest, sender, recipient, reason in db.execute(
                    "SELECT recorded,digest,sender,recipient,purpose FROM custody_notes WHERE run_id=? ORDER BY id", (rid,)):
                events.append((stamp, "Manual transfer", f"{sender} → {recipient}   •   {reason}\n    Manifest SHA-256  {digest}"))
    return sorted(events, key=lambda event: event[0])


def rates(previous, current):
    if not previous or current[0] <= previous[0]:
        return None, None
    duration = (current[0] - previous[0]) * 1048576
    return tuple((new - old) / duration if new >= old else None
                 for old, new in zip(previous[1:], current[1:]))


def _load_page(request, results):
    """Worker owns the database connection and never touches Tk."""
    _, query, selected, offset = request
    try:
        store = HistoryStore()
        rows, totals = dashboard_page(store, query, selected, offset)
        if offset and not rows:
            offset = 0
            rows, totals = dashboard_page(store, query, selected, offset)
        results.put((request, (store, rows, totals, offset), None))
    except Exception as exc:
        results.put((request, None, str(exc) or type(exc).__name__))


class Workspace:
    def __init__(self, app):
        self.app = app
        self.active = ""
        self.was_busy = False
        self.store = None
        self.loading = False
        self.request = None
        self.results = queue.SimpleQueue()
        self.previous = None
        self.primed = False
        self.samples = deque(maxlen=60)
        self.buttons = {}
        self.offset = 0
        self.query = tk.StringVar(app)
        self.selected = None
        self.last_theme = None
        self.rail = tk.Frame(app, bg=theme.BG2)
        self.rail.pack(side="left", fill="y")
        self.package = tk.Frame(app, bg=theme.BG)
        self.body = tk.Frame(app, bg=theme.BG)
        self.rail_title = tk.Label(self.rail, text="WORKSPACE", font=("Segoe UI", 9, "bold"),
                                   bg=theme.BG2, fg=theme.FG2)
        self.rail_title.pack(anchor="w", padx=16, pady=(22, 12))
        for title, action in [
            ("Dashboard", lambda: self.show("Dashboard")),
            ("Packaging", lambda: self.show("Packaging")),
            ("Evidence browser", app._open_intake),
            ("Job history", app._open_job_history),
            ("Verification", lambda: self.show("Verification")),
            ("Chain of custody", lambda: self.show("Chain of custody")),
            ("Storage activity", lambda: monitor(app)),
        ]:
            btn = tk.Button(self.rail, text=title, anchor="w", relief="flat", bd=0, padx=15, pady=11,
                            width=17, font=("Segoe UI", 10, "bold"), command=action, cursor="hand2")
            btn.pack(fill="x", padx=5, pady=2)
            self.buttons[title] = btn
        self.live = tk.Label(self.rail, bg=theme.BG2, fg=theme.FG2, wraplength=145,
                             justify="left", font=("Segoe UI", 9))
        self.live.pack(side="bottom", padx=12, pady=18, anchor="w")

    def toggle_menu(self):
        if self.rail.winfo_manager():
            self.rail.pack_forget()
        else:
            host = self.package if self.active == "Packaging" else self.body
            self.rail.pack(side="left", fill="y", before=host)

    def case_details(self):
        app = self.app
        if app._thread and app._thread.is_alive():
            messagebox.showinfo("Case details", "Finish the active session before editing case details.", parent=app)
            return
        if app._current_run_mode() != "pack":
            messagebox.showinfo("Case details", "Select pack mode in Packaging first.", parent=app)
            return
        dialog = tk.Toplevel(app)
        dialog.title("Case details for next package")
        dialog.transient(app)
        ttk.Label(dialog, text="These values will be included in manifests and reports.").pack(padx=16, pady=10)
        fields = {}
        for key, value in app._meta_vars.items():
            ttk.Label(dialog, text=key).pack(anchor="w", padx=16)
            field = ttk.Entry(dialog, width=52)
            field.insert(0, value.get())
            field.pack(padx=16, pady=(2, 8))
            fields[key] = field

        def apply():
            if not fields["Case ID"].get().strip():
                messagebox.showerror("Case details", "Enter a case ID.", parent=dialog)
                return
            for key, field in fields.items():
                app._meta_vars[key].set(field.get().strip())
            app._use_metadata_var.set(True)
            app._on_metadata_toggle()
            dialog.destroy()
            self.show("Packaging")

        ttk.Button(dialog, text="Apply and open packaging", command=apply).pack(pady=12)
        dialog.grab_set()
        fields["Case ID"].focus_set()

    def colors(self):
        self.last_theme = theme.current_theme_name
        for title, button in self.buttons.items():
            button.configure(bg=theme.BG3 if title == self.active else theme.BG2,
                             fg=theme.ACCENT if title == self.active else theme.FG,
                             activebackground=theme.BG3, activeforeground=theme.ACCENT)
        style = ttk.Style(self.app)
        style.configure("Runs.Treeview", background=theme.BG2, fieldbackground=theme.BG2,
                        foreground=theme.FG, rowheight=30, borderwidth=0)
        style.configure("Runs.Treeview.Heading", background=theme.BG3, foreground=theme.FG,
                        font=("Segoe UI", 9, "bold"), padding=5)
        style.map("Runs.Treeview", background=[("selected", theme.ACCENT)],
                  foreground=[("selected", theme.BG)])
        if self.active != "Packaging":
            for label, color in [("Verified", theme.GREEN), ("Review", theme.YELLOW),
                                 ("Failed", theme.RED), ("Unchecked", theme.FG)]:
                self.tree.tag_configure(label, foreground=color)

    def show(self, page):
        if self.active != "Packaging" and self.active:
            self.remember()
        self.request = None
        self.active = page
        self.package.pack_forget()
        self.body.pack_forget()
        for child in self.body.winfo_children():
            child.destroy()
        if page == "Packaging":
            self.package.pack(fill="both", expand=True)
            self.colors()
            return
        self.body.pack(fill="both", expand=True, padx=18, pady=12)
        top = tk.Frame(self.body, bg=theme.BG)
        top.pack(fill="x")
        tk.Label(top, text=page, font=("Segoe UI", 18, "bold"), fg=theme.WHITE,
                 bg=theme.BG).pack(side="left")
        if page == "Dashboard":
            from recovery_dialog import open_recovery
            ttk.Button(top, text="Recovery", command=lambda: open_recovery(self)).pack(side="right", padx=6)
            ttk.Button(top, text="Set case details", command=self.case_details).pack(side="right")
            ttk.Button(top, text="Complete case", command=lambda: case_action(self.app)).pack(side="right", padx=8)
            self.graph = tk.Canvas(self.body, height=104, bg=theme.BG2, highlightthickness=0)
            self.graph.pack(fill="x", pady=(10, 0))
            self.graph.bind("<Configure>", lambda _: self.draw())
        if page == "Verification":
            ttk.Button(top, text="Verify delivery", command=lambda: case_action(self.app, True)).pack(side="right")
            ttk.Label(self.body, text="Recorded content checks only. Use job history to reverify. Signer identity is unchecked.").pack(anchor="w")
        if page == "Chain of custody":
            ttk.Button(top, text="Signed custody", command=self.signed).pack(side="right")
            ttk.Button(top, text="Add unsigned note", command=self.record).pack(side="right", padx=8)
            ttk.Label(self.body, text="Timeline shows unsigned notes. Open Signed custody for signature verification and export.").pack(anchor="w")
        bar = ttk.Frame(self.body)
        bar.pack(fill="x", pady=(12, 6))
        ttk.Label(bar, text="Case, evidence or run").pack(side="left")
        search = ttk.Entry(bar, textvariable=self.query, width=24)
        search.pack(side="left", padx=8)
        search.bind("<Return>", lambda _: self.page(0))
        for label, action in [("Search", lambda: self.page(0)), ("Refresh", self.refresh),
                              ("Open in history", self.history)]:
            ttk.Button(bar, text=label, command=action).pack(side="left", padx=2)
        self.filter_name = "All"
        self.offset = 0
        strip = ttk.Frame(self.body)
        strip.pack(fill="x", pady=(0, 4))
        self.filters = {}
        for label in FILTERS:
            button = ttk.Button(strip, text=label, command=lambda key=label: self.filter_by(key))
            button.pack(side="left", fill="x", expand=True, padx=2)
            self.filters[label] = button
        self.summary = ttk.Label(self.body)
        self.summary.pack(anchor="w", pady=(0, 6))
        footer = ttk.Frame(self.body)
        footer.pack(side="bottom", fill="x", pady=6)
        ttk.Button(footer, text="Previous", command=lambda: self.page(-1)).pack(side="left")
        ttk.Button(footer, text="Next", command=lambda: self.page(1)).pack(side="left", padx=4)
        self.range = ttk.Label(footer)
        self.range.pack(side="right")
        box = ttk.Frame(self.body)
        box.pack(side="bottom", fill="x", pady=(6, 0))
        self.detail = tk.Text(box, height=8 if page == "Chain of custody" else 4, wrap="word",
                              bg=theme.BG2, fg=theme.FG, font=("Segoe UI", 10), relief="flat",
                              padx=10, pady=6, state="disabled")
        scroll = ttk.Scrollbar(box, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.detail.pack(fill="x", expand=True)
        frame = ttk.Frame(self.body)
        frame.pack(fill="both", expand=True)
        cols = ["Case ID", "Evidence ID", "Item", "Run status", "Integrity", "Last check", "Started UTC"]
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse",
                                 style="Runs.Treeview", height=5)
        for key, width in zip(cols, (102, 102, 150, 112, 98, 98, 160)):
            self.tree.heading(key, text=key)
            self.tree.column(key, width=width, minwidth=70)
        scroll = ttk.Scrollbar(frame, command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.details)
        self.tree.bind("<Double-1>", self.history)
        self.tree.bind("<Return>", self.history)
        self.colors()
        self.refresh()

    def remember(self):
        if self.tree.selection():
            self.selected = self.tree.selection()[0]

    def filter_by(self, name):
        self.filter_name = name
        self.selected = None
        self.page(0)

    def page(self, delta):
        self.offset = max(0, self.offset + delta * 50) if delta else 0
        self.refresh()

    def refresh(self):
        self.remember()
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        self.range.configure(text="")
        self.write("No run selected.")
        self.summary.configure(text="Searching local history…")
        for label, button in self.filters.items():
            button.configure(text=label, state="normal")
        for widget in self.range.master.winfo_children():
            if isinstance(widget, ttk.Button):
                widget.configure(state="disabled")
        self.request = (object(), self.query.get().strip(), self.filter_name, self.offset)
        if not self.loading:
            self._start_search()

    def _start_search(self):
        self.loading = True
        threading.Thread(target=_load_page, args=(self.request, self.results), daemon=True).start()
        self.app.after(25, self._poll_search)

    def _poll_search(self):
        try:
            request, payload, error = self.results.get_nowait()
        except queue.Empty:
            self.app.after(25, self._poll_search)
            return
        self.loading = False
        # Coalesce rapid changes into one follow-up query. Page navigation
        # invalidates the old request even if the search text is unchanged.
        if request is not self.request:
            if self.request is not None:
                self._start_search()
            return
        if error:
            self.selected = None
            self.summary.configure(text=f"History unavailable • {error}")
            return
        self.store, rows, totals, self.offset = payload
        total = totals[self.filter_name]
        self.rows = {r["run_id"]: r for r in rows}
        counts = [disposition(r) for r in rows]
        for label, button in self.filters.items():
            button.configure(text=f"{label}  {totals[label]:,}", state="disabled" if label == self.filter_name else "normal")
        self.summary.configure(text=f"{self.filter_name}  •  {total:,} matches  •  Incomplete runs also count toward their check status.")
        self.range.configure(text=f"{self.offset + bool(rows)}–{self.offset + len(rows)} of {total} runs")
        for widget in self.range.master.winfo_children():
            if isinstance(widget, ttk.Button):
                enabled = self.offset > 0 if widget.cget("text") == "Previous" else self.offset + len(rows) < total
                widget.configure(state="normal" if enabled else "disabled")
        for row, label in zip(rows, counts):
            self.tree.insert("", "end", iid=row["run_id"], tags=(label,), values=(
                row["case_id"], row["evidence_id"], row["case_name"], row["status"], label,
                row["last_check"] or "—", row["started_utc"][:19].replace("T", " ")))
        if rows:
            rid = self.selected if self.selected in self.rows else rows[0]["run_id"]
            self.tree.selection_set(rid)
            self.tree.focus(rid)
            self.tree.see(rid)
            self.details()
        else:
            self.selected = None
            self.write("No matching jobs. Start a package or import prior runs from Job history.")

    def write(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def details(self, *_):
        self.remember()
        row = self.rows.get(self.selected)
        if not row:
            return
        lines = [f"{row['case_name']}    •    Run {self.selected}"]
        if self.active == "Chain of custody":
            try:
                lines.extend(f"{stamp}    {kind}    {info}" for stamp, kind, info in timeline(self.store, row))
            except sqlite3.Error as exc:
                lines.append(f"Timeline unavailable • {exc}")
        else:
            lines.extend([f"Archive check  {row['verification'] or '—'}     Member check  {row['content_verification'] or '—'}",
                          f"Manifest SHA-256  {row['manifest_sha256'] or 'unavailable'}", row["archive_path"]])
        self.write("\n".join(lines))

    def history(self, *_):
        self.remember()
        self.app._open_job_history()
        window = self.app._history_window
        if self.selected in self.rows and not (window.worker and window.worker.is_alive()):
            window.filter.set("All")
            window.query.set(self.selected)
            if window._search_timer:
                window.after_cancel(window._search_timer)
            window.offset = 0
            window.refresh()
            if window.tree.exists(self.selected):
                window.tree.selection_set(self.selected)
                window.tree.see(self.selected)

    def signed(self):
        from custody_dialog import custody_dialog
        selected = self.tree.selection()
        row = self.rows.get(selected[0]) if selected else None
        if not row or not row["finished_utc"] or not row["manifest_sha256"]:
            messagebox.showinfo("Signed custody", "Select a finished run with a manifest.", parent=self.app)
            return
        custody_dialog(self.app, self.store, row)

    def record(self):
        self.remember()
        row = self.rows.get(self.selected)
        if not row or not row["finished_utc"] or not row["manifest_sha256"]:
            messagebox.showinfo("Custody", "Select a finished run with a manifest digest.", parent=self.app)
            return
        dialog = tk.Toplevel(self.app)
        dialog.title("Record local custody transfer")
        dialog.transient(self.app)
        ttk.Label(dialog, text=f"{row['case_name']}   •   {row['case_id']}   •   {row['evidence_id']}\n{row['run_id']}",
                  wraplength=480).pack(padx=18, pady=12)
        entries = []
        for label in ("Released by", "Received by", "Purpose / location"):
            ttk.Label(dialog, text=label).pack(anchor="w", padx=18)
            entry = ttk.Entry(dialog, width=52)
            entry.pack(padx=18, pady=(2, 9))
            entries.append(entry)

        def save():
            try:
                transfer(self.store, row["run_id"], *(entry.get() for entry in entries))
            except (ValueError, sqlite3.Error) as exc:
                messagebox.showerror("Transfer not saved", str(exc), parent=dialog)
                return
            dialog.destroy()
            self.details()
            self.detail.see("end")

        ttk.Button(dialog, text="Append local record", command=save).pack(pady=14)
        dialog.grab_set()
        entries[0].focus_set()

    def tick(self):
        if self.last_theme != theme.current_theme_name:
            self.colors()
        running = self.app._thread and self.app._thread.is_alive()
        history = getattr(self.app, "_history_window", None)
        intake = getattr(self.app, "_intake_window", None)
        busy = bool(running or any(getattr(win, "worker", None) and win.worker.is_alive()
                                   for win in (history, intake)))
        if self.was_busy and not busy and self.active != "Packaging":
            self.refresh()
        self.was_busy = busy
        self.live.configure(text="Packaging workspace\n" + self.app._status_var.get() if running else "Local workspace")
        if self.active == "Dashboard":
            try:
                import psutil
                cpu = psutil.cpu_percent()
                ram = psutil.virtual_memory().percent
                disk = psutil.disk_io_counters()
                current = (time.monotonic(), disk.read_bytes, disk.write_bytes) if disk else None
                self.samples.append((cpu if self.primed else None, ram,
                                     *(rates(self.previous, current) if current else (None, None))))
                self.primed = True
                self.previous = current
            except (ImportError, OSError, RuntimeError, AttributeError):
                self.primed = False
                self.samples.append((None,) * 4)
                self.previous = None
            self.draw()
        else:
            self.previous = None
            self.primed = False
            self.samples.clear()
        self.app.after(1000, self.tick)

    def draw(self):
        c = self.graph
        c.configure(bg=theme.BG2)
        c.delete("all")
        width = c.winfo_width() / 4
        for i, (name, color) in enumerate(zip(("System CPU", "System memory", "Disk read • system", "Disk write • system"),
                                              (theme.ACCENT, theme.PURPLE, theme.GREEN, theme.YELLOW))):
            values = [s[i] for s in self.samples]
            x = i * width + 12
            c.create_text(x, 17, text=name, anchor="w", fill=theme.FG2, font=("Segoe UI", 9))
            value = "Unavailable" if not values or values[-1] is None else (
                f"{values[-1]:.1f}" + ("%" if i < 2 else " MiB/s"))
            c.create_text(x, 40, text=value, anchor="w", fill=theme.WHITE, font=("Segoe UI", 12, "bold"))
            peak = 100 if i < 2 else max([1] + [v for v in values if v is not None])
            c.create_line(x, 93, x + width - 24, 93, fill=theme.BORDER)
            prev = None
            for n, v in enumerate(values):
                point = (x + (60 - len(values) + n) * (width - 24) / 59, 92 - 36 * v / peak) if v is not None else None
                if point and prev:
                    c.create_line(*prev, *point, fill=color, width=2)
                prev = point
