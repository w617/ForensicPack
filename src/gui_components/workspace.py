"""Local examiner workspace. Original package controls stay alive across navigation."""
import json
import shutil
import queue
from gui_components.overview import draw_overview, draw_checks, icon
import threading
import sqlite3
import time
import tkinter as tk
from collections import deque
from tkinter import ttk, messagebox

from gui_components.themes import theme
from gui_components.design import BODY, STRONG, SMALL, FACE, MONO, status_color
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


SPECIAL_PAGES = ("Packaging", "Operations center", "Transfers", "Scheduler")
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
                    {latest} AS last_check FROM runs {matches}"""  # nosec B608
        args = {"term": pattern, "label": selected, "offset": offset}
        totals = dict.fromkeys(FILTERS, 0)
        for label, count, incomplete in db.execute(
                f"""SELECT {category}, count(*), sum(status='running/incomplete')
                    FROM ({source}) GROUP BY 1""", args):  # nosec B608
            totals[label] = count
            totals["All"] += count
            totals["Incomplete"] += incomplete
        if offset >= totals[selected]:
            return [], totals
        predicate = {"All": "", "Incomplete": "WHERE status='running/incomplete'"}.get(
            selected, f"WHERE {category}=:label")  # nosec B608
        page = dict(db.execute(f"""SELECT run_id,last_check FROM ({source}) {predicate}
                         ORDER BY started_utc DESC,run_id DESC LIMIT 50 OFFSET :offset""", args))  # nosec B608
        rows = {}
        if page:
            params = ",".join("?" for _ in page)
            for row in db.execute(f"SELECT * FROM runs WHERE run_id IN ({params})", tuple(page)):  # nosec B608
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
        # Display stored claims, never infer signature trust from a database row.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='signed_custody'").fetchone():
            for seq, raw in db.execute("SELECT sequence,envelope FROM signed_custody WHERE run_id=? ORDER BY sequence", (rid,)):
                try:
                    event = json.loads(raw)["event"]
                    stamp = event["recorded_utc"]
                    if (event["run_id"] != rid or event["sequence"] != seq or not isinstance(stamp, str)
                            or event["manifest_sha256"] != row["manifest_sha256"].lower()):
                        raise ValueError("Binding mismatch")
                    from signed_custody import fields
                    sender, receiver, purpose = fields(event["sender"], event["recipient"], event["purpose"])
                    events.append((stamp, f"Signed record {seq} · signature unchecked",
                                   f"{sender} → {receiver}   •   {purpose}"))
                except (AttributeError, KeyError, ValueError, TypeError, RecursionError):
                    events.append(("", "Invalid custody record", f"Check signed record {seq} before relying on it."))
    return sorted(events, key=lambda event: event[0])


def event_color(kind, value):
    if kind == "Invalid custody record" or (kind in ("Run closed", "Reverification") and value.lower().startswith("fail")):
        return theme.RED
    if kind == "Reverification" and value.lower() == "pass":
        return theme.GREEN
    if kind == "Manual transfer" or kind.startswith("Signed record") or kind == "Reverification":
        return theme.YELLOW
    return theme.ACCENT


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
        try:
            usage = shutil.disk_usage(store.path.parent)
        except OSError:
            usage = None
        results.put((request, (store, rows, totals, offset, usage), None))
    except Exception as exc:
        results.put((request, None, str(exc) or type(exc).__name__))


def _latest_alert(results):
    """Avoid blocking Tk while a scheduler transaction holds the database."""
    try:
        from schedule_history import reports
        rows = reports(None, limit=1, reviews_only=True)
        results.put(rows[0]["id"] if rows else 0)
    except (sqlite3.Error, ValueError, OSError, KeyError):
        results.put(-1)


class Workspace:
    def __init__(self, app):
        self.app = app
        self.totals, self.usage = {}, None
        self.expanded = False
        self.rows = {}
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
        self.review_id = None
        self.notify_after = 0
        self.alerts = queue.SimpleQueue()
        self.alert_check = False
        self.review_pending = False
        self.rail = tk.Frame(app, bg=theme.BG2)
        self.rail.pack(side="left", fill="y")
        self.package = tk.Frame(app, bg=theme.BG)
        self.body = tk.Frame(app, bg=theme.BG)
        self.rail_title = tk.Label(self.rail, text="WORKSPACE", font=(FACE, 10, "bold"),
                                   bg=theme.BG2, fg=theme.FG2)
        self.rail_title.pack(anchor="w", padx=18, pady=(18, 8))
        for title, action in [
            ("Dashboard", lambda: self.show("Dashboard")),
            ("Packaging", lambda: self.show("Packaging")),
            ("Evidence browser", app._open_intake),
            ("Job history", app._open_job_history),
            ("Verification", lambda: self.show("Verification")),
            ("Chain of custody", lambda: self.show("Chain of custody")),
            ("Transfers", lambda: self.show("Transfers")),
            ("Scheduler", lambda: self.show("Scheduler")),
            ("Storage activity", lambda: monitor(app)),
            ("Operations center", lambda: self.show("Operations center")),
        ]:
            if title == "Transfers":
                ttk.Separator(self.rail).pack(fill="x", padx=14, pady=12)
            btn = tk.Button(self.rail, text=title, anchor="w", relief="flat", bd=0, padx=15, pady=8,
                            highlightthickness=0, width=17, font=BODY, command=action, cursor="hand2")
            btn.pack(fill="x", padx=5, pady=2)
            self.buttons[title] = btn
        self.live = tk.Label(self.rail, bg=theme.BG2, fg=theme.FG2, wraplength=145,
                             justify="left", font=(FACE, 10))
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

        ttk.Button(dialog, text="Apply and open packaging", style="Accent.TButton", command=apply).pack(pady=12)
        dialog.grab_set()
        fields["Case ID"].focus_set()

    def colors(self):
        self.last_theme = theme.current_theme_name
        self.rail.configure(bg=theme.BG2)
        self.rail_title.configure(fg=theme.FG2, bg=theme.BG2)
        for index, (title, button) in enumerate(self.buttons.items()):
            button.glyph = icon(button, index, theme.ACCENT if title == self.active else theme.FG2)
            button.configure(image=button.glyph, compound="left", width=180, text="  " + title,
                             font=STRONG if title == self.active else BODY)
            button.configure(bg=theme.BG3 if title == self.active else theme.BG2,
                             fg=theme.ACCENT if title == self.active else theme.FG,
                             activebackground=theme.BG3, activeforeground=theme.ACCENT)
        style = ttk.Style(self.app)
        style.configure("Runs.Treeview", background=theme.BG2, fieldbackground=theme.BG2,
                        foreground=theme.FG, font=BODY, borderwidth=0)
        style.configure("Runs.Treeview.Heading", background=theme.BG3, foreground=theme.FG,
                        font=(FACE, 10, "bold"), padding=(6, 9))
        style.map("Runs.Treeview", background=[("selected", theme.BORDER)],
                  foreground=[("selected", theme.WHITE)])
        if self.active not in SPECIAL_PAGES:
            self.dots = {}
            for name in ("Verified", "Review", "Failed", "Unchecked"):
                dot = tk.PhotoImage(master=self.tree, width=19, height=14)
                for y, pad in enumerate((3, 2, 1, 0, 0, 0, 0, 1, 2, 3)):
                    dot.put(status_color(name), to=(2+pad, y+2, 12-pad, y+3))
                self.dots[name] = dot
                self.tree.tag_configure(name, image=dot)
            self.paint_filters()
            if self.track:
                self.draw_track()

    def paint_filters(self):
        for key, button in self.filters.items():
            button.configure(style="Current.Filter.TButton" if self.filter_name == key else "Filter.TButton")

    def clear_query(self):
        self.query.set("")
        self.page(0)

    def toggle_stats(self, *_):
        self.expanded = not self.expanded
        self.draw()
        self.graph.configure(height=120 if self.expanded else 40)
        return "break"

    def show(self, page):
        if self.active not in SPECIAL_PAGES and self.active:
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
        if page in ("Transfers", "Scheduler"):
            self.body.unbind("<Configure>")
            if page == "Transfers":
                from gui_components.transfers_window import TransfersWindow
                self.transfers = TransfersWindow(self.body, self.app, self.selected)
            else:
                from gui_components.scheduler_window import scheduler_workspace
                self.scheduler = scheduler_workspace(self.body, self.app)
                self.review_pending = False
            self.colors()
            return
        if page == "Operations center":
            from gui_components.enterprise_window import enterprise_workspace
            self.body.unbind("<Configure>")
            self.enterprise = enterprise_workspace(self.body, self.app)
            self.colors()
            return
        top = ttk.Frame(self.body)
        top.pack(fill="x", pady=(1, 9))
        ttk.Label(top, text=page, style="Title.TLabel").pack(side="left")
        self.body.unbind("<Configure>")
        if page == "Dashboard":
            from recovery_dialog import open_recovery
            ttk.Button(top, text="Open packaging", style="Accent.TButton",
                       command=lambda: self.show("Packaging")).pack(side="right")
            actions = ttk.Menubutton(top, text="Case actions")
            actions.pack(side="right", padx=8)
            menu = tk.Menu(actions, tearoff=False)
            menu.add_command(label="Set case details…", command=self.case_details)
            menu.add_command(label="Complete case…", command=lambda: case_action(self.app))
            menu.add_command(label="Recovery…", command=lambda: open_recovery(self))
            actions.configure(menu=menu)
        elif page == "Verification":
            ttk.Button(top, text="Verify delivery", style="Accent.TButton",
                       command=lambda: case_action(self.app, True)).pack(side="right")
            ttk.Label(self.body, style="Muted.TLabel",
                      text="Recorded checks only. Reverify from job history. Signer identity is unchecked.").pack(anchor="w")
        else:
            ttk.Button(top, text="Signed custody", style="Accent.TButton", command=self.signed).pack(side="right")
            ttk.Button(top, text="Add unsigned note", command=self.record).pack(side="right", padx=8)
            ttk.Label(self.body, style="Muted.TLabel",
                      text="Local records in UTC. Use Signed custody to verify signatures and export the signed chain.").pack(anchor="w")
        if page in ("Dashboard", "Verification"):
            height = (120 if self.expanded else 40) if page == "Dashboard" else 78
            self.graph = tk.Canvas(self.body, height=height, bg=theme.BG, highlightthickness=0)
            self.graph.pack(fill="x", pady=(2, 10))
            self.graph.bind("<Configure>", lambda _: self.draw())
            if page == "Dashboard":
                self.graph.configure(cursor="hand2", takefocus=True, highlightthickness=1,
                                     highlightbackground=theme.BG, highlightcolor=theme.ACCENT)
                for event in ("<Button-1>", "<Return>", "<space>"):
                    self.graph.bind(event, self.toggle_stats)

        def fulltext():
            from gui_components.search_window import search_window
            search_window(self.app)

        bar = ttk.Frame(self.body)
        bar.pack(fill="x", pady=(6, 8))
        ttk.Label(bar, text="Find a run").pack(side="left")
        search = ttk.Entry(bar, textvariable=self.query, width=12)
        search.pack(side="left", fill="x", expand=True, padx=(10, 6), ipady=2)
        search.bind("<Return>", lambda _: self.page(0))
        search.bind("<Escape>", lambda _: self.clear_query())
        for label, action in [("Search", lambda: self.page(0)), ("Clear", self.clear_query),
                              ("Full-text search", fulltext), ("Refresh", self.refresh)]:
            ttk.Button(bar, text=label, command=action).pack(side="left", padx=(4, 0))
        self.filter_name = "All"
        self.offset = 0
        strip = ttk.Frame(self.body)
        strip.pack(fill="x", pady=(0, 4))
        self.filters = {}
        for n, label in enumerate(FILTERS):
            strip.columnconfigure(n, weight=1)
            button = ttk.Button(strip, text=label, style="Filter.TButton", command=lambda key=label: self.filter_by(key))
            button.grid(row=0, column=n, sticky="ew", padx=1)
            self.filters[label] = button
        footer = ttk.Frame(self.body)
        footer.pack(side="bottom", fill="x", pady=(8, 0))
        self.summary = ttk.Label(footer, style="Muted.TLabel", wraplength=420)
        self.summary.pack(side="left")
        self.next = ttk.Button(footer, text="Next", command=lambda: self.page(1))
        self.next.pack(side="right")
        self.prev = ttk.Button(footer, text="Previous", command=lambda: self.page(-1))
        self.prev.pack(side="right", padx=5)
        self.range = ttk.Label(footer, style="Muted.TLabel")
        self.range.pack(side="right", padx=10)
        self.split = ttk.PanedWindow(self.body, orient="vertical")
        self.split.pack(fill="both", expand=True)
        frame = ttk.Frame(self.split)
        box = ttk.Frame(self.split)
        self.split.add(frame, weight=3)
        self.split.add(box, weight=2 if page == "Chain of custody" else 1)
        header = ttk.Frame(box)
        header.pack(fill="x", pady=(4, 6))
        ttk.Label(header, text="Custody timeline" if page == "Chain of custody" else "Selected evidence",
                  style="Heading.TLabel").pack(side="left")
        self.open_run = ttk.Button(header, text="Open in history", command=self.history)
        self.open_run.pack(side="right")
        self.track = None
        if page == "Chain of custody":
            self.track = tk.Canvas(box, width=34, bg=theme.BG2, highlightthickness=0)
            self.track.pack(side="left", fill="y")
        self.detail = tk.Text(box, height=7 if self.track else 5, width=20, wrap="word",
                              bg=theme.BG2, fg=theme.FG, font=BODY, relief="flat",
                              padx=6 if self.track else 14, pady=9, state="disabled", spacing1=2 if self.track else 6)
        if not self.track:
            self.detail.configure(tabs=(self.detail.tk.call("font", "measure", SMALL, "Manifest SHA-256     "),))
        scroll = ttk.Scrollbar(box, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        if self.track:
            self.detail.configure(yscrollcommand=lambda *args: (scroll.set(*args), self.draw_track()))
            self.detail.bind("<Configure>", self.draw_track)
        scroll.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=("item", "case", "evidence", "started"),
                                 show="tree headings", selectmode="browse", style="Runs.Treeview", height=3)
        for key, title, width in (("#0", "Integrity", 129), ("item", "Evidence item", 209),
                                  ("case", "Case ID", 127), ("evidence", "Evidence ID", 124),
                                  ("started", "Started (UTC)", 177)):
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=width, minwidth=85, stretch=key != "#0")
        self.empty = ttk.Label(frame, text="", anchor="center", style="Empty.TLabel")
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
        if self.active in SPECIAL_PAGES:
            return
        self.remember()
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        self.range.configure(text="")
        self.open_run.state(["disabled"])
        self.empty.place_forget()
        self.write("No run selected.")
        self.totals = {}
        self.draw()
        self.summary.configure(text="Searching local history…")
        self.paint_filters()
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
            self.summary.configure(text="History unavailable")
            self.write(error)
            return
        self.store, rows, totals, self.offset, self.usage = payload
        self.totals = totals
        self.draw()
        total = totals[self.filter_name]
        self.rows = {r["run_id"]: r for r in rows}
        counts = [disposition(r) for r in rows]
        for label, button in self.filters.items():
            button.configure(text=f"{label}  {totals[label]:,}", state="disabled" if label == self.filter_name else "normal")
        self.summary.configure(text="Also included in Review or Failed." if self.filter_name == "Incomplete"
                               else "Search by case, evidence, item, archive or run ID.")
        self.range.configure(text=f"{self.offset + bool(rows)}–{self.offset + len(rows)} of {total:,}")
        self.prev.configure(state="normal" if self.offset else "disabled")
        self.next.configure(state="normal" if self.offset + len(rows) < total else "disabled")
        for row, label in zip(rows, counts):
            self.tree.insert("", "end", iid=row["run_id"], text=label, tags=(label,), values=(
                row["case_name"], row["case_id"] or "—", row["evidence_id"] or "—",
                row["started_utc"][:19].replace("T", " ")))
        if rows:
            rid = self.selected if self.selected in self.rows else rows[0]["run_id"]
            self.tree.selection_set(rid)
            self.tree.focus(rid)
            self.tree.see(rid)
            self.details()
        else:
            self.selected = None
            self.draw()
            filtered = self.filter_name != "All" or self.request[1]
            self.empty.configure(text="No matching runs" if filtered else "No packages recorded yet")
            self.empty.place(relx=.5, rely=.6, anchor="center")
            self.write("Change the filter or clear the search." if filtered else
                       "Open Packaging to create a package, or import prior runs from Job history.")

    def write(self, text):
        self.nodes = []
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def draw_track(self, *_):
        if not self.track or not self.track.winfo_exists():
            return
        self.track.delete("all")
        nodes = getattr(self, "nodes", ())
        if not nodes:
            return
        visible = []
        for n, (index, kind, value) in enumerate(nodes):
            info = self.detail.dlineinfo(index)
            if info:
                visible.append((n, info[1] + info[4] - 5, event_color(kind, value)))
        if visible:
            start = visible[0][1] if visible[0][0] == 0 else 0
            end = visible[-1][1] if visible[-1][0] == len(nodes)-1 else self.track.winfo_height()
            self.track.create_line(18, start, 18, end, fill=theme.BORDER, width=2)
            for _, y, color in visible:
                self.track.create_oval(12, y-6, 24, y+6, fill=color, outline=theme.BG2, width=2)

    def details(self, *_):
        self.remember()
        row = self.rows.get(self.selected)
        if not row:
            return
        self.open_run.state(["!disabled"])
        self.draw()
        label = disposition(row)
        d = self.detail
        self.nodes = []
        d.configure(state="normal")
        d.delete("1.0", "end")
        d.tag_configure("heading", foreground=theme.WHITE, font=STRONG)
        d.tag_configure("result", foreground=status_color(label), font=STRONG)
        d.tag_configure("field", foreground=theme.FG2, font=SMALL)
        d.tag_configure("digest", foreground=theme.FG, font=MONO)
        d.tag_configure("event", foreground=theme.WHITE, font=STRONG, spacing1=9)
        d.tag_configure("note", foreground=theme.FG, spacing3=6)
        d.insert("end", row["case_name"], "heading")
        d.insert("end", f"     {label}     ", "result")
        d.insert("end", f"Run status  {row['status']}", "field")
        if self.active == "Chain of custody":
            d.insert("end", f"     Run ID  {self.selected}\n", "field")
            try:
                for stamp, kind, info in timeline(self.store, row):
                    self.nodes.append((d.index("end-1c"), kind, info))
                    d.insert("end", kind if kind != "Manual transfer" else "Transfer note · unsigned", "event")
                    d.insert("end", "     " + (stamp or "Timestamp unavailable") + "\n", "field")
                    d.insert("end", info + "\n", "note")
            except sqlite3.Error as exc:
                d.insert("end", str(exc))
        else:
            d.insert("end", "\nCase ID\t", "field")
            d.insert("end", row["case_id"] or "—")
            d.insert("end", "        Evidence ID    ", "field")
            d.insert("end", row["evidence_id"] or "—")
            d.insert("end", "\nAt packaging\t", "field")
            d.insert("end", f"Structure  {row['verification'] or '—'}        Members  {row['content_verification'] or '—'}")
            d.insert("end", "        Latest check    ", "field")
            d.insert("end", row["last_check"] or "Not run")
            for key, value in (("Manifest SHA-256", row["manifest_sha256"]), ("Archive", row["archive_path"]),
                               ("Run ID", self.selected)):
                d.insert("end", "\n" + key + "\t", "field")
                d.insert("end", value or "Unavailable", "path" if key == "Archive" else "digest")
        d.configure(state="disabled")
        if self.track:
            self.draw_track()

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
        window = custody_dialog(self.app, self.store, row)
        if window is not None:
            window.bind("<Destroy>", lambda e: self.refresh() if e.widget is window and
                        self.active == "Chain of custody" and self.app.winfo_exists() else None, add="+")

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
        if self.was_busy and not busy and self.active not in SPECIAL_PAGES:
            self.refresh()
        self.was_busy = busy
        if not self.alert_check and self.notify_after <= time.monotonic():
            self.notify_after = time.monotonic() + 15
            self.alert_check = True
            threading.Thread(target=_latest_alert, args=(self.alerts,), daemon=True).start()
        if not self.alerts.empty():
            self.alert_check = False
            latest = self.alerts.get_nowait()
            if latest and latest != self.review_id:
                self.review_id = latest
                self.review_pending = self.active != "Scheduler"
        session = getattr(self.app, "transfer_session", None)
        if session and session.running:
            text, color = "Transfer in progress", theme.ACCENT
        elif session and session.failed and self.active != "Transfers":
            text, color = "Review Transfers", theme.RED
        elif self.review_pending:
            text, color = "Review Scheduler", theme.YELLOW
        else:
            text = self.app._status_var.get() if running else "Local workspace"
            color = theme.FG2
        self.live.configure(text=text, fg=color)
        if self.active in ("Dashboard", "Verification"):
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
        if self.active == "Verification":
            draw_checks(self.graph, self.rows.get(self.selected))
        elif self.active == "Dashboard":
            draw_overview(self.graph, self.totals, self.usage, self.samples)
