"""Local examiner workspace. Original package controls stay alive across navigation."""
import json
import shutil
import queue
import threading
import sqlite3
import time
import tkinter as tk
from collections import deque
from tkinter import ttk, messagebox

from gui_components.themes import theme
from gui_components.overview import draw_overview, draw_checks
from gui_components.icons import glyph
from gui_components.sidebar import Sidebar, set_icon, hint
from gui_components.settings_window import ProjectLinks, open_settings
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


def _scroll_when_needed(scroll, content):
    def adjust(first, last):
        scroll.set(first, last)
        if float(first) <= 0 and float(last) >= 1:
            scroll.pack_forget()
        elif not scroll.winfo_manager() and content.winfo_manager():
            scroll.pack(side="right", fill="y", before=content)
    return adjust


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
        self.offset = 0
        self.query = tk.StringVar(app)
        self._typing = None
        self.query.trace_add("write", self._hint)
        self.shortcut = "Cmd" if app.tk.call("tk", "windowingsystem") == "aqua" else "Ctrl"
        app.bind("<Command-f>" if self.shortcut == "Cmd" else "<Control-f>", self._find, add="+")
        self.selected = None
        self.last_theme = None
        self.review_id = None
        self.notify_after = 0
        self.alerts = queue.SimpleQueue()
        self.alert_check = False
        self.review_pending = False
        from drive_health_dialog import open_drive_health
        from gui_components.review_centers import Exceptions, Filesystems, open_center
        self.package = tk.Frame(app, bg=theme.BG)
        self.body = tk.Frame(app, bg=theme.BG)
        self.page_icons = {}
        self.rail = Sidebar(app, [
            ("Dashboard", lambda: self.show("Dashboard")),
            ("Packaging", lambda: self.show("Packaging")),
            ("Evidence browser", app._open_intake),
            ("Job history", app._open_job_history),
            ("Verification", lambda: self.show("Verification")),
            ("Chain of custody", lambda: self.show("Chain of custody")),
            ("Drive health", lambda: open_drive_health(app)),
            ("Filesystems", lambda: open_center(app, Filesystems)),
            ("Exceptions", lambda: open_center(app, Exceptions)),
            ("Transfers", lambda: self.show("Transfers")),
            ("Scheduler", lambda: self.show("Scheduler")),
            ("Storage activity", lambda: monitor(app)),
            ("Operations center", lambda: self.show("Operations center")),
        ], settings_command=lambda: open_settings(app))
        self.buttons = self.rail.buttons

    def toggle_menu(self):
        self.rail.toggle()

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
        self.rail.colors(self.active)
        style = ttk.Style(self.app)
        style.configure("Runs.Treeview", background=theme.BG2, fieldbackground=theme.BG2,
                        foreground=theme.FG, font=BODY, borderwidth=0, indent=8,
                        rowheight=max(42, self.app.tk.call("font", "metrics", BODY, "-linespace") + 18))
        style.layout("Runs.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Runs.Treeview.Cell", padding=(6, 0))
        style.configure("Runs.Treeview.Heading", background=theme.BG3, foreground=theme.FG2,
                        font=(FACE, 10, "bold"), padding=(6, 8))
        style.map("Runs.Treeview", background=[("selected", theme.get_color("TINT"))],
                  foreground=[("selected", theme.WHITE)])
        if self.active not in SPECIAL_PAGES:
            for widget, key in self.page_icons.items():
                set_icon(widget, key, "#ffffff" if key == "plus" else theme.FG2)
            if getattr(self.empty_icon, "_icon_key", None):
                set_icon(self.empty_icon, self.empty_icon._icon_key[0], theme.FG2, 36)
            self.dots = {}
            for name, mark in (("Verified", "check"), ("Review", "review"),
                               ("Failed", "failed"), ("Unchecked", "unchecked")):
                dot = self.dots[name] = glyph(self.tree, mark, status_color(name), 18)
                self.tree.tag_configure(name, image=dot)

            self.paint_filters()
            if self.track:
                self.draw_track()

    def paint_filters(self):
        for n, (key, button) in enumerate(self.filters.items()):
            count = self.totals.get(key, 0)
            caption = f"{key}  {count:,}" if count else key
            button.configure(text=caption, state="disabled" if key == self.filter_name else "normal")
            self.filter_menu.entryconfigure(n, label=caption)
            if key == self.filter_name:
                self.compact_filter.configure(text=caption)
            accent = key in ("Failed", "Review") and count
            style = f"{key}.Filter.TButton" if accent else "Filter.TButton"
            button.configure(style="Current.Filter.TButton" if self.filter_name == key else style)
            self.lines[key].configure(bg=theme.ACCENT if self.filter_name == key else theme.BG)

        self.app.after_idle(self._fit_filters)

    def _find(self, *_):
        if self.active and self.active not in SPECIAL_PAGES:
            self.search.focus_set()
            self.search.selection_range(0, "end")
            return "break"

    def _hint(self, *args):
        if self.active and self.active not in SPECIAL_PAGES:
            focused = self.app.focus_get() == self.search
            self.search_box.configure(highlightbackground=theme.ACCENT if focused else theme.BORDER)
            if self.query.get() or focused:
                self.hint.place_forget()
            else:
                self.hint.place(x=0, rely=.5, anchor="w")
            if self.query.get():
                self.key_hint.pack_forget()
                self.clear.pack(side="right")
            else:
                self.clear.pack_forget()
                self.key_hint.pack(side="right")
            if args and args[-1] == "write" and focused:
                self._stop_typing()
                self._typing = self.app.after(275, lambda: self.page(0))

    def _stop_typing(self):
        if self._typing:
            self.app.after_cancel(self._typing)
            self._typing = None

    def _toolbar(self):
        from gui_components.search_window import search_window
        self.filter_name = "All"
        self.offset = 0
        bar = tk.Frame(self.body, bg=theme.BG)
        bar.pack(fill="x", pady=(6, 10))
        self.filters = {}
        self.lines = {}
        strip = tk.Frame(bar, bg=theme.BG)
        strip.pack(side="left")
        compact = ttk.Menubutton(bar, width=-1)
        menu = tk.Menu(compact, tearoff=False)
        compact.configure(menu=menu)
        self.filter_menu = menu
        self.compact_filter = compact
        for n, name in enumerate(FILTERS):
            def choose(label=name):
                self.filter_by(label)
            button = ttk.Button(strip, text=name, style="Filter.TButton", command=choose)
            button.grid(row=0, column=n, sticky="ew", padx=(0, 7))
            line = tk.Frame(strip, height=2, bg=theme.BG)
            line.grid(row=1, column=n, sticky="ew", padx=(0, 7))
            self.filters[name] = button
            self.lines[name] = line
            menu.add_command(label=name, command=choose)

        def fit(*_):
            if not bar.winfo_exists():
                return
            room = bar.winfo_width() - sum(w.winfo_reqwidth()+4 for w in actions) - 12
            fits = room >= strip.winfo_reqwidth() + search_box.winfo_reqwidth()
            if not fits and not compact.winfo_manager():
                strip.pack_forget()
                compact.pack(side="left", before=search_box)
            elif fits and not strip.winfo_manager():
                compact.pack_forget()
                strip.pack(side="left", before=search_box)

        actions = []
        for key, tip, action in (("refresh", "Refresh", self.refresh),
                                 ("fulltext", "Full-text search", lambda: search_window(self.app))):
            button = ttk.Button(bar, style="Quiet.TButton", command=action)
            button.pack(side="right", padx=(4, 0))
            actions.append(button)
            self.page_icons[button] = key
            hint(button, tip)
        search_box = tk.Frame(bar, bg=theme.BG2, highlightbackground=theme.BORDER, highlightthickness=1)
        search_box.pack(side="right", padx=(8, 3))
        self.search_box = search_box
        self.submit = ttk.Button(search_box, style="Toolbar.TButton", command=lambda: self.page(0))
        self.submit.pack(side="left")
        self.page_icons[self.submit] = "search"
        hint(self.submit, "Search")
        self.search = search = tk.Entry(search_box, textvariable=self.query, font=BODY, bg=theme.BG2,
                                       fg=theme.FG, relief="flat", bd=0, highlightthickness=0, width=23)
        search.pack(side="left", fill="both", expand=True)
        self.hint = tk.Label(search, text="Search runs", anchor="w", bg=theme.BG2,
                             fg=theme.FG2, font=SMALL, cursor="xterm")
        self.hint.bind("<Button-1>", self._find)
        self.key_hint = tk.Label(search_box, text=f"{self.shortcut}+F", bg=theme.BG2,
                                 fg=theme.FG2, font=(FACE, 9), padx=8)
        self.key_hint.bind("<Button-1>", self._find)
        self.clear = ttk.Button(search_box, style="Toolbar.TButton", command=self.clear_query)
        self.page_icons[self.clear] = "close"
        hint(self.clear, "Clear search   Esc")
        search.bind("<FocusIn>", self._hint)
        search.bind("<FocusOut>", self._hint)
        self._hint()
        search.bind("<Return>", lambda _: self.page(0))
        search.bind("<Escape>", lambda _: self.clear_query())
        bar.bind("<Configure>", fit)
        strip.bind("<Configure>", fit)
        search_box.bind("<Configure>", fit)
        self._fit_filters = fit

    def _paginate(self, total, visible):
        show_pages = total > 50
        if show_pages:
            self.range.configure(text=f"{self.offset + 1:,}–{self.offset + visible:,} of {total:,}")
            for widget in (self.next, self.prev, self.range):
                widget.pack(side="right", padx=(6, 0))
            self.prev.configure(state="normal" if self.offset else "disabled")
            self.next.configure(state="normal" if self.offset + visible < total else "disabled")
        else:
            for widget in (self.next, self.prev, self.range):
                widget.pack_forget()
        self.summary.configure(text="Included in Review or Failed" if self.filter_name == "Incomplete" else "")
        if show_pages or self.filter_name == "Incomplete":
            self.footer.pack(side="bottom", before=self.split, fill="x", pady=(6, 0))
        else:
            self.footer.pack_forget()

    def clear_query(self):
        self.query.set("")
        self.page(0)

    def toggle_stats(self, *_):
        self.expanded = not self.expanded
        self._size_overview()
        return "break"

    def _size_overview(self, *_):
        if self.active == "Dashboard":
            height = 70 if self.body.winfo_height() < 690 else 96
            if self.expanded:
                height += 86
            if int(self.graph.cget("height")) != height:
                self.graph.configure(height=height)

    def show(self, page):
        self._stop_typing()
        if self.active not in SPECIAL_PAGES and self.active:
            self.remember()
        self.request = None
        self.active = page
        self.page_icons.clear()
        if getattr(self, "_resize_id", None):
            self.body.unbind("<Configure>", self._resize_id)
            self._resize_id = None
        self.package.pack_forget()
        self.body.pack_forget()
        for child in self.body.winfo_children():
            child.destroy()
        if page == "Packaging":
            self.package.pack(fill="both", expand=True)
            self.colors()
            return
        self.body.pack(fill="both", expand=True, padx=22, pady=18)
        if page in ("Transfers", "Scheduler"):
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
            self.enterprise = enterprise_workspace(self.body, self.app)
            self.colors()
            return
        top = ttk.Frame(self.body)
        top.pack(fill="x", pady=(2, 15))
        page_title = ttk.Label(top, text=page, style="Title.TLabel")
        page_title.pack(side="left")
        if page == "Dashboard":
            from recovery_dialog import open_recovery
            new = ttk.Button(top, text="New package", style="Accent.TButton", command=lambda: self.show("Packaging"))
            new.pack(side="right")
            self.page_icons[new] = "plus"
            actions = ttk.Menubutton(top, text="Case actions")
            actions.pack(side="right", padx=8)
            menu = tk.Menu(actions, tearoff=False)
            menu.add_command(label="Set case details…", command=self.case_details)
            menu.add_command(label="Complete case…", command=lambda: case_action(self.app))
            menu.add_command(label="Recovery…", command=lambda: open_recovery(self))
            actions.configure(menu=menu)
            self.links = links = ProjectLinks(top)
            links.pack(side="left", padx=(16, 0))

            def fit_credit(event):
                # Keep both destinations readable with the sidebar pinned or larger system fonts.
                needed = sum(w.winfo_reqwidth() for w in (page_title, links, actions, new)) + 32
                if event.width < needed:
                    links.pack_configure(side="bottom", before=page_title, anchor="w", padx=0)
                else:
                    links.pack_configure(side="left", after=actions, anchor="center", padx=(16, 0))

            top.bind("<Configure>", fit_credit)
        elif page == "Verification":
            ttk.Button(top, text="Verify delivery", style="Accent.TButton",
                       command=lambda: case_action(self.app, True)).pack(side="right")
            ttk.Label(self.body, style="Muted.TLabel",
                      text="Recorded results only. Signer identity unchecked.").pack(anchor="w", pady=(0, 6))
        else:
            ttk.Button(top, text="Signed custody", style="Accent.TButton", command=self.signed).pack(side="right")
            ttk.Button(top, text="Add unsigned note", command=self.record).pack(side="right", padx=8)
            ttk.Label(self.body, style="Muted.TLabel",
                      text="Local records in UTC. Verify signatures in Signed custody.").pack(anchor="w", pady=(0, 4))
        if page in ("Dashboard", "Verification"):
            height = (182 if self.expanded else 96) if page == "Dashboard" else 78
            self.graph = tk.Canvas(self.body, height=height, bg=theme.BG, highlightthickness=0)
            self.graph.pack(fill="x", pady=(2, 10))
            self.graph.bind("<Configure>", lambda _: self.draw())
            if page == "Dashboard":
                self._resize_id = self.body.bind("<Configure>", self._size_overview)
                self._size_overview()
                hint(self.graph, lambda: "Hide system charts" if self.expanded else "Show system charts")
                self.graph.configure(cursor="hand2", takefocus=True, highlightthickness=1,
                                     highlightbackground=theme.BG, highlightcolor=theme.ACCENT)
                for event in ("<Button-1>", "<Return>", "<space>"):
                    self.graph.bind(event, self.toggle_stats)

        self._toolbar()
        self.footer = footer = ttk.Frame(self.body)
        self.summary = ttk.Label(footer, style="Muted.TLabel", wraplength=420)
        self.summary.pack(side="left")
        self.next = ttk.Button(footer, text="Next", style="Quiet.TButton", command=lambda: self.page(1))
        self.prev = ttk.Button(footer, text="Previous", style="Quiet.TButton", command=lambda: self.page(-1))
        self.page_icons.update({self.prev: "previous", self.next: "next"})
        self.range = ttk.Label(footer, style="Muted.TLabel")
        self.split = ttk.PanedWindow(self.body, orient="vertical")
        self.split.pack(fill="both", expand=True)
        frame = ttk.Frame(self.split)
        box = self.inspector = ttk.Frame(self.split, style="Card.TFrame")
        self.split.add(frame, weight=4)
        self.split.add(box, weight=1)
        header = tk.Frame(box, bg=theme.BG2)
        header.pack(fill="x", padx=17, pady=(9, 5))
        self.open_run = ttk.Button(header, text="Open in history", style="Toolbar.TButton", command=self.history)
        self.open_run.pack(side="right")
        self.page_icons[self.open_run] = "Job history"
        self.copy = ttk.Button(header, text="Copy SHA-256", style="Toolbar.TButton", command=self.copy_digest)
        self.copy.pack(side="right", padx=6)
        self.page_icons[self.copy] = "copy"
        hint(self.copy, "Copy manifest SHA-256")
        self.verdict = tk.Label(header, font=STRONG, bg=theme.BG2)
        self.verdict.pack(side="right", padx=(5, 14))
        self.item_title = tk.Label(header, anchor="w", font=(FACE, 14, "bold"), bg=theme.BG2, fg=theme.WHITE)
        self.item_title.pack(side="left", fill="x", expand=True)
        tk.Frame(box, bg=theme.get_color("RULE"), height=1).pack(fill="x", padx=18)
        self.checks = None
        if page == "Dashboard":
            self.checks = tk.Frame(box, bg=theme.BG2, padx=22, pady=14)
            self.checks.grid_columnconfigure(1, weight=1)
            tk.Label(self.checks, text="Verification", bg=theme.BG2, fg=theme.WHITE, font=STRONG
                     ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 5))
            self.results_by_check = {}
            for index, (key, title) in enumerate((("verification", "Archive structure"),
                                                  ("content_verification", "Member hashes"),
                                                  ("last_check", "Latest recheck")), 1):
                tk.Label(self.checks, text=title, font=SMALL, bg=theme.BG2, fg=theme.FG2
                         ).grid(row=index, column=0, sticky="w", pady=3)
                result = tk.Label(self.checks, font=STRONG, bg=theme.BG2)
                result.grid(row=index, column=1, sticky="e", padx=(26, 0))
                self.results_by_check[key] = result
            box.bind("<Configure>", self._arrange_checks)

        self.track = None
        if page == "Chain of custody":
            self.track = tk.Canvas(box, width=34, bg=theme.BG2, highlightthickness=0)
            self.track.pack(side="left", fill="y")
        self.detail = tk.Text(box, height=7 if self.track else 6, width=20, wrap="word",
                              bg=theme.BG2, fg=theme.FG, font=BODY, relief="flat",
                              padx=6 if self.track else 18, pady=9, state="disabled", highlightthickness=0, spacing1=2 if self.track else 5)
        if not self.track:
            self.detail.configure(tabs=(self.detail.tk.call("font", "measure", SMALL, "Manifest SHA-256     "),))
        scroll = ttk.Scrollbar(box, command=self.detail.yview)
        self.detail_scroll = scroll
        self.detail.configure(yscrollcommand=_scroll_when_needed(scroll, self.detail))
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
        self.empty = tk.Frame(frame, bg=theme.BG2)
        self.empty_icon = tk.Label(self.empty, bg=theme.BG2)
        self.empty_icon.pack(pady=(0, 8))
        self.empty_title = tk.Label(self.empty, font=(FACE, 13, "bold"), bg=theme.BG2, fg=theme.WHITE)
        self.empty_title.pack()
        self.empty_action = ttk.Button(self.empty)
        self.empty_action.pack(pady=(5, 0))
        frame.bind("<Configure>", self._fit_empty)
        scroll = ttk.Scrollbar(frame, command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=_scroll_when_needed(scroll, self.tree))
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.details)
        self.tree.bind("<Double-1>", lambda e: self.history() if self.tree.identify_row(e.y) else None)
        self.tree.bind("<Return>", self.history)
        self.colors()
        self.refresh()

    def _fit_empty(self, *_):
        height = self.tree.master.winfo_height()
        if self.loading or height < 165:
            self.empty_icon.pack_forget()
        elif not self.empty_icon.winfo_manager():
            self.empty_icon.pack(before=self.empty_title, pady=(0, 8))
        if self.loading or height < 112:
            self.empty_action.pack_forget()
        elif not self.empty_action.winfo_manager():
            self.empty_action.pack(pady=(5, 0))

    def _show_all(self):
        self.query.set("")
        self.filter_by("All")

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
        self._stop_typing()
        if self.active in SPECIAL_PAGES:
            return
        self.remember()
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        self.range.configure(text="")
        self.item_title.configure(text="")
        self.verdict.configure(text="")
        self.open_run.state(["disabled"])
        self.copy.state(["disabled"])
        self.copy.configure(text="Copy SHA-256")
        if self.checks is not None:
            self.checks.pack_forget()
        self.empty.place_forget()
        self.write("")
        self.totals = {}
        self.usage = None
        self.draw()
        self.summary.configure(text="")
        self.paint_filters()
        for widget in self.range.master.winfo_children():
            if isinstance(widget, ttk.Button):
                widget.configure(state="disabled")
        self.request = (object(), self.query.get().strip(), self.filter_name, self.offset)
        self.search_started = time.monotonic()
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
            if self.request and time.monotonic() - self.search_started > .25 and not self.empty.winfo_manager():
                self.empty_title.configure(text="Searching…")
                self.empty_action.pack_forget()
                self.empty_icon.pack_forget()
                self.empty.place(relx=.5, rely=.5, y=18, anchor="center")
            self.app.after(25, self._poll_search)
            return
        self.loading = False
        # Coalesce rapid changes into one follow-up query. Page navigation
        # invalidates the old request even if the search text is unchanged.
        if request is not self.request:
            if self.request is not None:
                self._start_search()
            return
        self.empty.place_forget()
        if error:
            self.selected = None
            self.footer.pack_forget()
            self._inspector_visible(True)
            self.item_title.configure(text="History unavailable")
            self.write(error)
            return
        self.store, rows, totals, self.offset, self.usage = payload
        self.totals = totals
        self.paint_filters()
        self.draw()
        total = totals[self.filter_name]
        self.rows = {r["run_id"]: r for r in rows}
        counts = [disposition(r) for r in rows]
        self._paginate(total, len(rows))
        self._inspector_visible(bool(rows))
        for row, label in zip(rows, counts):
            self.tree.insert("", "end", iid=row["run_id"], text="  " + label, tags=(label,), values=(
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
            filtered = self.filter_name != "All" or bool(self.request[1])
            self.empty_title.configure(text="No matching runs" if filtered else "No packages yet")
            self.empty_action.configure(text="Show all runs" if filtered else "Browse evidence",
                                        command=self._show_all if filtered else self.app._open_intake)
            set_icon(self.empty_icon, "search" if filtered else "Packaging", theme.FG2, 36)
            self._fit_empty()
            self.empty.place(relx=.5, rely=.5, y=18, anchor="center")

    def _inspector_visible(self, visible):
        present = len(self.split.panes()) > 1
        if present and not visible:
            self.split.forget(self.inspector)
        elif not present and visible:
            self.split.add(self.inspector, weight=1)

    def write(self, text):
        self.nodes = []
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def copy_digest(self):
        selected = self.tree.selection()
        row = self.rows.get(selected[0]) if selected else None
        if row and row["manifest_sha256"]:
            try:
                self.app.clipboard_clear()
                self.app.clipboard_append(row["manifest_sha256"])
                self.copy.configure(text="Copied")
            except tk.TclError:
                self.copy.configure(text="Copy failed")

    def _arrange_checks(self, event=None):
        """Keep every check inline when a side column would clip the result."""
        row = self.rows.get(self.selected)
        if self.checks is None or not row:
            return
        was_visible = bool(self.checks.winfo_manager())
        for key, result in self.results_by_check.items():
            raw = row[key] or ("Not run" if key == "last_check" else "—")
            value = raw.upper()
            color = theme.GREEN if value == "PASS" else theme.RED if value.startswith("FAIL") else theme.FG2
            result.configure(text=value if value in ("PASS", "FAILED", "FAIL") else raw, fg=color)
        box = self.checks.master
        # Use measured text widths here. Requested widget sizes can still refer
        # to the previously selected run until the next Tk geometry pass.
        width = max(self.app.tk.call("font", "measure", STRONG, value.cget("text"))
                    for value in self.results_by_check.values())
        visible = (box.winfo_width() >= 980 + width
                   and box.winfo_height() >= 52 + self.checks.winfo_reqheight())
        if visible == was_visible:
            return
        if visible:
            self.checks.pack(side="right", before=self.detail_scroll if self.detail_scroll.winfo_manager() else self.detail,
                             fill="y", padx=(10, 0))
        else:
            self.checks.pack_forget()
        if event is not None:
            self.details()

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
        self.copy.configure(text="Copy SHA-256", state="normal" if row["manifest_sha256"] else "disabled")
        self._arrange_checks()
        self.draw()
        label = disposition(row)
        d = self.detail
        self.nodes = []
        d.configure(state="normal")
        d.delete("1.0", "end")
        d.tag_configure("heading", foreground=theme.WHITE, font=(FACE, 12, "bold"))
        d.tag_configure("failure", foreground=theme.RED, font=STRONG)
        d.tag_configure("field", foreground=theme.FG2, font=SMALL)
        d.tag_configure("digest", foreground=theme.FG, font=MONO)
        d.tag_configure("event", foreground=theme.WHITE, font=STRONG, spacing1=9)
        d.tag_configure("note", foreground=theme.FG, spacing3=6)
        title = row["case_name"]
        self.item_title.configure(text=title)
        self.verdict.configure(text=label, fg=status_color(label))
        if self.app.tk.call("font", "measure", self.item_title.cget("font"), title) > self.item_title.winfo_width()-6:
            d.insert("end", title + "\n", "heading")
        d.insert("end", "Original run\t", "field")
        d.insert("end", row["status"].capitalize())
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
            if self.checks is None or not self.checks.winfo_manager():
                d.insert("end", "\nAt packaging\t", "field")
                d.insert("end", f"Structure  {row['verification'] or '—'}        Members  {row['content_verification'] or '—'}")
                d.insert("end", "        Latest check    ", "field")
                latest = row["last_check"] or "Not run"
                d.insert("end", latest, "failure" if latest.lower().startswith("fail") else ())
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
        if self.selected in self.rows:
            self.app._history_window.focus_run(self.selected)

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
        elif running:
            # A one-second sidebar refresh can otherwise name a previous item.
            mode = "Verification" if self.app._current_run_mode() == "verify" else "Packaging"
            text, color = f"{mode} in progress", theme.ACCENT
        else:
            text, color = "", theme.FG2
        self.rail.status(text, color)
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
            draw_overview(self.graph, self.totals, self.usage, self.samples, expanded=self.expanded)
