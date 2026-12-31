"""Explicit capacity probes, recorded integrity history and guided recipient recovery."""
import json
import queue
import re
import shutil
import sqlite3
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from gui_components.themes import theme
from gui_components.design import FACE
from history import HistoryStore
from operations import operations
from tier_storage import medium


def snapshot(store):
    with store.connect() as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        counts = dict(db.execute("""SELECT COALESCE((SELECT status FROM verification_events v WHERE
            v.run_id=r.run_id ORDER BY checked_utc DESC, v.rowid DESC LIMIT 1),'unchecked') outcome, count(*)
            FROM runs r GROUP BY outcome"""))
        latest = {}
        # Prefer independent checks over placements at the same timestamp.
        # Within each table, the newest insertion at that time wins.
        for table, query in (("media_checks", "SELECT checked, receipt FROM media_checks"
                                              " ORDER BY checked DESC, rowid DESC"),
                             ("placements", "SELECT checked, receipt FROM placements"
                                            " ORDER BY checked DESC, rowid DESC")):
            if table not in tables:
                continue
            for row in db.execute(query):
                record = json.loads(row["receipt"])
                key = record["media"], record["run"]
                root = record.get("root") or str(Path(record["path"]).parent)
                key += (root,)
                current = latest.setdefault(key, {"checked": "", "tier": "mounted"})
                if row["checked"] > current["checked"]:
                    current.update(checked=row["checked"], status=record["status"], root=root,
                                   run=record["run"], media=record["media"])
                if table == "placements" and current["tier"] == "mounted":
                    current["tier"] = record["tier"]
    return counts, sorted(latest.values(), key=lambda x: x["checked"], reverse=True)


def capacity(record):
    path = Path(record["root"])
    ident = medium(path, record["media"])
    total, used, free = shutil.disk_usage(path)
    if not total or ident != medium(path, record["media"]):
        raise ValueError("Media changed or capacity unavailable")
    return used * 100 / total, f"{free / 2**30:,.1f} GiB free of {total / 2**30:,.1f} GiB"


def health(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Storage health")
    win.geometry("1020x630")
    frame = ttk.Frame(win, padding=18)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Storage health", style="Title.TLabel").pack(anchor="w")
    ttk.Label(frame, text="Latest local recheck per run  •  Mounted copies are shown separately below.").pack(anchor="w")
    cards = ttk.Frame(frame)
    cards.pack(fill="x", pady=12)
    labels = []
    for title, color in (("Rechecked", theme.GREEN), ("Needs review", theme.YELLOW), ("No recheck", theme.ACCENT)):
        label = tk.Label(cards, bg=theme.BG2, fg=color, font=(FACE, 13, "bold"), pady=12)
        label.pack(side="left", expand=True, fill="x", padx=2)
        labels.append((title, label))
    bar = ttk.Frame(frame)
    bar.pack(fill="x", pady=6)
    ttk.Label(bar, text="Replica history", style="Heading.TLabel").pack(side="left")
    query = tk.StringVar(win)
    ttk.Button(bar, text="Refresh", command=lambda: refresh()).pack(side="right")
    ttk.Entry(bar, textvariable=query, width=32).pack(side="right", padx=8)
    ttk.Label(bar, text="Filter").pack(side="right")
    columns = ("Media", "Tier", "Run", "Last check UTC", "Result")
    tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", style="Runs.Treeview")
    for name, width in zip(columns, (110, 85, 295, 170, 95)):
        tree.column(name, width=width, anchor="w")
        tree.heading(name, text=name, anchor="w")
    tree.tag_configure("review", foreground=theme.YELLOW)
    tree.pack(fill="both", expand=True)
    note = tk.StringVar(win)
    ttk.Label(frame, textvariable=note, wraplength=900).pack(anchor="w", pady=8)
    gauge = ttk.Progressbar(frame, maximum=100)
    gauge.pack(fill="x")
    actions = ttk.Frame(frame)
    actions.pack(fill="x", pady=12)
    records = []
    selection = [None]

    def selected(*_):
        ids = tree.selection()
        selection[0] = records[int(ids[0])] if ids else None
        gauge["value"] = 0
        note.set(selection[0]["root"] if ids else "No matching recorded copies. Use Case tiering to add a placement policy.")
        for w in actions.winfo_children():
            w.configure(state="normal" if ids else "disabled")

    def probe():
        item = selection[0]
        if not item:
            return
        note.set("Checking labelled medium…")
        response = queue.Queue()

        def worker():
            try:
                response.put(capacity(item))
            except (OSError, ValueError) as exc:
                response.put((0, str(exc)))

        def poll():
            if selection[0] is not item:
                return
            if response.empty():
                win.after(100, poll)
                return
            gauge["value"], info = response.get()
            note.set(f"{item['media']}   •   {info}")
            measure.configure(state="normal")
        measure.configure(state="disabled")
        threading.Thread(target=worker, daemon=True).start()
        poll()

    def render(*_):
        tree.delete(*tree.get_children())
        term = query.get().casefold()
        for i, row in enumerate(records):
            if term in str(row).casefold():
                tree.insert("", "end", iid=str(i), values=(row["media"], row["tier"].upper(), row["run"],
                            row["checked"][:19].replace("T", " "), row["status"]), tags=(row["status"],))
        if tree.get_children():
            tree.selection_set(tree.get_children()[0])
        selected()

    def refresh():
        records.clear()
        try:
            counts, rows = snapshot(HistoryStore())
            records.extend(rows)
            passed, unchecked = counts.get("pass", 0), counts.get("unchecked", 0)
            for (title, label), n in zip(labels, (passed, sum(counts.values()) - passed - unchecked, unchecked)):
                label.configure(text=f"{n:,}   {title}")
            render()
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            render()
            for title, label in labels:
                label.configure(text=f"—   {title}")
            note.set(f"History unavailable • {exc}")

    def drive_health_probe():
        note.set("Reading local drive health hints…")
        response = queue.Queue()

        def worker():
            try:
                from drive_health import health as drive_health
                response.put(drive_health())
            except (OSError, ValueError, RuntimeError) as exc:
                response.put({"error": str(exc)})

        def poll():
            if response.empty():
                win.after(100, poll)
                return
            report = response.get()
            note.set("Read-only local drive health hints. Unknown values are not inferred.")
            window = tk.Toplevel(win)
            window.title("ForensicPack • Drive health")
            window.geometry("760x420")
            text = tk.Text(window, wrap="none", bg=theme.BG2, fg=theme.WHITE, relief="flat")
            text.pack(fill="both", expand=True)
            if "error" in report:
                text.insert("1.0", report["error"])
            else:
                lines = [f"{'Drive':<14}{'Health':<10}{'Media':<8}{'Bus':<8}{'Removable':<11}{'Size GiB':<12}Model"]
                for d in report.get("drives", []):
                    size = d.get("size") or 0
                    lines.append(f"{d['id']:<14}{(d.get('health') or 'unknown'):<10}"
                                 f"{(d.get('media_type') or 'unknown'):<8}{(d.get('bus') or 'unknown'):<8}"
                                 f"{str(d.get('removable')):<11}{size / 2**30:<12,.1f}{(d.get('product') or '')[:40]}")
                lines.append("")
                lines.append(report.get("scope", ""))
                text.insert("1.0", "\n".join(lines))
            text.configure(state="disabled")

        threading.Thread(target=worker, daemon=True).start()
        poll()

    def retention_review():
        note.set("Reviewing local retention policy…")
        response = queue.Queue()

        def worker():
            try:
                from lifecycle import retention_report
                response.put(retention_report())
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                response.put({"error": str(exc)})

        def poll():
            if response.empty():
                win.after(100, poll)
                return
            report = response.get()
            note.set("Report-only retention review. Expiry does not authorize deletion.")
            window = tk.Toplevel(win)
            window.title("ForensicPack • Retention review")
            window.geometry("940x440")
            panel = ttk.Frame(window, padding=14)
            panel.pack(fill="both", expand=True)
            if "error" in report:
                ttk.Label(panel, text=report["error"], wraplength=780).pack(anchor="w")
                return
            ttk.Label(panel, text=report["scope"], wraplength=820).pack(anchor="w", pady=(0, 10))
            columns = ("Case", "Status", "Retain through", "Days left", "Packages", "Bytes", "Action")
            rows = ttk.Treeview(panel, columns=columns, show="headings", selectmode="browse",
                                style="Runs.Treeview")
            for name, width in zip(columns, (235, 96, 125, 80, 90, 122, 95)):
                rows.column(name, width=width, anchor="w")
                rows.heading(name, text=name)
            full_id = tk.StringVar(window, "Select a row to see its full case identifier.")
            ttk.Label(panel, textvariable=full_id, wraplength=820).pack(side="bottom", anchor="w", pady=8)
            scroll = ttk.Scrollbar(panel, command=rows.yview)
            scroll.pack(side="right", fill="y")
            rows.configure(yscrollcommand=scroll.set)
            rows.pack(fill="both", expand=True)
            for item in report["cases"]:
                days = "—" if item["days_left"] is None else item["days_left"]
                rows.insert("", "end", values=(item["case"], item["status"], item["retain_until"] or "—",
                                               days, item["packages"], f"{item['archive_bytes']:,}",
                                               item["recommendation"]))
            rows.bind("<<TreeviewSelect>>", lambda _: full_id.set(rows.set(rows.focus(), "Case"))
                      if rows.focus() else None)

        threading.Thread(target=worker, daemon=True).start()
        poll()

    measure = ttk.Button(actions, text="Check capacity", command=probe)
    measure.pack(side="left")
    ttk.Button(bar, text="Drive health", command=drive_health_probe).pack(side="left", padx=5)
    ttk.Button(bar, text="Retention review", command=retention_review).pack(side="left", padx=5)
    for caption, cmd in (("Verify replica", "media-check"), ("Recover copy", "media-restore"),
                         ("Inventory medium", "media-inventory"), ("Recheck original package", "scrub")):
        ttk.Button(actions, text=caption, command=lambda c=cmd: operations(win, c, preset=selection[0])).pack(
            side="left", padx=5)
    tree.bind("<<TreeviewSelect>>", selected)
    query.trace_add("write", render)
    refresh()
    return win


def recovery_fields(values):
    fields = {k: v.strip() if isinstance(v, str) else v for k, v in values.items() if v}
    if not re.fullmatch("[a-fA-F0-9]{64}", fields.get("index_sha256", "")):
        raise ValueError("Enter the independently retained 64-character SHA-256.")
    if not fields.get("input") or not fields.get("output"):
        raise ValueError("Choose an index file and a new output folder.")
    if any(fields.get(k) for k in ("config", "remote")):
        if fields.get("chunks") or not all(fields.get(k) for k in ("config", "remote")):
            raise ValueError("Use either an offline folder or a trusted configuration and remote prefix.")
    elif not fields.get("chunks"):
        raise ValueError("Select an offline chunk folder or supply remote details.")
    if fields.get("signature") or fields.get("trusted_public_key"):
        if not all(fields.get(k) for k in ("signature", "trusted_public_key")):
            raise ValueError("Choose both the signature and independently trusted public key.")
    if (fields.get("signature") or fields.get("ask_password")) and not fields.get("manifest"):
        raise ValueError("Select the corresponding manifest before checking signatures or encrypted members.")
    return fields


def recovery_wizard(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Recover chunks")
    win.geometry("810x495")
    frame = ttk.Frame(win, padding=22)
    frame.pack(fill="both", expand=True)
    header = ttk.Label(frame, style="Title.TLabel")
    header.pack(anchor="w")
    progress = ttk.Progressbar(frame, maximum=3)
    progress.pack(fill="x", pady=12)
    pages = []
    values = {}
    current = [0]
    steps = (
        ("Locate volumes", "Select the exported index and an independently retained digest. "
         "Use an offline folder OR enter both remote fields. No connection is made during setup.",
         (("input", "Index JSON", "file"), ("index_sha256", "Trusted SHA-256", ""),
          ("chunks", "Offline chunk folder", "folder"), ("config", "Trusted rclone config", "file"),
          ("remote", "Remote profile and prefix", ""))),
        ("Set verification scope", "Volume hashes are always required. A manifest adds member checks. "
         "To authenticate the signer, include both the public key and detached signature. "
         "Certificate and revocation checks are available on the review form.",
         (("manifest", "Package manifest", "file"), ("trusted_public_key", "Signer public key", "file"),
          ("signature", "Detached signature", "file"), ("ask_password", "Prompt for archive password", "check"))),
        ("Choose a new destination", "Select a parent folder and enter a new folder name. Recovery will not replace "
         "an existing directory. Review the verification scope and options before running.",
         (("output", "New folder path", "new"),)),
    )
    for title, intro, fields in steps:
        page = ttk.Frame(frame)
        page.columnconfigure(1, weight=1)
        pages.append(page)
        ttk.Label(page, text=intro, wraplength=720).grid(row=0, columnspan=3, sticky="w", pady=12)
        for n, (key, label, kind) in enumerate(fields, 1):
            if kind == "check":
                values[key] = tk.BooleanVar(win)
                ttk.Checkbutton(page, variable=values[key], text=label).grid(row=n, column=1, sticky="w")
                continue
            values[key] = tk.StringVar(win)
            ttk.Label(page, text=label).grid(row=n, sticky="w", pady=9, padx=(0, 10))
            ttk.Entry(page, textvariable=values[key]).grid(row=n, column=1, sticky="ew")
            if kind:
                def browse(var=values[key], mode=kind):
                    picker = filedialog.askopenfilename if mode == "file" else filedialog.askdirectory
                    path = picker(parent=win)
                    if path:
                        var.set(str(Path(path) / "Recovered") if mode == "new" else path)
                ttk.Button(page, text="Choose parent" if kind == "new" else "Browse",
                           command=browse).grid(row=n, column=2, padx=5)
    scope = ttk.Label(pages[-1], style="Heading.TLabel")
    scope.grid(row=2, columnspan=3, sticky="w", pady=16)

    def move(delta):
        i = current[0] + delta
        if i == len(pages):
            try:
                fields = recovery_fields({k: v.get() for k, v in values.items()})
            except ValueError as exc:
                messagebox.showwarning("Check recovery choices", str(exc), parent=win)
                return
            operations(parent, "chunk-recover", preset=fields)
            win.destroy()
            return
        pages[current[0]].pack_forget()
        pages[i].pack(fill="both", expand=True)
        current[0] = i
        header.configure(text=f"Step {i+1} of 3    {steps[i][0]}")
        progress["value"] = i+1
        back.configure(state="normal" if i else "disabled")
        forward.configure(text="Review recovery" if i == 2 else "Continue")
        scope.configure(text="Volume hashes" + ("  +  archive members" if values["manifest"].get() else " only")
                        + ("  +  signer verification" if values["signature"].get() else ""))
    footer = ttk.Frame(frame)
    footer.pack(side="bottom", fill="x")
    back = ttk.Button(footer, text="Back", command=lambda: move(-1))
    back.pack(side="left")
    forward = ttk.Button(footer, command=lambda: move(1))
    forward.pack(side="right")
    move(0)
    return win
