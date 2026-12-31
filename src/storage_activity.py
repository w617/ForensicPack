"""Local operations monitor. No network or media probing during navigation."""
import json
import sqlite3
import tkinter as tk
from datetime import datetime, timezone
from tkinter import ttk

from gui_components.themes import theme
from history import HistoryStore
from lab_roles import can_view


def activity(store):
    rows = []
    with store.connect() as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "local_schedule" in tables:
            for r in db.execute("SELECT * FROM local_schedule ORDER BY updated DESC LIMIT 200"):
                data = json.loads(r["settings"])
                data["next_due_utc"] = datetime.fromtimestamp(r["due"], timezone.utc).isoformat()
                data["interval_seconds"] = r["period"]
                data["last_result"] = json.loads(r["result"])
                state = r["state"]
                if data["last_result"].get("status") == "review":
                    state += " / review"
                rows.append((r["updated"], "Schedule", r["name"], state, data))
        if "remote_attempts" in tables:
            for r in db.execute("SELECT * FROM remote_attempts ORDER BY updated DESC LIMIT 200"):
                data = json.loads(r["details"])
                data["resume_available"] = (
                    "upload_progress" in tables and data["operation"] in ("send", "resume")
                    and r["status"] in ("incomplete", "review")
                    and db.execute("SELECT 1 FROM upload_progress WHERE id=? AND attempt=?",
                                   (data["id"], r["attempt"])).fetchone() is not None)
                rows.append((r["updated"], data["operation"].title(), data["run"], r["status"], data))
        if "lab_reports" in tables and can_view():
            for r in db.execute("SELECT * FROM lab_reports ORDER BY received DESC LIMIT 200"):
                report = json.loads(r["envelope"])["report"]
                rows.append((r["received"], "Lab report", r["station"], "accepted",
                             {"key": r["fingerprint"], "reported_by_station": report}))
        if "media_checks" in tables:
            for r in db.execute("SELECT * FROM media_checks ORDER BY checked DESC LIMIT 200"):
                data = json.loads(r["receipt"])
                rows.append((r["checked"], "Media check", r["run"], data["status"], data))
        if "tape_moves" in tables:
            for r in db.execute("SELECT * FROM tape_moves ORDER BY started DESC LIMIT 200"):
                rows.append((r["checked"] or r["started"], "Changer", r["barcode"],
                             "review" if r["state"] == "pending" else r["state"], dict(r)))
        if "placements" in tables:
            for r in db.execute("SELECT * FROM placements ORDER BY checked DESC LIMIT 200"):
                data = json.loads(r["receipt"])
                rows.append((r["checked"], data["tier"].upper(), r["run"], data["status"], data))
    return sorted(rows, key=lambda r: r[0], reverse=True)


def monitor(app):
    win = tk.Toplevel(app)
    win.title("ForensicPack • Storage activity")
    win.geometry("960x620")
    win.configure(bg=theme.BG)
    query = tk.StringVar(win)
    summary = tk.StringVar(win)
    bar = tk.Frame(win, bg=theme.BG)
    bar.pack(fill="x", padx=20, pady=(18, 8))
    ttk.Label(bar, text="Storage activity", style="Title.TLabel").pack(side="left")
    ttk.Button(bar, text="Refresh", command=lambda: refresh()).pack(side="right")
    from lab_dialog import lab_dialog
    from operations import operations
    ttk.Button(bar, text="Operations", command=lambda: operations(win)).pack(side="right", padx=5)
    ttk.Button(bar, text="Lab administration", command=lambda: lab_dialog(win)).pack(side="right", padx=8)
    ttk.Label(bar, text="Filter").pack(side="left", padx=(20, 0))
    ttk.Entry(bar, textvariable=query, width=12).pack(side="left", fill="x", expand=True, padx=10)
    from schedule_calendar import calendar_window
    from storage_console import health, recovery_wizard
    nav = ttk.Frame(win)
    nav.pack(fill="x", padx=20, pady=6)
    for label, action in (("Storage health", lambda: health(win)), ("Recover chunks", lambda: recovery_wizard(win)),
                          ("Case tiering", lambda: operations(win, "schedule", preset={"action": "tiering"}))):
        ttk.Button(nav, text=label, command=action).pack(side="left", padx=(0, 8))
    review = tk.BooleanVar(win)
    ttk.Checkbutton(nav, text="Only alerts", variable=review, command=lambda: render()).pack(side="right")
    tools = ttk.Frame(win)
    tools.pack(fill="x", padx=20)
    ttk.Button(tools, text="Schedule calendar", command=lambda: calendar_window(win)).pack(side="right")
    ttk.Label(tools, textvariable=summary).pack(side="left")
    frame = ttk.Frame(win)
    frame.pack(fill="both", expand=True, padx=20, pady=10)
    tree = ttk.Treeview(frame, columns=("Time (UTC)", "Action", "Run or schedule", "State"),
                        show="headings", style="Runs.Treeview", selectmode="browse", height=8)
    for column, width in zip(tree["columns"], (190, 100, 300, 155)):
        tree.heading(column, text=column, anchor="w")
        tree.column(column, width=width, anchor="w")
    scroll = ttk.Scrollbar(frame, command=tree.yview)
    scroll.pack(side="right", fill="y")
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(fill="both", expand=True)
    tree.tag_configure("review", foreground=theme.YELLOW)
    tree.tag_configure("verified", foreground=theme.GREEN)
    detail = tk.Text(win, bg=theme.BG2, fg=theme.FG, height=10, wrap="word", relief="flat",
                     padx=12, pady=8, state="disabled")
    detail.pack(side="bottom", before=frame, fill="x", padx=20, pady=(0, 18))
    rows = []

    def open_remote(command):
        selection = tree.selection()
        if selection:
            record = rows[int(selection[0])][4]
            dialog = operations(win, initial=command, receipt=record)
            dialog.bind("<Destroy>", lambda e: win.after_idle(refresh)
                        if e.widget is dialog and win.winfo_exists() else None, add="+")

    shortcuts = {}
    for command, label in (("remote-resume", "Resume upload"), ("remote-check", "Check copy"),
                           ("remote-restore", "Restore copy"), ("chunk-export", "Export index")):
        button = ttk.Button(tools, text=label, command=lambda cmd=command: open_remote(cmd))
        shortcuts[command] = button

    def show(_=None):
        selection = tree.selection()
        for button in shortcuts.values():
            button.pack_forget()
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        if selection:
            record = rows[int(selection[0])]
            data = record[4]
            if "resume_available" in data:
                for command, button in shortcuts.items():
                    if command == "remote-resume" and not data["resume_available"]:
                        continue
                    if command == "chunk-export" and (record[3] != "verified" or data.get("layout") != "chunks-v1"):
                        continue
                    button.pack(side="right", padx=2)
            detail.insert("end", json.dumps(record[4], indent=2, ensure_ascii=False))
        detail.configure(state="disabled")

    def render(*_):
        tree.delete(*tree.get_children())
        term = query.get().strip().casefold()
        for i, row in enumerate(rows):
            if review.get() and "review" not in row[3] and row[3] != "incomplete":
                continue
            if term in str(row).casefold():
                tag = "review" if "review" in row[3] or row[3] == "incomplete" else row[3]
                tree.insert("", "end", iid=str(i), values=(row[0][:19].replace("T", " "), *row[1:4]), tags=(tag,))
        items = tree.get_children()
        summary.set(f"{len(items)} matches   •   Latest 200 per category   •   Recorded results only")
        if items:
            tree.selection_set(items[0])
        show()

    def refresh():
        try:
            rows[:] = activity(HistoryStore())
            render()
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
            rows.clear()
            render()
            summary.set(f"Records unavailable • {exc}")

    tree.bind("<<TreeviewSelect>>", show)
    query.trace_add("write", render)
    refresh()
    return win
