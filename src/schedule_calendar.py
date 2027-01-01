"""UTC calendar of recorded next runs. No predictions about job duration."""
import calendar
import datetime as dt
import json
import sqlite3
import tkinter as tk
from collections import Counter
from tkinter import messagebox, ttk

from cli import build_parser
from local_schedule import schedule
from operations import operations


def frequency(job):
    """The interval column is only authoritative for legacy and custom jobs."""
    cadence = json.loads(job["settings"]).get("cadence", "custom")
    if cadence in {"daily", "weekly", "monthly"}:
        return cadence.capitalize()
    if cadence != "custom":
        return "Review"
    seconds = int(job["period"])
    for scale, unit in ((86400, "d"), (3600, "h"), (60, "min"), (1, "s")):
        if not seconds % scale:
            return f"Every {seconds // scale} {unit}"


def calendar_window(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Schedule calendar")
    win.geometry("940x670")
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    top = ttk.Frame(panel)
    top.pack(fill="x")
    title = ttk.Label(top, style="Title.TLabel")
    title.pack(side="left")
    notice = ttk.Label(panel, wraplength=870)
    notice.pack(fill="x", pady=8)
    grid = ttk.Frame(panel)
    grid.pack(fill="x")
    for i, name in enumerate(calendar.day_abbr):
        grid.columnconfigure(i, weight=1, uniform="day")
        ttk.Label(grid, text=name, anchor="center").grid(row=0, column=i)
    grid.rowconfigure(tuple(range(1, 7)), minsize=38)
    controls = ttk.Frame(panel)
    controls.pack(fill="x", pady=10)
    area = ttk.Frame(panel)
    area.pack(fill="both", expand=True)
    tree = ttk.Treeview(area, columns=("Name", "Next due (UTC)", "State", "Frequency", "Last result"),
                        show="headings", selectmode="browse", height=6, style="Runs.Treeview")
    for col, width in zip(tree["columns"], [220, 180, 110, 100, 130]):
        tree.heading(col, text=col, anchor="w")
        tree.column(col, width=width, anchor="w")
    scroll = ttk.Scrollbar(area, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)
    selected = None
    month = dt.datetime.now(dt.timezone.utc).date().replace(day=1)
    parser = build_parser()
    rows = {}

    def refresh():
        tree.delete(*tree.get_children())
        rows.clear()
        for widget in grid.winfo_children()[7:]:
            widget.destroy()
        title.configure(text=month.strftime("%B %Y") + "   •   UTC")
        counts = Counter()
        try:
            jobs = schedule(parser.parse_args(["schedule", "list"]))["schedules"]
            for job in sorted(jobs, key=lambda item: item["due"]):
                due = dt.datetime.fromtimestamp(job["due"], dt.timezone.utc)
                if job["state"] == "enabled":
                    counts[due.date()] += 1
                if selected and due.date() != selected:
                    continue
                outcome = json.loads(job["result"]).get("status", "—")
                item = tree.insert("", "end", values=(job["name"], due.strftime("%Y-%m-%d %H:%M:%S"),
                                                     job["state"], frequency(job), outcome))
                rows[item] = job
            scope = selected.isoformat() if selected else "All dates"
            notice.configure(text=f"{scope}   •   {len(rows)} schedules   •   Counts show enabled next runs only. "
                             "A scheduler must be running to process due jobs.")
        except (ValueError, OSError, sqlite3.Error, OverflowError) as exc:
            notice.configure(text=f"Schedules unavailable • {exc}")
        for week, dates in enumerate(calendar.Calendar().monthdatescalendar(month.year, month.month), 1):
            for col, date in enumerate(dates):
                if date.month != month.month:
                    continue
                text = f"{date.day}" + (f"   ({counts[date]})" if counts[date] else "")
                button = ttk.Button(grid, text=text, command=lambda day=date: select(day))
                button.grid(row=week, column=col, sticky="nsew", padx=2, pady=2)
                if selected == date:
                    button.state(["disabled"])
        update_controls()

    def select(day):
        nonlocal selected
        selected = day
        refresh()

    def shift(delta):
        nonlocal month
        month = (month + dt.timedelta(days=32 if delta > 0 else -1)).replace(day=1)
        select(None)

    def create():
        now = dt.datetime.now(dt.timezone.utc)
        when = ""
        if selected:
            if selected < now.date():
                messagebox.showerror("Start date", "Choose today or a future date.", parent=win)
                return
            when = (now + dt.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M") if selected == now.date() else f"{selected} 00:00"
        dialog = operations(win, initial="schedule", first_run=when)
        win.wait_window(dialog)
        refresh()

    def update_controls(event=None):
        job = rows.get(tree.selection()[0]) if tree.selection() else None
        for button, state in ((pause, "enabled"), (resume, "paused")):
            button.configure(state="normal" if job and job["state"] == state else "disabled")

    def transition(action):
        job = rows.get(tree.selection()[0]) if tree.selection() else None
        if not job:
            return
        name = job["name"]
        warning = " An overdue job can run on the next poll." if action == "resume" else ""
        if messagebox.askyesno("Confirm schedule change", f"{action.title()} {name}?{warning}",
                               default="no", parent=win):
            try:
                schedule(parser.parse_args(["schedule", action, f"--name={name}"]))
            except (sqlite3.Error, ValueError, OSError) as exc:
                messagebox.showerror("Schedule unchanged", str(exc), parent=win)
            refresh()

    for label, cmd in (("Next month", lambda: shift(1)), ("Previous month", lambda: shift(-1)),
                       ("Refresh", refresh)):
        ttk.Button(top, text=label, command=cmd).pack(side="right", padx=3)
    ttk.Button(controls, text="New schedule", command=create).pack(side="left")
    ttk.Button(controls, text="All dates", command=lambda: select(None)).pack(side="left", padx=6)
    pause = ttk.Button(controls, text="Pause", command=lambda: transition("pause"))
    resume = ttk.Button(controls, text="Resume", command=lambda: transition("resume"))
    pause.pack(side="right")
    resume.pack(side="right", padx=6)
    tree.bind("<<TreeviewSelect>>", update_controls)
    refresh()
    return win
