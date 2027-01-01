"""Ranked full-text search across local history records."""
import sqlite3
import tkinter as tk
from tkinter import ttk

from gui_components.design import scrollbars
from history import HistoryStore, fulltext_search


def search_window(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Search history")
    win.geometry(f"{min(1090, win.winfo_screenwidth()-50)}x520")
    win.minsize(650, 360)
    win.bind("<Escape>", lambda _: win.destroy())
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(2, weight=1)
    ttk.Label(frame, text="Full-text search", style="Title.TLabel").grid(row=0, column=0, sticky="w")
    bar = ttk.Frame(frame)
    bar.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(12, 10))
    entry = ttk.Entry(bar)
    entry.pack(side="left", fill="x", expand=True, ipady=3)
    entry.bind("<Return>", lambda _: run_search())
    columns = ("Evidence item", "Case ID", "Evidence ID", "Original run", "Archive path", "Run ID")
    tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", style="Runs.Treeview")
    for name, width in zip(columns, (162, 102, 104, 124, 238, 286)):
        tree.column(name, width=width, minwidth=width, anchor="w")
        tree.heading(name, text=name, anchor="w")
    tree.grid(row=2, column=0, sticky="nsew")

    scrollbars(tree, horizontal=True)
    prompt = "Search names, IDs and archive paths."
    note = tk.StringVar(win, value=prompt)
    ttk.Label(frame, textvariable=note, style="Muted.TLabel", wraplength=450).grid(
        row=4, column=0, sticky="w", pady=(10, 0))
    pages = ttk.Frame(frame)
    pages.grid(row=4, column=0, sticky="e", pady=(10, 0))
    limit = 200
    offset = 0
    query = ""

    def run_search(start=0):
        nonlocal offset, query
        text = entry.get().strip()
        offset, query = (start if query == text else 0), text
        tree.delete(*tree.get_children())
        open_button.state(["disabled"])
        pages.grid_remove()
        if not query:
            note.set(prompt)
            return
        try:
            found, total = fulltext_search(HistoryStore(), query, limit, offset)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            note.set(f"Search unavailable • {exc}")
            return
        for row in found:
            tree.insert("", "end", iid=row["run_id"],
                        values=(row.get("case_name"), row.get("case_id") or "—", row.get("evidence_id") or "—",
                                row["status"].capitalize(), row.get("archive_path") or "—", row["run_id"]))
        if total > limit or offset:
            previous.configure(state="normal" if offset else "disabled")
            following.configure(state="normal" if offset + len(found) < total else "disabled")
            pages.grid()
        if total > limit and found:
            note.set(f"{offset + 1:,}–{offset + len(found):,} of {total:,}")
        else:
            note.set("1 match" if total == 1 else f"{total:,} matches")

    def open_selected(event=None):
        if event and event.type == tk.EventType.ButtonPress and not tree.identify_row(event.y):
            return
        selection = tree.selection()
        if not selection:
            return
        win.destroy()
        parent._open_job_history()
        parent._history_window.focus_run(selection[0])

    previous = ttk.Button(pages, text="Previous", style="Quiet.TButton", command=lambda: run_search(offset-limit))
    previous.pack(side="left")
    following = ttk.Button(pages, text="Next", style="Quiet.TButton", command=lambda: run_search(offset+limit))
    following.pack(side="left", padx=(6, 0))
    pages.grid_remove()
    ttk.Button(bar, text="Search", style="Accent.TButton", command=run_search).pack(side="left", padx=(8, 0))
    open_button = ttk.Button(frame, text="Open in history", command=open_selected, state="disabled")
    open_button.grid(row=0, column=0, sticky="e")
    tree.bind("<<TreeviewSelect>>", lambda _: open_button.configure(state="normal" if tree.selection() else "disabled"))
    tree.bind("<Double-1>", open_selected)
    tree.bind("<Return>", open_selected)
    entry.focus_set()
    return win
