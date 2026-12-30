"""Ranked full-text search across local history records."""
import tkinter as tk
from tkinter import ttk

from gui_components.themes import theme
from history import HistoryStore, fulltext_search


def search_window(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Search history")
    win.geometry("860x520")
    frame = ttk.Frame(win, padding=14)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Search local history", font=("Segoe UI", 14, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Matches case names, case and evidence IDs, run IDs and archive paths. "
                          "The FTS index is rebuilt for each query.").pack(anchor="w", pady=(2, 8))
    bar = ttk.Frame(frame)
    bar.pack(fill="x", pady=(0, 8))
    query = tk.StringVar(win)
    entry = ttk.Entry(bar, textvariable=query, width=44)
    entry.pack(side="left", fill="x", expand=True)
    entry.bind("<Return>", lambda _: run_search())
    columns = ("Run", "Case ID", "Evidence ID", "Item", "Status", "Archive path")
    tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", style="Runs.Treeview")
    for name, width in zip(columns, (190, 95, 95, 130, 95, 300)):
        tree.column(name, width=width, anchor="w")
        tree.heading(name, text=name, anchor="w")
    tree.pack(fill="both", expand=True)
    note = tk.StringVar(win, value="Enter a term to search.")
    ttk.Label(frame, textvariable=note, wraplength=780).pack(anchor="w", pady=(8, 0))
    rows = {}

    def run_search():
        text = query.get().strip()
        tree.delete(*tree.get_children())
        rows.clear()
        if not text:
            note.set("Enter a term to search.")
            return
        try:
            found, total = fulltext_search(HistoryStore(), text)
        except (OSError, ValueError, RuntimeError) as exc:
            note.set(f"Search unavailable • {exc}")
            return
        for row in found:
            rows[row["run_id"]] = row
            tree.insert("", "end", iid=row["run_id"],
                        values=(row["run_id"], row.get("case_id", ""), row.get("evidence_id", ""),
                                row.get("case_name", ""), row.get("status", ""), row.get("archive_path", "")))
        note.set(f"{total:,} match(es) ranked by relevance. Select a row to open it in job history.")

    def open_selected(_=None):
        selection = tree.selection()
        if not selection:
            return
        win.destroy()
        parent._open_job_history()
        history_window = getattr(parent, "_history_window", None)
        if history_window is not None and history_window.winfo_exists():
            history_window.query.set(selection[0])
            history_window.refresh()

    ttk.Button(bar, text="Search", command=run_search).pack(side="left", padx=(8, 0))
    tree.bind("<Double-1>", open_selected)
    tree.bind("<Return>", open_selected)
    entry.focus_set()
    return win