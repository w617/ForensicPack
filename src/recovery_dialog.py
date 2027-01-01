"""Examiner-driven recovery. No automatic retries and no destructive cleanup."""
import queue
import sqlite3
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from recovery import pending, restart, reconcile, RESTARTABLE, policy_for
from verification_center import quiet_callbacks


def action_for(row):
    if (row["protected"] and not row.get("policy")) or row["dry"]:
        return "Manual review"
    if row["phase"] == "committed":
        return "Reverify package"
    if row["phase"] in RESTARTABLE:
        return "Restart copy" if row["binding"] else "Fresh inventory"
    return "Inspect publication"


def open_recovery(workspace):
    app = workspace.app
    history = getattr(app, "_history_window", None)
    if any(thread and thread.is_alive() for thread in (app._thread, getattr(history, "worker", None))):
        messagebox.showwarning("Session active", "Finish the current operation before recovery.", parent=app)
        return
    try:
        points = {row["run"]: row for row in pending(workspace.store)}
        for row in points.values():
            if row["protected"]:
                row["policy"] = policy_for(row["run"], workspace.store)
    except (sqlite3.Error, OSError, ValueError) as exc:
        messagebox.showerror("Recovery unavailable", str(exc), parent=app)
        return
    win = tk.Toplevel(app)
    win.title("ForensicPack • Recovery")
    win.transient(app)
    win.geometry("910x480")
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Active or interrupted packaging", style="Title.TLabel").pack(anchor="w")
    ttk.Label(frame, text="Stop all writers first. These records do not establish whether a process is still running.").pack(
        anchor="w", pady=(4, 12))
    tree = ttk.Treeview(frame, columns=("Item", "Last phase", "Recovery", "Updated UTC"),
                        show="headings", selectmode="browse", height=7, style="Runs.Treeview")
    for col in tree["columns"]:
        tree.heading(col, text=col, anchor="w")
    notice = tk.StringVar(win, "No pending checkpoints." if not points else "Select a checkpoint.")
    button = ttk.Button(frame, text="Select a run", state="disabled")
    button.pack(side="bottom", anchor="e")
    ttk.Label(frame, textvariable=notice, wraplength=840).pack(side="bottom", anchor="w", pady=12)
    scroll = ttk.Scrollbar(frame, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)
    results = queue.Queue()

    def select(*_):
        if not tree.selection():
            return
        row = points[tree.selection()[0]]
        action = action_for(row)
        hint = {"Manual review": "Protected or dry-run job. Review the original configuration.",
                "Inspect publication": "Use inspect-publications and review the retained generation.",
                "Fresh inventory": "No complete source hashes. This will establish a new baseline.",
                "Restart copy": "New package only. Source hashes must match the checkpoint.",
                "Reverify package": "Check the retained package. Original source disposition stays unknown."}
        notice.set(f"{row['source']}\nRun {row['run']}\n{hint[action]}")
        button.configure(text=action, state="disabled" if action in ("Manual review", "Inspect publication") else "normal")

    def poll():
        try:
            message = results.get_nowait()
        except queue.Empty:
            win.after(150, poll)
            return
        win.protocol("WM_DELETE_WINDOW", win.destroy)
        notice.set(message)
        button.configure(text="Close", state="normal", command=win.destroy)
        workspace.refresh()

    def execute():
        if not tree.selection():
            return
        run = tree.selection()[0]
        row = points[run]
        fresh = not row["binding"] and row["phase"] != "committed"
        question = "Have all writers stopped?"
        if fresh:
            question += "\nNo prior source hash is available. Accept a new inventory of the current files?"
        if not messagebox.askyesno("Confirm recovery", question, parent=win, default="no"):
            return
        credentials = {}
        policy = row.get("policy") or {}
        committed = row["phase"] == "committed"
        if policy.get("encrypted"):
            label = "Original archive password" if committed else "New password for the new archive"
            password = simpledialog.askstring("Encrypted recovery", label, show="*", parent=win)
            if not password:
                return
            if not committed and password != simpledialog.askstring(
                    "Encrypted recovery", "Confirm new password", show="*", parent=win):
                messagebox.showerror("Recovery", "Password confirmation failed", parent=win)
                return
            credentials["password"] = password
        for field, label, needed in (
            ("trusted", "Independently trusted public key", policy.get("signer")),
            ("signing_key", "Original private signing key", policy.get("signer") and not committed),
            ("certificate", "Original certificate", policy.get("certificate") and not committed),
        ):
            if needed:
                path = filedialog.askopenfilename(parent=win, title=label)
                if not path:
                    return
                credentials[field] = Path(path)
        output = None
        if row["phase"] != "committed":
            parent = filedialog.askdirectory(parent=win, title="Choose parent for a new recovery directory")
            if not parent:
                return
            import uuid
            output = Path(parent) / ("recovered-" + uuid.uuid4().hex)
        tree.unbind("<<TreeviewSelect>>")
        button.configure(state="disabled")
        win.protocol("WM_DELETE_WINDOW", lambda: None)
        notice.set("Checking package…" if not output else f"Creating a separate package in {output}")

        def worker():
            try:
                if output:
                    report = restart(run, output, quiet_callbacks(), accept_unbound=fresh, **credentials)
                else:
                    report = reconcile(run, **credentials)
                detail = report.get("warning") or report.get("message") or " ".join(report.get("warnings", []))
                results.put(f"{report['status']} • {detail}\n{report.get('archive') or report.get('report_path', '')}")
            except Exception as exc:
                results.put(f"Review required • {exc}")
            finally:
                credentials.clear()

        threading.Thread(target=worker, daemon=False).start()
        win.after(150, poll)

    button.configure(command=execute)
    tree.bind("<<TreeviewSelect>>", select)
    for run, row in points.items():
        tree.insert("", "end", iid=run, values=(Path(row["source"]).name, row["phase"] + (" • protected" if row["protected"] else ""),
                                               action_for(row), row["updated"][:19].replace("T", " ")))
    if points:
        tree.selection_set(next(iter(points)))
    win.grab_set()
    return win
