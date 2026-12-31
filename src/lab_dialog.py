"""Review signed policy changes and administer an offline registry."""
import sqlite3
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox, simpledialog

from history import HistoryStore
from lab_policy import change, public_id, status
from lab_registry import station_name, ingest

ERRORS = (ValueError, TypeError, KeyError, RuntimeError, OSError, sqlite3.Error)


def lab_dialog(parent, store=None):
    store = store or HistoryStore()
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Lab administration")
    win.geometry("1000x650")
    win.minsize(740, 500)
    frame = ttk.Frame(win, padding=18)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(4, weight=1)
    title = tk.StringVar(win)
    summary = tk.StringVar(win)
    state = {}
    ttk.Label(frame, textvariable=title, font=("Segoe UI", 16, "bold")).grid(row=0, sticky="w")
    ttk.Label(frame, textvariable=summary, wraplength=850).grid(row=1, sticky="w", pady=6)
    bar = ttk.Frame(frame)
    bar.grid(row=2, sticky="ew", pady=6)
    buttons = {}
    filter_bar = ttk.Frame(frame)
    filter_bar.grid(row=3, sticky="ew", pady=6)
    ttk.Label(filter_bar, text="Station or reason").pack(side="left")
    query = tk.StringVar(win)
    ttk.Entry(filter_bar, textvariable=query, width=28).pack(side="left", padx=8)
    ttk.Button(filter_bar, text="Refresh", command=lambda: refresh()).pack(side="right")
    area = ttk.Frame(frame)
    area.grid(row=4, sticky="nsew")
    tree = ttk.Treeview(area, columns=("Sequence", "Station", "Change", "Recorded UTC", "Reason"),
                        selectmode="browse", show="headings", style="Runs.Treeview")
    for col, width in zip(tree["columns"], (80, 130, 110, 175, 265)):
        tree.heading(col, text=col, anchor="w")
        tree.column(col, width=width, anchor="w", minwidth=50)
    scroll = ttk.Scrollbar(area, command=tree.yview)
    scroll.pack(side="right", fill="y")
    tree.configure(yscrollcommand=scroll.set)
    tree.pack(fill="both", expand=True)
    detail = tk.Text(frame, height=8, wrap="word", width=70, state="disabled")
    detail.grid(row=5, sticky="ew", pady=(12, 0))

    def show(*_):
        lines = []
        if state.get("managed"):
            lines.extend([f"Administrator SHA-256   {state['administrator']}", f"Policy head   {state['head']}"])
            if state.get("recovery"):
                lines.append(f"Offline recovery SHA-256   {state['recovery']}")
            if tree.selection():
                entry = state["events"][int(tree.selection()[0]) - 1]
                station = entry["station"]
                lines.extend([f"Event key   {entry['key']}", f"Reason   {entry['reason']}"])
                if station:
                    lines.append(f"Current key for {station}   {state['stations'].get(station, 'Revoked')}")
        detail.configure(state="normal")
        detail.delete("1.0", "end")
        detail.insert("end", "\n".join(lines))
        detail.configure(state="disabled")

    def render(*_):
        tree.delete(*tree.get_children())
        term = query.get().casefold().strip()
        for entry in reversed(state.get("events", [])):
            if term in f"{entry['station'] or ''} {entry['reason']}".casefold():
                tree.insert("", "end", iid=str(entry["sequence"]), values=(
                    entry["sequence"], entry["station"] or "Registry", entry["action"],
                    entry["utc"][:19].replace("T", " "), entry["reason"]))
        if tree.get_children():
            tree.selection_set(tree.get_children()[0])
        show()

    def refresh():
        state.clear()
        for button in buttons.values():
            button.configure(state="disabled")
        try:
            state.update(status(store))
            managed = state["managed"]
            title.set("Managed workstation registry" if managed else "Local workstation registry")
            if managed:
                summary.set(f"{len(state['stations'])} enrolled   •   {len(state['events'])} signed changes"
                            "   •   Compare the policy head with a separately retained checkpoint.")
            else:
                summary.set("Managed imports are off. Initialization requires enrollment for every future report.")
            for name, button in buttons.items():
                if (name == "initialize") != managed:
                    button.configure(state="normal")
        except ERRORS as exc:
            title.set("Registry review required")
            summary.set(str(exc))
        render()

    def choose(label):
        name = filedialog.askopenfilename(parent=win, title=label)
        return Path(name) if name else None

    def act(action):
        try:
            station = None
            workstation = None
            if action != "initialize":
                value = simpledialog.askstring("Station", "Workstation identifier", parent=win)
                if not value:
                    return
                station = station_name(value.strip())
            if action in ("enroll", "rotate", "import"):
                workstation = choose("Select independently trusted workstation public key")
                if not workstation:
                    return
            if action == "import":
                path = choose("Select signed workstation report")
                if path:
                    report = ingest(station, path, workstation, store=store)
                    messagebox.showinfo("Report accepted", f"{station} • {report['accepted']} package records", parent=win)
                return
            reason = simpledialog.askstring("Audit record", "Reason for change", parent=win)
            if not reason:
                return
            public = choose("Select trusted administrator public key")
            if not public:
                return
            admin = public_id(public.read_bytes())
            if action != "initialize" and admin != state.get("administrator"):
                raise ValueError("Administrator fingerprint does not match")
            key = admin if not station else (public_id(workstation.read_bytes()) if workstation
                                             else state["stations"].get(station))
            if not key:
                raise ValueError("Station is not enrolled")
            warning = "All future imports will require enrollment.\n" if action == "initialize" else ""
            if not messagebox.askyesno("Confirm signed change", f"{warning}{action.upper()}  {station or 'Registry'}"
                                       f"\nKey SHA-256   {key}\n{reason}", default="no", parent=win):
                return
            private = choose("Select administrator private key for this change")
            if private:
                change(action, private, public, reason, station, workstation, store=store,
                       expected_head=state.get("head"), expected_key=key)
                refresh()
        except ERRORS as exc:
            messagebox.showerror("Registry action refused", str(exc), parent=win)

    for action, label in (("initialize", "Initialize"), ("enroll", "Enroll"), ("rotate", "Rotate key"),
                          ("revoke", "Revoke"), ("import", "Import report")):
        buttons[action] = ttk.Button(bar, text=label, command=lambda a=action: act(a))
        buttons[action].pack(side="left", padx=(0, 8))
    from operations import operations
    ttk.Button(bar, text="Admin keys", command=lambda: operations(win, initial="lab-succession")).pack(side="left")
    ttk.Button(filter_bar, text="Fleet", command=lambda: fleet_window(win, store)).pack(side="right", padx=6)
    query.trace_add("write", render)
    tree.bind("<<TreeviewSelect>>", show)
    refresh()
    return win


def fleet_window(parent, store):
    from lab_network import fleet
    from lab_registry import register
    from operations import operations
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Lab fleet")
    win.geometry("1000x630")
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    summary = tk.StringVar(win)
    ttk.Label(panel, text="Lab fleet", font=("Segoe UI", 17, "bold")).pack(anchor="w")
    ttk.Label(panel, textvariable=summary, wraplength=900).pack(anchor="w", pady=6)
    bar = ttk.Frame(panel)
    bar.pack(fill="x", pady=6)
    ttk.Button(bar, text="Check in", command=lambda: operations(win, "lab-sync")).pack(side="left")
    ttk.Button(bar, text="Schedule contact", command=lambda: operations(
        win, "schedule", preset={"action": "check-in"})).pack(side="left", padx=6)
    ttk.Button(bar, text="Export audit", command=lambda: operations(
        win, "lab-snapshot", preset={"include_reports": True})).pack(side="left")
    tabs = ttk.Notebook(panel)
    tabs.pack(fill="both", expand=True)
    trees = []
    for label, columns in (("Workstations", ("Station", "Live", "Server policy", "Reported admin pin", "Last contact UTC",
                                              "Active key SHA-256")),
                           ("Reported packages", ("Station", "Run", "Status", "Content", "Received UTC")),
                           ("Integrity jobs", ("Station", "Run", "Job", "Result", "Completed UTC"))):
        tree = ttk.Treeview(tabs, columns=columns, show="headings", selectmode="browse", style="Runs.Treeview")
        for name in columns:
            tree.heading(name, text=name, anchor="w")
            width = 300 if name.startswith("Active") else 220 if name in ("Run", "Job") else 140
            if name in ("Live", "Station"):
                width = 90
            tree.column(name, width=width, minwidth=65, anchor="w")
        trees.append(tree)
        tabs.add(tree, text=label)

    def queue_job():
        chosen = trees[1].selection()
        if chosen:
            row = trees[1].item(chosen[0], "values")
            operations(win, "lab-queue", preset={"station": row[0], "run": row[1]})
        else:
            tabs.select(1)
            messagebox.showinfo("Queue check", "Select a reported package first.", parent=win)

    ttk.Button(bar, text="Queue selected package check", command=queue_job).pack(side="right")
    ttk.Label(panel, wraplength=915, text="Server policy shows changes since last contact. Pin status compares the "
              "workstation’s last declared administrator key with the active key. Contact alone cannot confirm "
              "client trust. Up to 500 recent jobs refresh every 30 seconds.").pack(anchor="w", pady=8)

    def refresh():
        previous = [t.selection() for t in trees]
        for tree in trees:
            tree.delete(*tree.get_children())
        try:
            data = fleet(store)
            reports = register(store=store)
            for row in data["stations"]:
                changed = row["server_policy_changed_since_contact"]
                policy = "unknown" if changed is None else ("changed" if changed else "unchanged")
                trees[0].insert("", "end", iid=row["station"], values=(
                    row["station"], row["live"], policy, row["reported_admin_pin"],
                    row["last_contact"] or "Never", row["key"]))
            for row in reports:
                trees[1].insert("", "end", iid=row["station"] + ":" + row["run"], values=(
                    row["station"], row["run"], row["status"], row["content_check"], row["received"][:19]))
            for row in data["jobs"]:
                trees[2].insert("", "end", iid=row["job"], values=(
                    row["station"], row["run"], row["job"], row["status"], (row["completed"] or "")[:19]))
            for tree, selected in zip(trees, previous):
                if selected and tree.exists(selected[0]):
                    tree.selection_set(selected[0])
            summary.set(f"{len(data['stations'])} enrolled   •   "
                        f"{sum(s['live'] == 'live' for s in data['stations'])} live within "
                        f"{data['live_window_seconds'] // 60} min   •   "
                        f"{sum(s['reported_admin_pin'] == 'differs' for s in data['stations'])} pin mismatches   •   "
                        f"{len(reports)} reported packages   •   "
                        f"{sum(j['status'] == 'pending' for j in data['jobs'])} pending in recent jobs")
        except ERRORS as exc:
            summary.set(f"Fleet unavailable • {exc}")

    def auto():
        refresh()
        win.after(30000, auto)
    ttk.Button(bar, text="Refresh", command=refresh).pack(side="right", padx=6)
    auto()
    return win
