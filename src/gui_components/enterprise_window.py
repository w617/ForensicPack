"""Native, offline operations workspace backed by existing CLI engines."""
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from adaptive_zip import profile
from enterprise import evidence_health, measured_performance
from gui_components.performance_chart import PerformanceChart
from gui_components.themes import theme
from gui_components.design import FACE
from lab_network import fleet


def _table(parent, columns, widths):
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True, pady=8)
    tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", style="Runs.Treeview", height=7)
    for col, width in zip(columns, widths):
        tree.heading(col, text=col, anchor="w")
        tree.column(col, width=width, minwidth=65, stretch=True)
    scroll = ttk.Scrollbar(frame, command=tree.yview)
    scroll.pack(side="right", fill="y")
    horizontal = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    horizontal.pack(side="bottom", fill="x")
    tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
    tree.pack(fill="both", expand=True)
    for label, color in (("Failed", theme.RED), ("Review", theme.YELLOW), ("Due", theme.YELLOW),
                         ("Current", theme.GREEN), ("differs", theme.RED)):
        tree.tag_configure(label, foreground=color)
    return tree


def _async(panel, status, action, render, controls):
    """One bounded worker per panel. Ignore results after navigation or destruction."""
    result = queue.SimpleQueue()
    for button in controls:
        button.state(["disabled"])
    status.set("Reading…")

    def work():
        try:
            result.put((action(), None))
        except Exception as exc:
            result.put((None, str(exc) or type(exc).__name__))

    def poll():
        if not panel.winfo_exists():
            return
        try:
            data, error = result.get_nowait()
        except queue.Empty:
            panel.after(50, poll)
            return
        for button in controls:
            button.state(["!disabled"])
        if error:
            status.set("Review required • " + error)
        else:
            render(data)

    threading.Thread(target=work, daemon=True).start()
    panel.after(50, poll)


def enterprise_workspace(parent, app):
    from operations import operations
    root = ttk.Frame(parent, padding=(0, 4))
    root.pack(fill="both", expand=True)
    header = ttk.Frame(root)
    header.pack(fill="x", pady=(2, 10))
    ttk.Label(header, text="Operations center", font=(FACE, 20, "bold")).pack(side="left")
    ttk.Button(header, text="All operations", command=lambda: operations(app)).pack(side="right")
    ttk.Label(root, text="Local evidence review  •  Storage diagnostics  •  Optional lab coordination").pack(anchor="w")
    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, pady=12)

    # Evidence health
    health = ttk.Frame(notebook, padding=14)
    notebook.add(health, text="Evidence health")
    bar = ttk.Frame(health)
    bar.pack(fill="x")
    ttk.Label(bar, text="Review interval (days)").pack(side="left")
    interval = tk.StringVar(health, "90")
    days = ttk.Spinbox(bar, from_=1, to=3650, textvariable=interval, width=6)
    days.pack(side="left", padx=6)
    category = tk.StringVar(health, "All")
    choice = ttk.Combobox(bar, state="readonly", textvariable=category, width=13,
                          values=("All", "Failed", "Review", "Unchecked", "Due", "Current"))
    choice.pack(side="left", padx=6)
    offset = 0
    hstatus = tk.StringVar(health)
    totals = ttk.Frame(health)
    totals.pack(fill="x", pady=14)
    cards = {}
    for i, label in enumerate(("Failed", "Review", "Unchecked", "Due", "Current")):
        totals.columnconfigure(i, weight=1)
        card = ttk.LabelFrame(totals, text=label, padding=10)
        card.grid(row=0, column=i, sticky="ew", padx=3)
        value = ttk.Label(card, text="—", style="Metric.TLabel", font=(FACE, 20, "bold"))
        value.pack(anchor="center")
        cards[label] = value
    ttk.Label(health, textvariable=hstatus, wraplength=870).pack(anchor="w")
    htree = _table(health, ("Case", "Evidence", "Name", "Review", "Recheck (UTC)", "Completed (UTC)"),
                   (100, 100, 155, 95, 140, 140))
    detail = tk.StringVar(health, "Select a run for recorded dependencies.")
    ttk.Label(health, textvariable=detail, wraplength=870).pack(fill="x", pady=5)
    records = {}
    footer = ttk.Frame(health)
    footer.pack(fill="x")

    def selected():
        sel = htree.selection()
        return records.get(sel[0]) if sel else None

    def selection(*_):
        row = selected()
        detail.set("Archive  " + row["archive_path"] + "\nManifest SHA-256  " + (row["manifest_sha256"] or "Unavailable")
                   if row else "Select a run for recorded dependencies.")

    htree.bind("<<TreeviewSelect>>", selection)
    def scrub_selected():
        row = selected()
        if row:
            operations(app, "scrub", preset={"run": row["run_id"]})

    def history_selected():
        row = selected()
        app._open_job_history()
        win = app._history_window
        if row and not (win.worker and win.worker.is_alive()):
            win.filter.set("All")
            win.query.set(row["run_id"])
            if win._search_timer:
                win.after_cancel(win._search_timer)
            win.offset = 0
            win.refresh()

    def render_health(data):
        records.clear()
        htree.delete(*htree.get_children())
        detail.set("Select a run for recorded dependencies.")
        for label, value in data["counts"].items():
            cards[label].configure(text=f"{value:,}")
        for row in data["rows"]:
            rid = row["run_id"]
            records[rid] = row
            htree.insert("", "end", iid=rid, tags=(row["review"],),
                         values=(row["case_id"], row["evidence_id"], row["case_name"], row["review"],
                                 (row["last_checked"] or "Never")[:19].replace("T", " "),
                                 (row["finished_utc"] or "—")[:19].replace("T", " ")))
        hstatus.set(f"{data['matches']:,} matching runs  •  Recorded outcomes only. Current does not establish "
                    "present archive availability or signer trust.")
        previous.state(["!disabled"] if data["offset"] else ["disabled"])
        following.state(["!disabled"] if data["offset"] + len(data["rows"]) < data["matches"] else ["disabled"])

    def load_health(delta=0):
        nonlocal offset
        try:
            threshold = int(interval.get())
            if not 1 <= threshold <= 3650:
                raise ValueError
        except ValueError:
            hstatus.set("Enter a review interval from 1 to 3650 days.")
            return
        offset = max(0, offset + delta * 200) if delta else 0
        selected_category = category.get()
        records.clear()
        htree.delete(*htree.get_children())
        detail.set("Reading recorded outcomes…")
        _async(health, hstatus, lambda: evidence_health(days=threshold, category=selected_category, offset=offset),
               render_health, (refresh, previous, following, days, choice))
    refresh = ttk.Button(bar, text="Apply / refresh", command=load_health)
    refresh.pack(side="left", padx=6)
    previous = ttk.Button(footer, text="Previous", command=lambda: load_health(-1))
    previous.pack(side="left")
    following = ttk.Button(footer, text="Next", command=lambda: load_health(1))
    following.pack(side="left", padx=4)
    ttk.Button(footer, text="Open job history", command=history_selected).pack(side="right")
    ttk.Button(footer, text="Scrub selected", command=scrub_selected).pack(side="right", padx=6)
    ttk.Button(footer, text="Retention review", command=lambda: operations(app, "retention-report")).pack(side="right")

    # Read-only profiler, with existing profiling and performance tools.
    analysis = ttk.Frame(notebook, padding=14)
    notebook.add(analysis, text="Evidence profiling")
    pbar = ttk.Frame(analysis)
    pbar.pack(fill="x")
    source = tk.StringVar(analysis)
    field = ttk.Entry(pbar, textvariable=source)
    field.pack(side="left", fill="x", expand=True)
    browse = ttk.Button(pbar, text="Folder…", command=lambda: pick(filedialog.askdirectory))
    browse.pack(side="left", padx=4)
    files = ttk.Button(pbar, text="File…", command=lambda: pick(filedialog.askopenfilename))
    files.pack(side="left")
    def pick(picker):
        path = picker(parent=app)
        if path:
            source.set(path)

    pstatus = tk.StringVar(analysis, "Choose evidence to estimate its adaptive ZIP payload without writing an archive.")
    ttk.Label(analysis, textvariable=pstatus, wraplength=850).pack(anchor="w", pady=12)
    ptree = _table(analysis, ("Signature hint", "Files", "Source MiB", "Estimated MiB", "Sampled KiB"),
                   (170, 80, 105, 120, 120))
    def render_profile(data):
        ptree.delete(*ptree.get_children())
        for kind, group in sorted(data["signature_breakdown"].items()):
            ptree.insert("", "end", values=(kind, group["files"], f"{group['source_bytes']/2**20:,.2f}",
                        f"{group['estimated_payload_bytes']/2**20:,.2f}", f"{group['sampled_bytes']/1024:,.1f}"))
        pstatus.set(f"{data['files']:,} files  •  {data['source_bytes']/2**20:,.2f} MiB  •  "
                    f"{data['sample_coverage']:.1%} sampled  •  Suggested {data['recommendation']}\n"
                    "Estimates exclude archive overhead; no hash verification or capacity guarantee.")
    def load_profile():
        if not source.get().strip():
            pstatus.set("Select a source first.")
            return
        path = Path(source.get())
        _async(analysis, pstatus, lambda: profile(path), render_profile, (start_profile, field, browse, files))
    start_profile = ttk.Button(pbar, text="Analyze", command=load_profile)
    start_profile.pack(side="left", padx=6)
    tools = ttk.Frame(analysis)
    tools.pack(fill="x")
    for label, cmd in (("Storage concurrency plan", "storage-plan"), ("Scratch benchmark", "benchmark"),
                       ("Tier forecast", "tier-forecast")):
        ttk.Button(tools, text=label, command=lambda c=cmd: operations(app, c)).pack(side="left", padx=4)

    # Optional lab records, with explicit launchers into existing authenticated workflows.
    lab = ttk.Frame(notebook, padding=14)
    notebook.add(lab, text="Lab coordination")
    lstatus = tk.StringVar(lab, "Select refresh to read the local lab registry.")
    lbar = ttk.Frame(lab)
    lbar.pack(fill="x")
    ttk.Label(lab, textvariable=lstatus, wraplength=850).pack(anchor="w", pady=8)
    stations = _table(lab, ("Station", "Contact", "Administrator pin", "Policy changed", "Last contact"),
                      (150, 100, 130, 130, 180))
    jobs = _table(lab, ("Station", "Run", "Status", "Completed"), (120, 210, 100, 170))
    def render_lab(data):
        for tree in (stations, jobs):
            tree.delete(*tree.get_children())
        for row in data["stations"]:
            stations.insert("", "end", tags=(row["reported_admin_pin"],), values=(
                row["station"], row["live"], row["reported_admin_pin"],
                {True: "Yes", False: "No", None: "Unknown"}[row["server_policy_changed_since_contact"]],
                row["last_contact"] or "Never"))
        for row in data["jobs"]:
            jobs.insert("", "end", values=(row["station"], row["run"], row["status"], row["completed"] or "—"))
        lstatus.set(f"{len(data['stations'])} enrolled  •  {len(data['jobs'])} recent jobs (up to 500)\n"
                    "Contact is a recorded event; declared pins do not establish enforced policy. Verify signed snapshots.")
    def load_lab():
        _async(lab, lstatus, fleet, render_lab, (lab_refresh,))
    lab_refresh = ttk.Button(lbar, text="Refresh registry", command=load_lab)
    lab_refresh.pack(side="left")
    def admin():
        from lab_dialog import lab_dialog
        lab_dialog(app)
    ttk.Button(lbar, text="Admin / enrollment", command=admin).pack(side="left", padx=4)
    for label, cmd in (("Queue integrity check", "lab-queue"), ("Export snapshot", "lab-snapshot"),
                       ("Verify snapshot", "lab-verify-snapshot")):
        ttk.Button(lbar, text=label, command=lambda c=cmd: operations(app, c)).pack(side="left", padx=3)

    validation = ttk.Frame(notebook, padding=20)
    notebook.add(validation, text="Validation")
    ttk.Label(validation, text="Installation validation", font=(FACE, 16, "bold")).pack(anchor="w")
    ttk.Label(validation, wraplength=800, justify="left",
              text="Run a fixed synthetic dataset in an isolated temporary profile. Check independent member "
                   "hashes, offline recipient verification, tamper rejection and original-byte retention. "
                   "A JSON report is retained in the local Validation folder.").pack(anchor="w", pady=15)
    ttk.Button(validation, text="Run synthetic validation", command=lambda: operations(app, "validate-installation")).pack(anchor="w")
    ttk.Label(validation, text="Hardware, metadata fidelity and operational acceptance need separate tests.",
              wraplength=780).pack(anchor="w", pady=14)
    measured = ttk.Frame(notebook, padding=14)
    notebook.add(measured, text="Performance")
    mstatus = tk.StringVar(measured, "Refresh to read recent per-run phase measurements.")
    toolbar = ttk.Frame(measured)
    toolbar.pack(fill="x")
    status_line = ttk.Label(measured, textvariable=mstatus, wraplength=810, style="Muted.TLabel")
    status_line.pack(anchor="w", pady=6)
    chart_area = ttk.Frame(measured)
    chart_area.pack(fill="x", pady=(0, 4))
    phase_detail = tk.StringVar(measured, "Select a run for its recorded phase timings.")
    phase_label = ttk.Label(measured, textvariable=phase_detail, wraplength=810)
    phase_label.pack(side="bottom", fill="x", pady=(3, 0))
    mtree = _table(measured, ("Case", "Status", "Format", "Slowest phase", "Create MiB/s", "Hash MiB/s", "Saved %"),
                   (100, 90, 90, 180, 105, 105, 85))
    chart = PerformanceChart(chart_area, mtree)
    chart.pack(fill="x")

    def size_chart(event):
        wrap = max(240, event.width - 42)
        phase_label.configure(wraplength=wrap)
        status_line.configure(wraplength=wrap)
        chart.plot.configure(height=max(90, min(205, event.height // 4)))

    measured.bind("<Configure>", size_chart)
    show_chart = tk.BooleanVar(measured, True)

    def toggle_chart():
        if show_chart.get():
            chart_area.pack(fill="x", pady=(0, 4), after=status_line)
        else:
            chart_area.pack_forget()

    ttk.Checkbutton(toolbar, text="Chart", variable=show_chart, command=toggle_chart).pack(side="right")
    measured_rows = {}
    def number(row, name):
        value = row["metrics"].get(name)
        return f"{value:,.2f}" if value is not None else "—"
    def render_measured(data):
        mtree.delete(*mtree.get_children())
        measured_rows.clear()
        phase_detail.set("Select a run for its recorded phase timings.")
        for row in data["rows"]:
            rid = row["run_id"]
            measured_rows[rid] = row
            mtree.insert("", "end", iid=rid, values=(row["case_id"], row["status"], row["archive_format"],
                (row["slowest"] or "Unavailable").removesuffix(" Seconds"), number(row, "Archive Creation MiB/s"),
                number(row, "Archive Hash MiB/s"), number(row, "Storage Saved Percent")))
        chart.set_rows(data["rows"])
        if not measured_rows:
            phase_detail.set("Phase timings appear after a job completes.")
        mstatus.set(f"{len(data['rows'])} recent completed records  •  " + data["scope"])
    def phase_selected(*_):
        row = measured_rows.get(mtree.selection()[0]) if mtree.selection() else None
        if row:
            phase_detail.set(row["case_name"] + "\n" + "   •   ".join(
                f"{key.removesuffix(' Seconds')} {value:.3f}s" for key, value in row["metrics"].items()
                if key.endswith(" Seconds")))
    mtree.bind("<<TreeviewSelect>>", phase_selected, add="+")
    def load_measured():
        chart.set_rows([])
        mtree.delete(*mtree.get_children())
        measured_rows.clear()
        phase_detail.set("")
        _async(measured, mstatus, measured_performance, render_measured, (refresh_measured,))
    refresh_measured = ttk.Button(toolbar, text="Refresh", style="Accent.TButton", command=load_measured)
    refresh_measured.pack(side="left")
    ttk.Button(toolbar, text="Scratch benchmark", command=lambda: operations(app, "benchmark")).pack(side="left", padx=4)
    ttk.Button(toolbar, text="Concurrency plan", command=lambda: operations(app, "storage-plan")).pack(side="left")
    def first_view(_):
        if notebook.select() == str(measured):
            notebook.unbind("<<NotebookTabChanged>>", load_once)
            load_measured()

    load_once = notebook.bind("<<NotebookTabChanged>>", first_view, add="+")
    load_health()
    return notebook
