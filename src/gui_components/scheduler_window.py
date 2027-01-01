"""Local scheduler desktop. Navigation never starts a runner or contacts a destination."""
import datetime as dt
import json
import queue
import shutil
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from cli import build_parser
from gui_components.themes import theme
from gui_components.design import scrollbars, SMALL
from gui_components.transfers_window import (
    FTP_WARNING, confirm_scheduled_ftp, connection_address, destination_summary, protocol_label,
)
from local_schedule import schedule
from operations import operations
from schedule_calendar import calendar_window, frequency


def _run(parent, read, callback, *, timeout=None):
    """Run database access and service checks off Tk. Dispose pending polls on close."""
    replies = queue.SimpleQueue()
    deadline = time.monotonic() + timeout if timeout is not None else None

    def work():
        try:
            replies.put((read(), None))
        except (Exception, SystemExit) as error:
            replies.put((None, str(error) or type(error).__name__))

    def poll():
        nonlocal timer
        try:
            reply = replies.get_nowait()
        except queue.Empty:
            if deadline is not None and time.monotonic() >= deadline:
                parent.unbind("<Destroy>", binding)
                callback(None, "Timed out")
                return
            timer = parent.after(60, poll)
            return
        parent.unbind("<Destroy>", binding)
        callback(*reply)

    def closed(event):
        if event.widget is parent:
            parent.after_cancel(timer)

    binding = parent.bind("<Destroy>", closed, add="+")
    timer = parent.after(60, poll)
    threading.Thread(target=work, daemon=True).start()


def task_name(settings):
    if "watch" in settings:
        return "Package + upload" if settings.get("upload_profile") else "Watch folder"
    for field, label in (("transfer_id", "Remote check"), ("remote", "Upload"),
                         ("lab_profile", "Lab check-in"), ("inbox", "Lab collection"),
                         ("tiers", "Case tiering"), ("tier", "Replication"),
                         ("check_root", "Media check"), ("run", "Integrity scrub")):
        if field in settings:
            return label
    return "Unknown job"


def protection_summary(protection):
    archive = "Encrypted 7z" if protection.get("password_file") else "Unencrypted ZIP"
    manifest = "Manifest signing enabled" if protection.get("signing_key") else "Unsigned manifest"
    return f"{archive}    •    {manifest}"


def interrupted_delivery(result):
    return next((item for item in result.get("deliveries", [])
                 if item.get("status") == "review" and item.get("transfer_id")), None)


def summary(job):
    settings = json.loads(job["settings"])
    result = json.loads(job["result"])
    due = dt.datetime.fromtimestamp(job["due"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
    last = result.get("status", "No result")
    attention = last not in {"pass", "No result"}
    lines = []
    if "watch" in settings:
        watch, output = settings["watch"]
        policy = settings.get("protection", {})
        lines.extend((protection_summary(policy), f"Watch folder\t{watch}", f"Output folder\t{output}"))
        if policy.get("signer"):
            lines.append(f"Signer SHA-256\t{policy['signer']}")
    if settings.get("upload_profile"):
        lines.append(f"Destination\t{settings['upload_profile']}    {settings.get('upload_remote', '')}")
        if settings.get("upload_protocol") == "ftp" or settings.get("allow_plaintext_ftp"):
            lines.append("Unencrypted FTP    Login and file transfers have no transport encryption.")
        elif settings.get("upload_protocol"):
            lines.append(f"Protocol\t{settings['upload_protocol'].upper()}")
    if "remote" in settings:
        lines.append(f"Destination\t{settings['remote']}")
    if settings.get("run"):
        lines.append("Runs\t" + ",  ".join(settings["run"]))
    if not lines:
        lines.append(task_name(settings))
    if result.get("error"):
        lines.insert(0, str(result["error"]))
    if result.get("deliveries"):
        verified = sum(item.get("status") == "verified" for item in result["deliveries"])
        lines.append(f"Last delivery\t{verified} of {len(result['deliveries'])} verified")
        interrupted = interrupted_delivery(result)
        if interrupted:
            lines.insert(0, f"Review transfer {interrupted['transfer_id']} in Reports. "
                            "Resuming the schedule will not retry this transfer.")
    lines.append(f"Last update\t{job['updated']}")
    if attention:
        lines.append(f"Last result\t{last}")
    return (job["name"], task_name(settings), frequency(job), due, job["state"].title(),
            "Review" if attention else last.capitalize()), attention, "\n".join(lines)


def watch_arguments(name, source, output, cadence, first, interval, profile=None, chunked=False, *,
                    password_file=None, signing_key=None, trusted_public_key=None):
    if not all(value.strip() for value in (name, source, output, first)):
        raise ValueError("Enter a name, watch folder, output folder and first run in UTC.")
    if cadence not in {"daily", "weekly", "monthly", "custom"}:
        raise ValueError("Choose a frequency.")
    if chunked and not profile:
        raise ValueError("Choose a destination before enabling chunked uploads.")
    if (signing_key is None) != (trusted_public_key is None):
        raise ValueError("Manifest signing requires a private signing key and the trusted public key.")
    if any(not value.isprintable() or value.startswith("-") for value in (name, source, output, first) if value):
        raise ValueError("Use printable values without a leading dash.")
    args = ["schedule", "watch", "--name", name, "--watch", source, output,
            "--cadence", cadence, "--at-utc", first]
    if cadence == "custom":
        if not interval.isdecimal() or not 60 <= int(interval) <= 31536000:
            raise ValueError("Custom interval must be 60 to 31536000 seconds.")
        args.extend(["--every", interval])
    if profile:
        args.extend(["--upload-profile", profile["name"], "--upload-fingerprint", profile["fingerprint"]])
    if chunked:
        args.append("--chunked")
    for path, flag, label in ((password_file, "--archive-password-file", "archive password file"),
                              (signing_key, "--signing-key", "private signing key"),
                              (trusted_public_key, "--trusted-public-key", "trusted public key")):
        if path is not None:
            if not path.strip() or not path.isprintable() or path.startswith("-"):
                raise ValueError(f"Choose the {label} with Browse.")
            args.extend([flag, path])
    return args


def _output_space(path):
    """Best-effort local estimate. The runner checks again for each new package."""
    if path.startswith(("//", "\\\\")):
        return None
    return f"{shutil.disk_usage(path).free / (1024 ** 3):,.2f} GiB"


def watch_editor(parent, refresh, first_run=""):
    """An empty destination always means local-only packaging."""
    from transfer_profiles import list_profiles
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Schedule packaging")
    win.transient(parent)
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    panel.columnconfigure(1, weight=1)
    ttk.Label(panel, text="Schedule packaging", style="Title.TLabel").grid(row=0, columnspan=3, sticky="w")
    ttk.Label(panel, text="Place NAME.ready.json with a case_id beside each stable NAME folder. Originals stay in place.",
              style="Muted.TLabel", wraplength=680).grid(row=1, columnspan=3, sticky="w", pady=(4, 12))
    controls = []
    folder_fields = []
    type_paths = tk.BooleanVar(win)

    def field(n, title, value="", folder=False, options=None):
        ttk.Label(panel, text=title).grid(row=n, column=0, sticky="w", padx=(0, 18), pady=4)
        if options is None:
            text = tk.StringVar(panel, value)
            entry = ttk.Entry(panel, width=47, textvariable=text)
            # Tk stores only a Tcl name. Keep the variable alive with its field.
            entry.field_text = text
        else:
            entry = ttk.Combobox(panel, values=options, state="readonly", width=42)
            entry.set(value)
        controls.append(entry)
        entry.grid(row=n, column=1, columnspan=1 if folder else 2, sticky="ew", pady=3)
        if folder:
            folder_fields.append(entry)
            def select():
                chosen = filedialog.askdirectory(parent=win, mustexist=True)
                if chosen:
                    text.set(chosen)
                    entry.xview_moveto(1.0)
            browse = ttk.Button(panel, text="Browse", command=select)
            browse.grid(row=n, column=2, sticky="e", padx=(8, 0))
            controls.append(browse)
        return entry

    name = field(2, "Schedule name")
    source = field(3, "Watch folder", folder=True)
    output = field(4, "Output folder", folder=True)
    path_toggle = ttk.Checkbutton(panel, text="Enter folder paths manually", variable=type_paths,
                                  command=lambda: options_changed())
    path_toggle.grid(row=5, column=1, columnspan=2, sticky="w", pady=(0, 5))
    controls.append(path_toggle)
    cadence = field(6, "Frequency", "Daily", options=["Daily", "Weekly", "Monthly", "Custom"])
    soon = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5)
    first = field(7, "First run (UTC)", first_run or soon.strftime("%Y-%m-%d %H:%M"))
    every = field(8, "Custom interval (s)", "3600")
    ttk.Label(panel, text="YYYY-MM-DD HH:MM sets the time, weekday or day of month. Custom intervals start at completion.",
              style="Muted.TLabel", wraplength=680).grid(row=9, columnspan=3, sticky="w", pady=(3, 8))
    warning = ""
    try:
        profiles = list_profiles()
    except Exception:
        profiles = []
        warning = "Saved destinations unavailable. Check Transfers."
    destination = field(10, "After verification", options=["Keep locally"] + [
        f"{protocol_label(p)}   •   {p['remote']}" for p in profiles])
    destination.current(0)
    chunked = tk.BooleanVar(win)
    chunks = ttk.Checkbutton(panel, text="Use 64 MiB upload checkpoints", variable=chunked)
    chunks.grid(row=11, column=1, columnspan=2, sticky="w", pady=3)
    controls.append(chunks)

    protection = {}

    def protection_field(row, key, label, title, enabled=None):
        if enabled is None:
            enabled = tk.BooleanVar(win)
            switch = ttk.Checkbutton(panel, text=label, variable=enabled, command=lambda: options_changed())
            controls.append(switch)
        else:
            switch = ttk.Label(panel, text=label)
        switch.grid(row=row, column=0, sticky="w", padx=(0, 10))
        path = tk.StringVar(win)
        entry = ttk.Entry(panel, textvariable=path, width=38, state="disabled")
        entry.grid(row=row, column=1, sticky="ew", pady=3)

        def select():
            selected = filedialog.askopenfilename(parent=win, title=title)
            if selected:
                path.set(selected)
                entry.xview_moveto(1.0)

        browse = ttk.Button(panel, text="Browse", command=select, state="disabled")
        browse.grid(row=row, column=2, sticky="e", padx=(8, 0))
        controls.extend((entry, browse))
        protection[key] = (enabled, path, entry, browse)
        return enabled

    protection_field(12, "password_file", "Encrypt archive (7z)", "Select a single-line UTF-8 archive password file")
    signing = protection_field(13, "signing_key", "Sign manifest", "Select an RSA or EC private signing key (PEM)")
    protection_field(14, "trusted_public_key", "Trusted public key",
                     "Select the independently trusted public key (PEM)", signing)
    ttk.Label(panel, text="Keep password and key files outside the watch, output and app data folders.",
              style="Muted.TLabel", wraplength=680).grid(row=15, columnspan=3, sticky="w", pady=(4, 5))
    hint = warning or "A running scheduler is required. Configure destinations in Transfers."
    status = ttk.Label(panel, text=hint, style="Muted.TLabel", wraplength=660)
    status.grid(row=16, columnspan=3, sticky="w", pady=(4, 9))

    def options_changed(*_):
        for entry in folder_fields:
            entry.configure(state="normal" if type_paths.get() else "readonly")
        for enabled, path, entry, browse in protection.values():
            if not enabled.get():
                path.set("")
            entry.configure(state="readonly" if enabled.get() else "disabled")
            browse.configure(state="normal" if enabled.get() else "disabled")
        destination.configure(state="readonly" if profiles else "disabled")
        every.configure(state="normal" if cadence.get() == "Custom" else "disabled")
        if destination.current() <= 0:
            chunked.set(False)
        chunks.configure(state="normal" if destination.current() > 0 else "disabled")

    cadence.bind("<<ComboboxSelected>>", options_changed)
    destination.bind("<<ComboboxSelected>>", options_changed)
    options_changed()

    def done(_, error):
        if error:
            for widget in controls:
                widget.configure(state="readonly" if isinstance(widget, ttk.Combobox) else "normal")
            options_changed()
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            status.configure(text=error)
            return
        win.destroy()
        refresh()

    def create():
        index = destination.current()
        profile = profiles[index-1] if index > 0 else None
        selected = {key: path.get() for key, (enabled, path, _, _) in protection.items() if enabled.get()}
        try:
            args = watch_arguments(name.get().strip(), source.get(), output.get(), cadence.get().lower(),
                                   first.get().strip(), every.get().strip(), profile, chunked.get(), **selected)
        except ValueError as exc:
            status.configure(text=str(exc))
            return
        timing = f"Every {every.get()} seconds" if cadence.get() == "Custom" else cadence.get()
        notice = (f"Enable {name.get()}?\n{timing} starting {first.get()} UTC.\n\n"
                  f"Watch folder    {source.get()}\nOutput folder    {output.get()}\n"
                  f"Originals stay in place.\n\n{protection_summary(selected)}\n")
        if "password_file" in selected:
            notice += f"Password file    {selected['password_file']}\n"
        if "signing_key" in selected:
            notice += f"Private signing key    {selected['signing_key']}\n"
            notice += f"Trusted public key    {selected['trusted_public_key']}\n"
        if profile:
            notice += (f"\nTransport    {protocol_label(profile)}    {connection_address(profile)}\n"
                       f"Automatically upload new verified packages to {profile['remote']} "
                       "and verify by SHA-256 readback. Review interrupted deliveries before resuming.")
        else:
            notice += "\nLocal packaging only. No remote upload."

        def local_review():
            try:
                space = _output_space(target)
            except OSError:
                space = None
            if profile:
                from destination_check import latest_check
                return space, latest_check(profile["name"], profile["fingerprint"])
            return space, None

        def review(info, error):
            space, result = info or (None, None)
            prompt = notice + f"\n\nFree output space now    {space or 'Unavailable'}"
            if profile:
                if error:
                    prompt += "\nDestination test history unavailable."
                elif result is None:
                    prompt += "\nNo destination test recorded. Use Transfers to test before scheduling."
                else:
                    prompt += "\n" + destination_summary(result)[0]
                    if not result["current"] or result["status"] != "verified":
                        prompt += "\nReview the test result in Transfers before scheduling."
            if not messagebox.askyesno("Enable schedule", prompt, parent=win, default="no"):
                return done(None, hint)
            if profile and not confirm_scheduled_ftp(win, profile, args):
                return done(None, hint)
            win.protocol("WM_DELETE_WINDOW", win.bell)
            status.configure(text="Saving schedule…")
            _run(win, lambda: schedule(build_parser().parse_args(args)), done)

        target = output.get()
        for widget in controls:
            widget.configure(state="disabled")
        status.configure(text="Checking output space…")
        _run(win, local_review, review, timeout=2)

    save = ttk.Button(panel, text="Review and enable", command=create, style="Accent.TButton")
    save.grid(row=17, column=1, columnspan=2, sticky="e")
    controls.append(save)
    name.focus_set()
    return win


def _table(parent, columns, widths, height=4):
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    view = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse",
                        style="Runs.Treeview", height=height)
    for col, size in zip(columns, widths):
        view.heading(col, text=col, anchor="w")
        view.column(col, width=size, minwidth=75, anchor="w")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    view.grid(row=0, column=0, sticky="nsew")
    scrollbars(view, horizontal=True)
    view.tag_configure("review", foreground=theme.RED)
    view.tag_configure("paused", foreground=theme.FG2)
    return view


def _text(parent, height):
    panel = ttk.Frame(parent)
    panel.pack(fill="both", expand=True)
    detail = tk.Text(panel, state="disabled", height=height, width=20, padx=12, pady=9, wrap="word",
                     bg=theme.BG2, fg=theme.FG, spacing1=3)
    panel.rowconfigure(0, weight=1)
    panel.columnconfigure(0, weight=1)
    detail.configure(tabs=(detail.tk.call("font", "measure", SMALL, "Signer SHA-256     "),),
                     highlightthickness=0)
    detail.grid(row=0, column=0, sticky="nsew")
    scrollbars(detail)
    return detail


def _show(detail, text):
    detail.configure(state="normal")
    detail.delete("1.0", "end")
    detail.insert("1.0", text)
    detail.configure(state="disabled")


def _matched_attempt(item, profiles, attempts):
    """Only highlight the pinned upload. Viewing a report must never start a transfer."""
    profile = profiles.get(item.get("profile"))
    if not profile or not item.get("fingerprint") or item["fingerprint"] != profile.get("fingerprint"):
        return None
    if not item.get("remote") or item["remote"] != profile.get("remote"):
        return None
    for key, record in attempts.items():
        if record.get("operation") not in ("send", "resume"):
            continue
        if all(item.get(origin) and item[origin] == record.get(target) for origin, target in (
            ("transfer_id", "id"), ("run_id", "run"), ("remote", "remote"),
            ("manifest_sha256", "manifest"), ("fingerprint", "fingerprint"),
        )):
            return key
    return None


def report_window(parent, job=None):
    from local_schedule import reports
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Schedule reports")
    win.geometry("800x540")
    panel = ttk.Frame(win, padding=14)
    panel.pack(fill="both", expand=True)
    ttk.Label(panel, text=job["name"] if job else "Scheduler alerts", style="Heading.TLabel", wraplength=740).pack(anchor="w")
    bar = ttk.Frame(panel)
    bar.pack(fill="x", pady=6)
    note = ttk.Label(bar, text="Loading the latest 50 attempts…", style="Muted.TLabel", wraplength=580)
    note.pack(side="left")
    view = _table(panel, ("Schedule", "Started (UTC)", "Finished (UTC)", "Result"), (150, 200, 200, 100))
    detail = _text(panel, 9)
    records = {}
    recovery = None

    def open_transfer():
        if not recovery:
            return
        from transfer_profiles import load_profile
        item = recovery
        link.configure(state="disabled")

        def checked(profile, error):
            if recovery is not item:
                return
            link.configure(state="normal")
            if error or not item.get("fingerprint") or profile.get("fingerprint") != item["fingerprint"]:
                messagebox.showwarning("Check connection",
                                       "The original connection or its credentials could not be confirmed.", parent=win)
                return
            parent.workspace.show("Transfers")
            transfers = parent.workspace.transfers
            key = _matched_attempt(item, transfers.profiles, transfers.attempts)
            if not key:
                messagebox.showwarning("Check transfer history",
                                       "No exact match in recent transfers. Review the transfer ID and manifest "
                                       "before taking any action.", parent=win)
                return
            transfers.name.set(item["profile"])
            transfers.selected()
            transfers.history.selection_set(key)
            transfers.history.see(key)
            transfers.history.focus(key)
            transfers.history.focus_set()
            win.destroy()

        _run(win, lambda: load_profile(item["profile"]), checked, timeout=5)

    link = ttk.Button(bar, text="Open transfer", command=open_transfer, state="disabled")
    if hasattr(parent, "workspace"):
        link.pack(side="right")

    def show_record(record):
        nonlocal recovery
        result = record.get("result", record)
        recovery = interrupted_delivery(result)
        link.configure(state="normal" if recovery else "disabled")
        text = json.dumps(record, indent=2, ensure_ascii=False)
        if recovery:
            text = (f"Review transfer {recovery['transfer_id']}\n"
                    "Stop all writers. Check the destination and use Verify copy in Transfers before considering "
                    "Resume. The schedule will not retry this transfer automatically.\n\n" + text)
        elif record.get("status") == "running" and result.get("deliveries"):
            text = ("This attempt is marked running. If interrupted, stop all runners and writers, inspect the "
                    "destination and acknowledge the interruption in Operations before recovery.\n\n" + text)
        _show(detail, text)

    def select(*_):
        if view.selection():
            show_record(records[view.selection()[0]])

    def loaded(items, error):
        if error:
            note.configure(text="Unable to read reports")
            _show(detail, error)
            return
        if not items:
            if not job:
                note.configure(text="No recorded review alerts.")
                return
            note.configure(text="No recorded attempts. Showing the latest saved result, if available.")
            show_record(json.loads(job["result"]))
            return
        note.configure(text=f"{len(items)} recent attempts   •   Newest first")
        for item in items:
            row = view.insert("", "end", values=(item["name"], item["started_utc"], item["finished_utc"] or "—", item["status"]),
                              tags=(item["status"],))
            records[row] = item
        view.selection_set(view.get_children()[0])
        select()

    view.bind("<<TreeviewSelect>>", select)
    _run(win, lambda: reports(job["name"]) if job else reports(reviews_only=True), loaded)
    return win


def scheduler_workspace(parent, app):
    root = ttk.Frame(parent, padding=(0, 4))
    root.pack(fill="both", expand=True)
    header = ttk.Frame(root)
    header.pack(fill="x", pady=(0, 10))
    ttk.Label(header, text="Scheduler", style="Title.TLabel").pack(side="left")
    ttk.Button(header, text="Schedule packaging", style="Accent.TButton",
               command=lambda: watch_editor(app, refresh)).pack(side="right")
    more = ttk.Menubutton(header, text="Other jobs")
    menu = tk.Menu(more, tearoff=False)
    more.configure(menu=menu)
    more.pack(side="right", padx=6)

    def open_dialog(dialog):
        dialog.bind("<Destroy>", lambda e: refresh() if e.widget is dialog else None, add="+")

    for title, kind in (("Integrity scrub", "scrub"), ("Media check", "media-check"),
                        ("Upload one package", "remote"), ("Remote integrity check", "remote-check"),
                        ("Replication", "replicate"), ("Storage tiering", "tiering"),
                        ("Lab check-in", "check-in"), ("Lab collection", "collect")):
        menu.add_command(label=title, command=lambda value=kind: open_dialog(
            operations(app, initial="schedule", preset={"action": value})))
    ttk.Button(header, text="Calendar", command=lambda: open_dialog(calendar_window(app))).pack(side="right")
    footer = ttk.Frame(root)
    footer.pack(fill="x", side="bottom", pady=(10, 0))
    service = ttk.Label(footer, text="Scheduled jobs require an active runner.", style="Muted.TLabel",
                        anchor="w", width=1)
    service.pack(side="left", fill="x", expand=True)

    def check_status():
        from scheduler_service import control

        def done(result, error):
            check.state(["!disabled"])
            if error:
                service.configure(text="Could not check registration")
                messagebox.showerror("Scheduler service", error, parent=app)
            elif result["status"] == "registered":
                service.configure(text="Registered for this user. Check reports for execution.")
            else:
                service.configure(text="Registration unconfirmed. Check service setup.")
                messagebox.showinfo("Scheduler service", result.get("detail") or "Review registration.", parent=app)

        check.state(["disabled"])
        service.configure(text="Checking registration…")
        _run(root, lambda: control("status"), done)

    ttk.Button(footer, text="Service setup", command=lambda: operations(
        app, initial="scheduler-service", preset={"action": "plan"})).pack(side="right")
    check = ttk.Button(footer, text="Check service", command=check_status)
    check.pack(side="right", padx=6)
    filters = ttk.Frame(root)
    filters.pack(fill="x", pady=(0, 8))
    info = ttk.Label(filters, text="Reading local schedules…", style="Muted.TLabel", width=1)
    info.pack(side="left", fill="x", expand=True)
    update = ttk.Button(filters, text="Refresh", command=lambda: refresh())
    update.pack(side="right")
    ttk.Button(filters, text="Alert history", command=lambda: report_window(app)).pack(side="right", padx=6)
    only_alerts = tk.BooleanVar(root)
    ttk.Checkbutton(filters, text="Needs review", variable=only_alerts, command=lambda: render()).pack(
        side="right", padx=9)
    split = ttk.Panedwindow(root, orient="vertical")
    split.pack(fill="both", expand=True)
    upper, lower = ttk.Frame(split), ttk.Frame(split)
    split.add(upper, weight=3)
    split.add(lower, weight=1)
    table = _table(upper, ("Schedule", "Task", "Frequency", "Due (UTC)", "State", "Last result"),
                   (135, 145, 100, 155, 85, 100), height=3)
    actions = ttk.Frame(lower)
    actions.pack(fill="x", pady=6)
    ttk.Label(actions, text="Schedule details", style="Heading.TLabel").pack(side="left")
    listing = []
    rows = {}
    parser = build_parser()
    busy = False

    def current():
        return rows.get(table.selection()[0]) if table.selection() else None

    def details(*_):
        selected = current()
        for widget, state in ((pause, "enabled"), (resume, "paused"), (report, None)):
            allowed = selected and (not state or state == selected[0]["state"])
            widget.state(["!disabled" if allowed and not busy else "disabled"])
        message = "No schedules need review." if only_alerts.get() else "No schedule selected."
        _show(detail, selected[1] if selected else message)

    def show_report(*_):
        if not busy and current():
            report_window(app, current()[0])

    def render():
        name = current()[0]["name"] if current() else None
        rows.clear()
        table.delete(*table.get_children())
        active = None
        alerts = 0
        for job, (columns, warning, desc) in listing:
            alerts += int(warning)
            if only_alerts.get() and not warning:
                continue
            key = table.insert("", "end", values=columns, tags=("review" if warning else job["state"],))
            rows[key] = (job, desc)
            if job["name"] == name:
                active = key
        if rows:
            selected = active or next(iter(rows))
            table.selection_set(selected)
            table.focus(selected)
            table.see(selected)
        count = "1 schedule" if len(listing) == 1 else f"{len(listing):,} schedules"
        if alerts:
            count += f"    •    {alerts:,} for review"
        info.configure(text=count,
                       style="Heading.TLabel" if alerts else "Muted.TLabel")
        details()

    def refresh(action="list", name=None):
        nonlocal busy
        if not root.winfo_exists() or busy:
            return
        busy = True
        for button in (pause, resume, report, update):
            button.state(["disabled"])

        def read():
            args = ["schedule", action] + ([f"--name={name}"] if name is not None else [])
            items = schedule(parser.parse_args(args))["schedules"]
            return [(job, summary(job)) for job in sorted(items, key=lambda j: j["due"])]

        def received(items, error):
            nonlocal listing, busy
            busy = False
            update.state(["!disabled"])
            if error:
                listing = []
                render()
                info.configure(text="Schedules unavailable. Refresh to retry.")
                _show(detail, error)
                if action != "list":
                    messagebox.showerror("Check schedule", error, parent=app)
                return
            if items != listing or action != "list" or not listing:
                listing = items
                render()
            else:
                details()

        _run(root, read, received)

    def change(action):
        if busy or not current():
            return
        name = current()[0]["name"]
        prompt = f"{action.title()} {name}?"
        if action == "resume":
            prompt += " Overdue jobs can run on the next poll, including configured uploads."
            if interrupted_delivery(json.loads(current()[0]["result"])):
                prompt += "\n\nThis does not retry the interrupted transfer. Review it separately in Reports."
            if json.loads(current()[0]["settings"]).get("allow_plaintext_ftp"):
                prompt += f"\n\n{FTP_WARNING}"
        if messagebox.askyesno("Confirm schedule change", prompt, default="no", parent=app):
            refresh(action, name)

    report = ttk.Button(actions, text="Reports", command=show_report)
    report.pack(side="right")
    resume = ttk.Button(actions, text="Resume", command=lambda: change("resume"))
    resume.pack(side="right", padx=6)
    pause = ttk.Button(actions, text="Pause", command=lambda: change("pause"))
    pause.pack(side="right")
    detail = _text(lower, 4)
    table.bind("<<TreeviewSelect>>", details)
    table.bind("<Double-1>", show_report)
    table.bind("<Return>", show_report)

    def watch():
        nonlocal timer
        refresh()
        timer = root.after(15000, watch)

    timer = None
    watch()
    root.bind("<Destroy>", lambda e: root.after_cancel(timer) if e.widget is root else None, add="+")
    return root
