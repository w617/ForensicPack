"""Desktop forms for finite CLI jobs, isolated from the Tk process."""
import argparse
import contextlib
import io
import multiprocessing
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from cli import build_parser, run_cli

COMMANDS = """storage-catalog drive-health retention-report tier-forecast media-inventory media-check media-restore tape-library scheduler-service schedule watch-once scrub set-case-policy vault-store vault-restore
chunk-export chunk-recover remote-send remote-restore remote-check remote-resume replicate storage-plan benchmark profile-zip evidence-health validate-installation performance-review ntfs-capture ntfs-verify
ntfs-restore par2-create par2-recover inspect-publications recover-publication verify-delivery
verify-signed-custody export-records verify-records transfer-verify complete-case lab-export
lab-import lab-list lab-policy lab-succession lab-assign lab-check lab-queue lab-sync lab-directory lab-fleet lab-snapshot lab-verify-snapshot token-sign check-release sign-release""".split()


def forms():
    group = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    return {name: group.choices[name] for name in COMMANDS}


def arguments(command, fields):
    args = [command]
    for action, value in fields:
        flag = action.option_strings[:1]
        if action.nargs == 0:
            if action.required and not value:
                raise ValueError(f"Confirm {action.dest}")
            if value:
                args.extend(flag)
            continue
        if not value.strip():
            if action.required:
                raise ValueError(f"Enter {action.dest}")
            continue
        for line in value.splitlines():
            items = line.split("|") if action.nargs == 2 else [line]
            if len(items) != (2 if action.nargs == 2 else 1) or any(
                    not s.strip() or s.strip().startswith("-") for s in items):
                raise ValueError(f"Check {action.dest} values")
            args.extend(flag + [s.strip() for s in items])
    return args


def secret_prompt(args):
    if args[0] == "token-sign":
        return "Token PIN"
    if args[0] in {"verify-delivery", "chunk-recover"} and "--ask-password" in args:
        return "Archive password"
    return None


def worker(args, pipe, secret=None):
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            def read_secret(**kwargs):
                if not secret:
                    raise ValueError("Missing private input")
                return secret
            code = run_cli(args, secret_reader=read_secret)
        except SystemExit as exc:
            code = exc.code
        except Exception as exc:
            print(f"Review required — {type(exc).__name__}")
            code = 1
    report = output.getvalue()
    if secret:
        report = report.replace(secret, "[redacted]")
    pipe.send((code, report))
    pipe.close()


def run_isolated(win, args, controls, status, show, confirm):
    """Confirm once, keep private input outside argv, and lock the form until the worker finishes."""
    if not messagebox.askyesno("Confirm operation", confirm, parent=win, default="no"):
        return
    prompt = secret_prompt(args)
    secret = None
    if prompt:
        secret = simpledialog.askstring("Private input", prompt, show="*", parent=win)
        if not secret:
            status.configure(text="Cancelled before starting")
            return
    rx = tx = None
    try:
        ctx = multiprocessing.get_context("spawn")
        rx, tx = ctx.Pipe(False)
        job = ctx.Process(target=worker, args=(args, tx, secret))
        job.start()
    except (OSError, RuntimeError, ValueError) as exc:
        if rx is not None:
            rx.close()
        status.configure(text="Review required")
        show(f"Worker could not start ({type(exc).__name__}). Check system resources and permissions.")
        return
    finally:
        secret = None
        if tx is not None:
            tx.close()

    states = [(w, str(w.cget("state"))) for w in controls if not isinstance(w, ttk.Label)]
    for widget, _ in states:
        widget.configure(state="disabled")
    win.protocol("WM_DELETE_WINDOW", win.bell)
    status.configure(text="Running • Keep ForensicPack open")
    show("")

    def poll():
        try:
            if not rx.poll() and job.is_alive():
                win.after(100, poll)
                return
            code, report = rx.recv()
        except (EOFError, OSError):
            code, report = 1, "Worker stopped unexpectedly. Inspect retained records before retrying."
        rx.close()
        job.join()
        status.configure(text="Review required" if code or job.exitcode else "Command completed • Review results below")
        show(report)
        win.protocol("WM_DELETE_WINDOW", win.destroy)
        for widget, state in states:
            widget.configure(state=state)
    win.after(100, poll)


SCHEDULE_FIELDS = {
    "check-in": {"config", "allow_scrub"},
    "tiering": {"case_id", "hot", "warm", "cold", "warm_after", "cold_after"},
    "watch": {"watch", "upload_profile", "chunked"}, "collect": {"inbox", "keys"}, "scrub": {"run"},
    "media-check": {"run", "root", "media"},
    "remote-check": {"run", "config", "remote", "transfer_id"},
    "remote": {"run", "config", "remote", "chunked"}, "replicate": {"run", "root", "media", "tier", "days"},
}
OPTIONAL_SCHEDULE_FIELDS = {"days", "chunked", "allow_scrub", "upload_profile"}
LABELS = {"hot": "Hot folder | media ID", "warm": "Warm folder | media ID", "cold": "Cold folder | media ID",
          "cadence": "Frequency", "upload_profile": "Upload after verification",
          "warm_after": "Warm after (days)", "cold_after": "Cold after (days)", "chunked": "64 MiB chunks (keep history DB)", "at_utc": "First run UTC", "every": "Interval (seconds)", "delay": "Delay (seconds)",
          "watch": "Watch folder | output", "run": "Run ID", "media": "Media ID", "days": "Minimum age (days)"}


def inactive_fields(command, values):
    """Use the same action rules for editability and for the arguments sent to the worker."""
    action = values.get("action")
    inactive = set()
    if command == "schedule":
        if values.get("cadence", "custom") != "custom":
            inactive.add("every")
        if action == "watch" and not values.get("upload_profile"):
            inactive.add("chunked")
        # A calendar shortcut starts with UTC populated. Clearing it unlocks delay.
        when = values.get("at_utc", "").strip()
        delay = values.get("delay", "").strip()
        if when and not delay:
            inactive.add("delay")
        elif delay and not when:
            inactive.add("at_utc")
    elif command == "scheduler-service" and action != "register":
        inactive.add("apply")
    elif command == "tape-library":
        if action != "load":
            inactive.update(("drive", "slot", "barcode"))
        if action not in ("load", "reconcile"):
            inactive.add("exclusive_control")
    elif command == "lab-policy":
        if action not in ("initialize", "enroll", "rotate", "revoke"):
            inactive.update(("admin_key", "admin_public", "reason"))
        if action != "status":
            inactive.add("expected_head")
        if action not in ("enroll", "rotate", "revoke"):
            inactive.add("station")
        if action not in ("enroll", "rotate"):
            inactive.add("station_key")
    elif command == "lab-succession" and action not in ("rotate-admin", "recover-admin"):
        inactive.add("successor_key")
    return inactive


def operations(parent, initial="storage-catalog", first_run="", receipt=None, *, preset=None):
    from gui_components import workflows
    dedicated = {"verify-delivery": workflows.verify_delivery, "chunk-recover": workflows.chunk_recover,
                 "lab-snapshot": workflows.lab_snapshot, "scrub": workflows.scrub}
    if initial in dedicated:
        return dedicated[initial](parent, preset)

    win = tk.Toplevel(parent)
    win.title("ForensicPack • Operations")
    win.geometry(f"900x{min(780, win.winfo_screenheight()-90)}")
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    choices = forms()
    selector = ttk.Combobox(panel, values=list(choices), state="readonly")
    selector.pack(fill="x")
    selector.set(initial)
    description = ttk.Label(panel, wraplength=780)
    description.pack(anchor="w", pady=8)
    form = ttk.Frame(panel)
    form.pack(fill="x")
    form.columnconfigure(1, weight=1)
    fields = []
    bar = ttk.Frame(panel)
    bar.pack(fill="x", pady=8)
    status = ttk.Label(bar, text="Ready")
    status.pack(side="left")
    result = ScrolledText(panel, height=8, wrap="word", state="disabled")
    result.pack(fill="both", expand=True)

    def show(value):
        result.configure(state="normal")
        result.delete("1.0", "end")
        result.insert("1.0", value)
        result.configure(state="disabled")

    dialogs = {}
    destinations = {}
    inputs = {}
    pinned = {}

    def update_fields(event=None, *_):
        if selector.instate(["disabled"]):
            return
        inactive = inactive_fields(selector.get(), {a.dest: get() for a, get in fields})
        for key, (widget, pickers) in inputs.items():
            if key in pinned:
                continue
            locked = key in inactive or (key == "upload_profile" and not destinations)
            if isinstance(widget, ttk.Checkbutton):
                # A permission for one action must not carry over to a different action.
                if locked or (key == "exclusive_control" and getattr(event, "widget", None) is inputs["action"][0]):
                    widget.setvar(str(widget.cget("variable")), False)
            state = "readonly" if isinstance(widget, ttk.Combobox) else "normal"
            widget.configure(state="disabled" if locked else state)
            for picker in pickers:
                picker.configure(state="disabled" if locked else "normal")

    def open_form(key, opener, settings):
        dialog = dialogs.get(key)
        if dialog is None or not dialog.winfo_exists():
            dialogs[key] = opener(parent, settings)
        else:
            dialog.deiconify()
            dialog.lift()

    def render(event=None, action="watch"):
        fields.clear()
        destinations.clear()
        inputs.clear()
        pinned.clear()
        for widget in form.winfo_children():
            widget.destroy()
        command = selector.get()
        parser = choices[command]
        show(parser.format_help())
        status.configure(text="Ready")
        button.configure(text="Review and run", command=start)
        if command in dedicated:
            description.configure(text="Open the form to choose inputs and review settings before running.")
            button.configure(text="Open form", command=lambda: open_form(command, dedicated[command], None))
            return
        description.configure(text="* Required   •   Use separate lines for multiple entries. Separate paired values with |. "
                              "Use independently trusted keys and digests. Stop all runners before acknowledging a crash.")
        if selector.get() == "lab-directory":
            description.configure(text="Windows preview only. Enter one role | DOMAIN-qualified group per line. "
                                  "Roles are View, Administer, Import, Export, Assign and Execute. No group policy changes.")
        if selector.get() == "lab-sync":
            description.configure(text="Contact a trusted server over mutual TLS. To authorize one signed scrub, supply "
                                  "the pinned administrator public key and station signing key pair. Omit all three for contact only.")
        if selector.get() == "lab-succession":
            description.configure(text="Reserve a separate offline recovery public key. Rotation requires the current "
                                  "administrator. Recovery requires the reserve. Both require a new key pair and clear "
                                  "the reserve. Retain the new policy head independently.")
        if selector.get() == "tape-library":
            description.configure(text="Status reads the Linux changer. Load physically moves one cartridge. "
                                  "Stop all other controllers first. Reconcile checks an interrupted move without retrying.")
        if selector.get() == "scheduler-service":
            description.configure(text="Plan and status are read-only. Register + Apply enables per-user scheduling, "
                                  "which can immediately run due jobs. Use only an approved stable native installation.")
        if selector.get() == "lab-verify-snapshot":
            description.configure(text="Replay an exported policy without modifying local trust. Add station key PEM files, one path per line, to reverify workstation report and receipt signatures in addition to the administrator export.")
        if selector.get() == "chunk-export":
            description.configure(text="Export the verified chunk map to a new file. Protect the archive names and "
                                  "retain the reported SHA-256 separately from the index.")
        if selector.get() == "remote-resume":
            description.configure(text="Select the original trusted profile. Confirm all previous writers and rclone "
                                  "processes have stopped. Existing volumes must pass SHA-256 readback.")
        scheduled = selector.get() == "schedule"
        required = set()
        visible = {"action"}
        if scheduled:
            if action in SCHEDULE_FIELDS:
                required = {"name"} | (SCHEDULE_FIELDS[action] - OPTIONAL_SCHEDULE_FIELDS)
                visible |= SCHEDULE_FIELDS[action] | {"name", "at_utc", "delay", "every", "cadence"}
            elif action in {"pause", "resume", "acknowledge"}:
                visible.add("name")
                required.add("name")
            elif action == "reports":
                visible.add("name")
            description.configure(text="* Required   •   First run YYYY-MM-DD HH:MM UTC or delay in seconds. "
                                  "Clear one to edit the other. "
                                  "Interval applies to custom frequency only. One run ID per line. "
                                  "Single uploads pause after one attempt. Stop all runners before acknowledging a crash.")
            if action == "watch":
                description.configure(text="Use NAME.ready.json beside each case folder. Choose a saved destination to upload "
                                      "verified packages or leave it blank for local packaging. First run YYYY-MM-DD HH:MM UTC. "
                                      "Clear the first run to use a delay. Interval applies to custom frequency only.")
            if action == "check-in":
                description.configure(text="Select a protected JSON lab profile. Allow scrub opts in to one "
                                      "administrator-signed integrity check per contact. Failures pause the job.")
            if action == "tiering":
                visible = {"action"}
                settings = {"at_utc": first_run}
                if command == initial and preset and preset.get("action") == action:
                    settings.update(preset)
                description.configure(text="Open the tiering form to choose the case, media, timing and age thresholds.")
                button.configure(text="Open tiering form", command=lambda: open_form(action, workflows.tiering, settings))
        # Leave room for the verification report on smaller desktop displays.
        second_column = {
            "lab-sync": {"station", "report", "admin_public", "station_key", "station_public"},
        }.get(selector.get(), set())
        form.columnconfigure(4, weight=int(bool(second_column)))
        rows = [0, 0]
        for a in parser._actions:
            if scheduled and a.dest not in visible:
                continue
            if a.dest == "help":
                continue
            side = int(a.dest in second_column)
            offset = 3 * side
            row = rows[side]
            rows[side] += 1
            label = LABELS.get(a.dest, a.dest.replace("_", " ").capitalize())
            if a.required or a.dest in required:
                label += " *"
            ttk.Label(form, text=label).grid(row=row, column=offset, sticky="w", padx=(16 if side else 5, 5))
            buttons = []
            if a.nargs == 0:
                var = tk.BooleanVar(form)
                widget = ttk.Checkbutton(form, variable=var)
                getter = var.get
            elif scheduled and a.dest == "upload_profile":
                from transfer_profiles import list_profiles
                try:
                    destinations.update((item["name"], item) for item in list_profiles())
                except Exception:
                    status.configure(text="Saved destinations unavailable. Check Transfers.")
                widget = ttk.Combobox(form, state="readonly", values=["", *destinations])
                getter = widget.get
                widget.bind("<<ComboboxSelected>>", update_fields)
            elif isinstance(a, argparse._AppendAction):
                widget = tk.Text(form, height=2, width=40)
                getter = lambda w=widget: w.get("1.0", "end-1c")
            elif a.choices:
                widget = ttk.Combobox(form, state="readonly", values=[
                    v for v in a.choices if v != "serve"])
                getter = widget.get
                if scheduled and a.dest == "action":
                    widget.set(action)
                    widget.bind("<<ComboboxSelected>>", lambda e: render(action=e.widget.get()))
                elif scheduled and a.dest == "cadence":
                    widget.set("custom")
                    widget.bind("<<ComboboxSelected>>", update_fields)
                elif a.dest == "action":
                    widget.bind("<<ComboboxSelected>>", update_fields)
            else:
                var = tk.StringVar(form)
                if scheduled and a.dest == "at_utc":
                    var.set(first_run)
                if scheduled and a.dest == "every":
                    var.set(str(a.default))
                widget = ttk.Entry(form, textvariable=var)
                getter = var.get
                if a.type is Path:
                    pickers = [("File", filedialog.askopenfilename), ("Folder", filedialog.askdirectory)]
                    if second_column:
                        pickers = pickers[:1]
                    for col, (title, picker) in enumerate(pickers, 2 + offset):
                        def choose(p=picker, v=var):
                            path = p(parent=win)
                            if path:
                                v.set(path)
                        picker = ttk.Button(form, text=title, command=choose, width=6 if second_column else 9)
                        picker.grid(row=row, column=col)
                        buttons.append(picker)
            if selector.get() == initial and preset and a.dest in preset:
                proposed = preset[a.dest]
                if isinstance(widget, ttk.Checkbutton):
                    var.set(bool(proposed))
                elif isinstance(widget, tk.Text):
                    widget.insert("1.0", proposed)
                elif isinstance(widget, ttk.Combobox) and not (scheduled and a.dest == "action"):
                    if proposed in widget.cget("values"):
                        widget.set(proposed)
                elif isinstance(widget, ttk.Entry) and not isinstance(widget, ttk.Combobox):
                    var.set(proposed)
            if receipt and command == initial and a.dest in ("run", "remote", "transfer_id"):
                pinned[a.dest] = receipt["id" if a.dest == "transfer_id" else a.dest]
                var.set(pinned[a.dest])
                widget.configure(state="readonly")
            if scheduled and a.dest in ("at_utc", "delay"):
                var.trace_add("write", update_fields)
            widget.grid(row=row, column=1 + offset, sticky="ew", pady=2)
            inputs[a.dest] = (widget, buttons)
            fields.append((a, getter))
        update_fields()

    def start():
        try:
            params = {a.dest: get() for a, get in fields}
            params.update(pinned)
            inactive = inactive_fields(selector.get(), params)
            values = [(a, params[a.dest]) for a, _ in fields if a.dest not in inactive]
            destination = None
            if selector.get() == "schedule":
                action = params["action"]
                if params.get("at_utc", "").strip() and params.get("delay", "").strip():
                    raise ValueError("Choose either a first run in UTC or a delay.")
                required = SCHEDULE_FIELDS.get(action, set()) - OPTIONAL_SCHEDULE_FIELDS
                for a, value in values:
                    if (a.dest in required or (a.dest == "name" and action != "reports")) and not value.strip():
                        raise ValueError(f"Enter {a.dest}")
                if params.get("upload_profile"):
                    destination = destinations.get(params["upload_profile"])
                    if not destination:
                        raise ValueError("Review the saved destination in Transfers.")
            args = arguments(selector.get(), values)
        except ValueError as exc:
            return messagebox.showerror("Check fields", str(exc), parent=win)
        controls = [selector, button, *form.winfo_children()]
        confirm = "\n".join(args)
        if destination:
            from gui_components.transfers_window import confirm_scheduled_ftp, connection_address, protocol_label
            if not confirm_scheduled_ftp(win, destination, args):
                return
            confirm += (f"\n\n{protocol_label(destination)}   ·   {connection_address(destination)}"
                        f"\nAutomatically upload each new verified package to {destination['remote']}?")
            args.extend(["--upload-fingerprint", destination["fingerprint"]])
        run_isolated(win, args, controls, status, show, confirm)

    button = ttk.Button(bar, text="Review and run", command=start)
    button.pack(side="right")
    def clear(event):
        if event.widget is win:
            fields.clear()
            inputs.clear()

    win.bind("<Destroy>", clear)
    selector.bind("<<ComboboxSelected>>", render)
    render(action=(preset or {}).get("action", "watch"))
    return win
