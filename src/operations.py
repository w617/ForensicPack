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
chunk-export chunk-recover remote-send remote-restore remote-check remote-resume replicate storage-plan benchmark profile-zip ntfs-capture ntfs-verify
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


SCHEDULE_FIELDS = {
    "check-in": {"config", "allow_scrub"},
    "tiering": {"case_id", "hot", "warm", "cold", "warm_after", "cold_after"},
    "watch": {"watch"}, "collect": {"inbox", "keys"}, "scrub": {"run"},
    "media-check": {"run", "root", "media"},
    "remote-check": {"run", "config", "remote", "transfer_id"},
    "remote": {"run", "config", "remote", "chunked"}, "replicate": {"run", "root", "media", "tier", "days"},
}
LABELS = {"hot": "Hot folder | media ID", "warm": "Warm folder | media ID", "cold": "Cold folder | media ID",
          "warm_after": "Warm after (days)", "cold_after": "Cold after (days)", "chunked": "64 MiB chunks (keep history DB)", "at_utc": "First run UTC", "every": "Interval (seconds)", "delay": "Delay (seconds)",
          "watch": "Watch folder | output", "run": "Run ID", "media": "Media ID", "days": "Minimum age (days)"}


def operations(parent, initial="storage-catalog", first_run="", receipt=None, *, preset=None):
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

    def render(event=None, action="watch"):
        fields.clear()
        for widget in form.winfo_children():
            widget.destroy()
        parser = choices[selector.get()]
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
        if selector.get() == "chunk-recover":
            description.configure(text="Use an independently trusted index digest. Select either the offline chunks "
                                  "folder or a trusted profile and remote prefix. Add a manifest to check members before release.")
        if selector.get() == "remote-resume":
            description.configure(text="Select the original trusted profile. Confirm all previous writers and rclone "
                                  "processes have stopped. Existing volumes must pass SHA-256 readback.")
        show(parser.format_help())
        status.configure(text="Ready")
        scheduled = selector.get() == "schedule"
        required = set()
        visible = {"action"}
        if scheduled:
            if action in SCHEDULE_FIELDS:
                required = {"name"} | (SCHEDULE_FIELDS[action] - {"days", "chunked", "allow_scrub"})
                visible |= SCHEDULE_FIELDS[action] | {"name", "at_utc", "delay", "every"}
            elif action in {"pause", "resume", "acknowledge"}:
                visible.add("name")
                required.add("name")
            description.configure(text="* Required   •   First run YYYY-MM-DD HH:MM UTC or delay in seconds. "
                                  "Leave both empty for the next scheduler poll. One run ID per line. "
                                  "Uploads pause after one attempt. Remote checks pause on failure. Stop all runners before acknowledging a crash.")
            if action == "check-in":
                description.configure(text="Select a protected JSON lab profile. Allow scrub opts in to one "
                                      "administrator-signed integrity check per contact. Failures pause the job.")
            if action == "tiering":
                description.configure(text="Copies current and future successful packages for this case. Enter folder | media ID. "
                                      "Ages are measured from completion. Earlier copies and held originals remain intact.")
        # Leave room for the verification report on smaller desktop displays.
        second_column = {
            "chunk-recover": {"manifest", "ask_password", "trusted_public_key", "signature",
                              "signer_chain", "trust_roots", "crls"},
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
            if selector.get() == "chunk-recover":
                label = {"input": "Index file", "index_sha256": "Index SHA-256", "output": "New folder",
                         "crls": "CRLs", "config": "Remote profile"}.get(a.dest, label)
            if a.required or a.dest in required:
                label += " *"
            ttk.Label(form, text=label).grid(row=row, column=offset, sticky="w", padx=(16 if side else 5, 5))
            if a.nargs == 0:
                var = tk.BooleanVar(form)
                widget = ttk.Checkbutton(form, variable=var)
                getter = var.get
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
            else:
                var = tk.StringVar(form)
                if receipt and selector.get() == initial and a.dest in ("run", "remote", "transfer_id"):
                    var.set(receipt["id" if a.dest == "transfer_id" else a.dest])
                if scheduled and a.dest == "at_utc":
                    var.set(first_run)
                if scheduled and a.dest == "every":
                    var.set(str(a.default))
                widget = ttk.Entry(form, textvariable=var)
                getter = var.get
                if a.type is Path:
                    pickers = [("File", filedialog.askopenfilename), ("Folder", filedialog.askdirectory)]
                    if selector.get() == "lab-snapshot" and a.dest == "output":
                        pickers = [("Save as", filedialog.asksaveasfilename)]
                    elif second_column:
                        pickers = [pickers[int(a.dest in {"chunks", "output"})]]
                    for col, (title, picker) in enumerate(pickers, 2 + offset):
                        def choose(p=picker, v=var, new=bool(second_column) and a.dest == "output"):
                            path = p(parent=win)
                            if path:
                                v.set(str(Path(path) / "Recovered") if new else path)
                        ttk.Button(form, text=title, command=choose, width=6 if second_column else 9).grid(
                            row=row, column=col)
            if selector.get() == initial and preset and a.dest in preset:
                proposed = preset[a.dest]
                if isinstance(widget, ttk.Checkbutton):
                    var.set(bool(proposed))
                elif isinstance(widget, tk.Text):
                    widget.insert("1.0", proposed)
                elif isinstance(widget, ttk.Entry) and not isinstance(widget, ttk.Combobox):
                    var.set(proposed)
            widget.grid(row=row, column=1 + offset, sticky="ew", pady=2)
            fields.append((a, getter))
        dedicated = {"verify-delivery", "chunk-recover", "lab-snapshot", "scrub"}
        tiering = selector.get() == "schedule" and action == "tiering"
        if selector.get() in dedicated or tiering:
            from gui_components import workflows
            if selector.get() in dedicated:
                for widget in form.winfo_children():
                    widget.destroy()
                fields.clear()
            opener = {"verify-delivery": lambda: workflows.verify_delivery(parent, preset),
                      "chunk-recover": lambda: workflows.chunk_recover(parent, preset),
                      "lab-snapshot": lambda: workflows.lab_snapshot(parent),
                      "scrub": lambda: workflows.scrub(parent, preset),
                      "schedule": lambda: workflows.tiering(parent, preset)}[selector.get()]
            ttk.Button(form, text="Open dedicated form", command=opener).grid(row=rows[0] + 1, column=0,
                                                                             columnspan=3, sticky="w", pady=4)
            description.configure(text="A dedicated workflow form with labelled fields, browse buttons and a "
                                  "confirm step is available for this command.")
            if preset and selector.get() in dedicated:
                opener()

    def start():
        try:
            values = [(a, get()) for a, get in fields]
            if selector.get() == "schedule":
                action = dict((a.dest, v) for a, v in values)["action"]
                required = SCHEDULE_FIELDS.get(action, set()) - {"days", "chunked", "allow_scrub"}
                for a, value in values:
                    if a.dest in required | {"name"} and not value.strip():
                        raise ValueError(f"Enter {a.dest}")
            args = arguments(selector.get(), values)
        except ValueError as exc:
            return messagebox.showerror("Check fields", str(exc), parent=win)
        if not messagebox.askyesno("Confirm operation", "\n".join(args), parent=win, default="no"):
            return
        prompt = secret_prompt(args)
        secret = None
        if prompt:
            secret = simpledialog.askstring("Private input", prompt, show="*", parent=win)
            if not secret:
                status.configure(text="Cancelled before starting")
                return
        ctx = multiprocessing.get_context("spawn")
        rx, tx = ctx.Pipe(False)
        job = ctx.Process(target=worker, args=(args, tx, secret))
        try:
            job.start()
        except OSError as exc:
            rx.close()
            return show(str(exc))
        finally:
            secret = None
            tx.close()
        states = [(w, str(w.cget("state"))) for w in form.winfo_children() if not isinstance(w, ttk.Label)]
        for widget, _ in states:
            widget.configure(state="disabled")
        selector.configure(state="disabled")
        button.configure(state="disabled")
        win.protocol("WM_DELETE_WINDOW", win.bell)
        status.configure(text="Running • Keep ForensicPack open")
        show("")

        def poll():
            if not rx.poll() and job.is_alive():
                win.after(100, poll)
                return
            try:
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
            selector.configure(state="readonly")
            button.configure(state="normal")
        win.after(100, poll)

    button = ttk.Button(bar, text="Review and run", command=start)
    button.pack(side="right")
    win.bind("<Destroy>", lambda e: fields.clear() if e.widget is win else None)
    selector.bind("<<ComboboxSelected>>", render)
    render(action=(preset or {}).get("action", "watch"))
    return win
