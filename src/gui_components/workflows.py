"""Dedicated desktop forms for verification, recovery, lab export, tiering and scrub."""
import re
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText


class Workflow:
    """Build a form from a shortcut's settings and submit exactly the reviewed arguments."""

    def __init__(self, parent, title, description, preset=None, *, wide=False):
        self.preset = preset or {}
        self.win = tk.Toplevel(parent)
        self.win.title("ForensicPack • " + title)
        width = min(1040 if wide else 810, self.win.winfo_screenwidth() - 40)
        height = min(690 if wide else 570, self.win.winfo_screenheight() - 90)
        self.win.geometry(f"{width}x{height}")
        self.frame = ttk.Frame(self.win, padding=14)
        self.frame.pack(fill="both", expand=True)
        ttk.Label(self.frame, text=title, font=("Segoe UI", 15, "bold")).pack(anchor="w")
        ttk.Label(self.frame, text=description, wraplength=width - 50).pack(anchor="w", pady=(2, 10))
        self.form = ttk.Frame(self.frame)
        self.form.pack(fill="x")
        self.form.columnconfigure(1, weight=1)
        self.fields = {}
        self.required = []
        self.row = self.col = 0
        self.bar = ttk.Frame(self.frame)
        self.bar.pack(fill="x", pady=8)
        self.status = ttk.Label(self.bar, text="Ready")
        self.status.pack(side="left")
        self.output = ScrolledText(self.frame, height=6, wrap="word", state="disabled")
        self.output.pack(fill="both", expand=True)

    def next_column(self):
        self.row, self.col = 0, 3
        self.form.columnconfigure(4, weight=1)

    def text(self, key, label, default="", required=False):
        var = tk.StringVar(self.win, value=self.preset.get(key, default))
        if required:
            self.required.append(key)
        ttk.Label(self.form, text=label + (" *" if required else "")).grid(
            row=self.row, column=self.col, sticky="w", padx=(18 if self.col else 0, 5), pady=3)
        ttk.Entry(self.form, textvariable=var).grid(row=self.row, column=self.col + 1, sticky="ew", pady=3)
        self.fields[key] = var.get
        self.row += 1
        return var

    def path(self, key, label, mode="file", required=False):
        var = self.text(key, label, required=required)

        def pick():
            if mode == "save":
                chosen = filedialog.asksaveasfilename(parent=self.win, defaultextension=".json",
                                                      title="Choose a new snapshot file")
            elif mode == "file":
                chosen = filedialog.askopenfilename(parent=self.win)
            else:
                chosen = filedialog.askdirectory(parent=self.win, mustexist=True)
            if chosen:
                var.set(str(Path(chosen) / "Recovered") if mode == "new" else chosen)

        caption = {"new": "Parent…", "save": "Save as…"}.get(mode, "Browse")
        ttk.Button(self.form, text=caption, command=pick, width=8).grid(
            row=self.row - 1, column=self.col + 2, padx=(6, 0), pady=2)

    def check(self, key, label):
        var = tk.BooleanVar(self.win, value=self.preset.get(key, False))
        ttk.Checkbutton(self.form, text=label, variable=var).grid(
            row=self.row, column=self.col, columnspan=3, sticky="w", padx=(18 if self.col else 0, 0), pady=3)
        self.fields[key] = var.get
        self.row += 1

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def finish(self, build):
        from operations import run_isolated

        def start():
            try:
                values = {key: get() for key, get in self.fields.items()}
                for key in self.required:
                    if not values[key].strip():
                        raise ValueError(f"Enter {key.replace('_', ' ')}")
                args = build(values)
                if any("\n" in v or "\r" in v or "\0" in v for v in args):
                    raise ValueError("Use single-line paths and values")
                if args[0] in ("chunk-recover", "lab-snapshot"):
                    output = Path(values["output"])
                    if output.exists() or output.is_symlink():
                        raise ValueError("Choose an unused output path. An existing file or folder cannot be replaced.")
            except (OSError, ValueError) as exc:
                return messagebox.showerror("Check fields", str(exc), parent=self.win)
            controls = [button, *self.form.winfo_children()]
            run_isolated(self.win, args, controls, self.status, self.show, confirmation(args))

        button = ttk.Button(self.bar, text="Review and run", command=start)
        button.pack(side="right")
        return self.win


def confirmation(args):
    """Show the actual verification scope alongside the worker arguments."""
    scope = ""
    if args[0] in ("verify-delivery", "chunk-recover"):
        if "--manifest" not in args:
            scope = "Check volume hashes only. Member contents and signer will remain unchecked."
        else:
            checks = ["volume hashes", "member contents"]
            if "--signature" in args:
                checks.append("manifest signature")
            if "--signer-chain" in args:
                checks.append("certificate chain")
            if "--crls" in args:
                checks.append("offline revocation lists")
            scope = "Check " + ", ".join(checks) + "."
            if "--signature" not in args:
                scope += " Signer will remain unchecked."
    elif args[0] == "lab-snapshot":
        scope = ("Include sensitive fleet audit records." if "--include-reports" in args
                 else "Export the signed policy only.")
    # Keep each flag with its value. The password is collected separately.
    lines = [args[0]]
    for arg in args[1:]:
        if arg.startswith("--"):
            lines.append(arg)
        else:
            lines[-1] += " " + arg
    return (scope + "\n\n" if scope else "") + "\n".join(lines)


def _signer_fields(flow):
    flow.next_column()
    flow.path("trusted_public_key", "Trusted public key")
    flow.path("signature", "Detached signature")
    flow.path("signer_chain", "Signer chain PEM")
    flow.path("trust_roots", "Trust roots PEM")
    flow.path("crls", "Offline CRLs")
    flow.check("ask_password", "Encrypted archive • prompt for password")


def verify_delivery(parent, preset=None):
    flow = Workflow(parent, "Verify delivery",
                    "Check archive volumes and members using an independently trusted manifest digest or a pinned "
                    "public key and signature. Supply the chain and independent roots for certificate checks.",
                    preset, wide=True)
    flow.path("manifest", "Manifest file", required=True)
    flow.path("archive_dir", "Archive folder", "dir", True)
    flow.text("manifest_sha256", "Manifest SHA-256")
    _signer_fields(flow)
    return flow.finish(build_verify_delivery_args)


def chunk_recover(parent, preset=None):
    flow = Workflow(parent, "Recover from chunk map",
                    "Choose an offline chunk folder or a remote configuration and prefix. Select a parent and edit "
                    "the new folder name as needed. Add a manifest for member checks and a pinned key with signature "
                    "for signer checks.", preset, wide=True)
    flow.path("input", "Chunk index", required=True)
    flow.text("index_sha256", "Index SHA-256", required=True)
    flow.path("output", "New output folder", "new", True)
    flow.path("chunks", "Offline chunks", "dir")
    flow.path("config", "Remote config")
    flow.text("remote", "Remote prefix")
    flow.path("manifest", "Manifest file")
    _signer_fields(flow)
    return flow.finish(build_chunk_recover_args)


def lab_snapshot(parent, preset=None):
    flow = Workflow(parent, "Export lab policy snapshot",
                    "Sign the policy history and optional fleet audit records with the active administrator key.", preset)
    flow.path("output", "Snapshot file to create", "save", True)
    flow.path("admin_key", "Administrator private key", required=True)
    flow.path("admin_public", "Administrator public key", required=True)
    flow.text("expected_head", "Expected policy head", required=True)
    flow.check("include_reports", "Include signed reports and assignment records")
    return flow.finish(build_lab_snapshot_args)


def tiering(parent, preset=None):
    flow = Workflow(parent, "Case tiering schedule",
                    "Schedule additive copies of current and future verified packages for one case. Match each "
                    "medium's .forensicpack-media label. Leave first run and delay blank to start on the next poll.",
                    preset, wide=True)
    flow.text("name", "Schedule name", "case-tiers", True)
    flow.text("case_id", "Case ID", required=True)
    flow.text("hot", "Hot folder | media ID", required=True)
    flow.text("warm", "Warm folder | media ID", required=True)
    flow.text("cold", "Cold folder | media ID", required=True)
    flow.next_column()
    flow.text("warm_after", "Warm after (days)", "1", True)
    flow.text("cold_after", "Cold after (days)", "30", True)
    flow.text("at_utc", "First run UTC (YYYY-MM-DD HH:MM)")
    flow.text("delay", "Delay (seconds)")
    flow.text("every", "Interval (seconds)", "86400", True)
    return flow.finish(build_tiering_args)


def scrub(parent, preset=None):
    flow = Workflow(parent, "Recheck retained packages",
                    "Run sequential local integrity checks for selected run IDs. One run ID per line.", preset)
    runs = flow.preset.get("runs", flow.preset.get("run", ""))
    area = tk.Text(flow.form, height=6, width=40, wrap="none")
    area.grid(row=0, column=1, sticky="ew")
    area.insert("1.0", "\n".join(runs) if isinstance(runs, (list, tuple)) else runs)
    flow.fields["runs"] = lambda: area.get("1.0", "end-1c")
    return flow.finish(build_scrub_args)


def _signer_args(values):
    options = {key: values.get(key, "").strip() for key in
               ("trusted_public_key", "signature", "signer_chain", "trust_roots", "crls")}
    signed = bool(options["trusted_public_key"])
    if signed != bool(options["signature"]):
        raise ValueError("Supply the trusted public key and detached signature together")
    if options["signer_chain"] or options["trust_roots"] or options["crls"]:
        if not signed or not options["signer_chain"] or not options["trust_roots"]:
            raise ValueError("Certificate checks require key, signature, signer chain and independent trust roots")
    args = []
    for key, value in options.items():
        if value:
            args += ["--" + key.replace("_", "-"), value]
    if values.get("ask_password"):
        args.append("--ask-password")
    if args and not values.get("manifest", "").strip():
        raise ValueError("Select a manifest for signer or encrypted member checks")
    return args


def build_verify_delivery_args(values):
    args = ["verify-delivery", "--manifest", values["manifest"], "--archive-dir", values["archive_dir"]]
    signer = _signer_args(values)
    digest = values["manifest_sha256"].strip()
    if digest:
        if not re.fullmatch("[0-9a-fA-F]{64}", digest):
            raise ValueError("Enter the independently retained 64-character manifest SHA-256")
        args += ["--manifest-sha256", digest]
    elif "--signature" not in signer:
        raise ValueError("Supply a manifest SHA-256 or both a trusted public key and signature")
    return args + signer


def build_chunk_recover_args(values):
    from storage_console import recovery_fields
    fields = recovery_fields(values)
    args = ["chunk-recover", "--input", fields["input"], "--index-sha256", fields["index_sha256"],
            "--output", fields["output"]]
    for key in ("chunks", "config", "remote", "manifest"):
        if fields.get(key):
            args += ["--" + key, fields[key]]
    return args + _signer_args(fields)


def build_lab_snapshot_args(values):
    args = ["lab-snapshot", "--output", values["output"], "--admin-key", values["admin_key"],
            "--admin-public", values["admin_public"], "--expected-head", values["expected_head"].strip()]
    if values["include_reports"]:
        args.append("--include-reports")
    return args


def build_tiering_args(values):
    args = ["schedule", "tiering", "--name", values["name"].strip(), "--case-id", values["case_id"].strip()]
    for tier in ("hot", "warm", "cold"):
        parts = [p.strip() for p in values[tier].split("|")]
        if len(parts) != 2 or not all(parts):
            raise ValueError(f"Enter {tier} as folder | media ID")
        args += ["--" + tier, *parts]
    try:
        warm, cold = int(values["warm_after"]), int(values["cold_after"])
    except ValueError as exc:
        raise ValueError("Enter whole days for warm and cold thresholds") from exc
    if not 0 <= warm < cold <= 365000:
        raise ValueError("Choose increasing warm and cold thresholds in whole days")
    args += ["--warm-after", str(warm), "--cold-after", str(cold)]
    for key in ("every", "at_utc", "delay"):
        if values.get(key, "").strip():
            args += ["--" + key.replace("_", "-"), values[key].strip()]
    return args


def build_scrub_args(values):
    runs = [line.strip() for line in values["runs"].splitlines() if line.strip()]
    if not runs:
        raise ValueError("Enter at least one run ID")
    args = ["scrub"]
    for run in runs:
        args += ["--run", run]
    return args
