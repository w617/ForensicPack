"""Dedicated workflow dialogs for verify-delivery, chunk-recover, lab snapshot, tiering and scrub."""
import multiprocessing
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk


class Workflow:
    """Small form builder with a confirm step and an isolated worker process."""

    def __init__(self, parent, title, description):
        self.parent = parent
        self.win = tk.Toplevel(parent)
        self.win.title("ForensicPack • " + title)
        self.win.geometry("760x560")
        self.frame = ttk.Frame(self.win, padding=14)
        self.frame.pack(fill="both", expand=True)
        ttk.Label(self.frame, text=title, font=("Segoe UI", 15, "bold")).pack(anchor="w")
        ttk.Label(self.frame, text=description, wraplength=700).pack(anchor="w", pady=(2, 10))
        self.form = ttk.Frame(self.frame)
        self.form.pack(fill="x")
        self.form.columnconfigure(1, weight=1)
        self.fields = {}
        self.row = 0
        self.bar = ttk.Frame(self.frame)
        self.bar.pack(fill="x", pady=8)
        self.status = ttk.Label(self.bar, text="Ready")
        self.status.pack(side="left")
        self.output = tk.Text(self.frame, height=10, wrap="word", bg="#0d1117", fg="#c9d1d9", relief="flat")
        self.output.pack(fill="both", expand=True)

    def text(self, key, label, default="", required=False):
        var = tk.StringVar(self.win, value=default)
        ttk.Label(self.form, text=label + (" *" if required else "")).grid(row=self.row, column=0, sticky="w", pady=3)
        entry = ttk.Entry(self.form, textvariable=var)
        entry.grid(row=self.row, column=1, sticky="ew", pady=3)
        self.fields[key] = (var, required)
        self.row += 1
        return var

    def path(self, key, label, mode="file", required=False, default=""):
        var = self.text(key, label, default, required)
        row = self.row - 1
        chooser = filedialog.askopenfilename if mode == "file" else filedialog.askdirectory
        def pick():
            chosen = chooser(parent=self.win)
            if chosen:
                var.set(chosen)
        ttk.Button(self.form, text="Browse", command=pick).grid(row=row, column=2, padx=(6, 0), pady=3)
        return var

    def check(self, key, label, default=False):
        var = tk.BooleanVar(self.win, value=default)
        ttk.Checkbutton(self.form, text=label, variable=var).grid(row=self.row, column=1, sticky="w", pady=3)
        self.fields[key] = (var, False)
        self.row += 1
        return var

    def values(self):
        return {key: var.get() for key, (var, _) in self.fields.items()}

    def validate(self, required):
        values = self.values()
        for key in required:
            if not str(values.get(key, "")).strip():
                raise ValueError(f"Enter {key.replace('_', ' ')}")
        return values

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def run(self, build, required=(), secret=None):
        from operations import worker
        try:
            values = self.validate(required)
            args = build(values)
        except ValueError as exc:
            return messagebox.showerror("Check fields", str(exc), parent=self.win)
        if not messagebox.askyesno("Confirm operation", " ".join(args), parent=self.win, default="no"):
            return
        private = None
        if secret and values.get(secret):
            private = simpledialog.askstring("Private input", "Archive password", show="*", parent=self.win)
            if private is None:
                self.status.configure(text="Cancelled before starting")
                return
        ctx = multiprocessing.get_context("spawn")
        rx, tx = ctx.Pipe(False)
        job = ctx.Process(target=worker, args=(args, tx, private))
        job.start()
        tx.close()
        private = None
        self.status.configure(text="Running • Keep ForensicPack open")
        self.show("")
        def poll():
            if not rx.poll() and job.is_alive():
                self.win.after(100, poll)
                return
            try:
                code, report = rx.recv()
            except (EOFError, OSError):
                code, report = 1, "Worker stopped unexpectedly. Inspect retained records before retrying."
            rx.close()
            job.join()
            self.status.configure(text="Review required" if code or job.exitcode else "Command completed • Review results below")
            self.show(report)
        self.win.after(100, poll)

def verify_delivery(parent, preset=None):
    preset = preset or {}
    flow = Workflow(parent, "Verify delivery",
                    "Check archive volumes and members against an independently trusted manifest digest or pinned "
                    "public key and signature. No sender history is used.")
    flow.path("manifest", "Manifest file", "file", True, preset.get("manifest", ""))
    flow.path("archive_dir", "Archive folder", "dir", True, preset.get("archive_dir", ""))
    flow.text("manifest_sha256", "Manifest SHA-256 (or use key + signature)")
    flow.path("trusted_public_key", "Trusted public key PEM", "file")
    flow.path("signature", "Detached signature", "file")
    flow.check("ask_password", "Encrypted archive (ask password)")

    ttk.Button(flow.bar, text="Review and run", command=lambda: flow.run(build_verify_delivery_args, ("manifest", "archive_dir"),
                                                                         secret="ask_password")).pack(side="right")
    return flow.win


def chunk_recover(parent, preset=None):
    preset = preset or {}
    flow = Workflow(parent, "Recover from chunk map",
                    "Restore verified archive volumes from offline chunk objects or a trusted remote profile without "
                    "sender history. Output must be a new folder.")
    flow.path("input", "Portable chunk index", "file", True, preset.get("input", ""))
    flow.text("index_sha256", "Index SHA-256", "", True)
    flow.path("output", "New output folder", "dir", True)
    flow.path("chunks", "Offline chunks folder", "dir")
    flow.path("config", "Trusted rclone config (remote)", "file")
    flow.text("remote", "Remote profile:prefix")
    flow.path("manifest", "Manifest to verify members (optional)", "file")
    flow.path("trusted_public_key", "Trusted public key PEM", "file")
    flow.path("signature", "Detached signature", "file")
    flow.check("ask_password", "Encrypted archive (ask password)")

    ttk.Button(flow.bar, text="Review and run", command=lambda: flow.run(build_chunk_recover_args, ("input", "index_sha256", "output"),
                                                                         secret="ask_password")).pack(side="right")
    return flow.win


def lab_snapshot(parent):
    flow = Workflow(parent, "Export lab policy snapshot",
                    "Sign the policy history and optional fleet audit records with the active administrator key.")
    flow.path("output", "Snapshot file to create", "file", True)
    flow.path("admin_key", "Administrator private key", "file", True)
    flow.path("admin_public", "Administrator public key", "file", True)
    flow.text("expected_head", "Expected policy head", "", True)
    flow.check("include_reports", "Include signed reports and assignment records", True)

    ttk.Button(flow.bar, text="Review and run", command=lambda: flow.run(build_lab_snapshot_args, ("output", "admin_key",
                                                                                 "admin_public", "expected_head"))).pack(side="right")
    return flow.win


def tiering(parent, preset=None):
    preset = preset or {}
    flow = Workflow(parent, "Case tiering schedule",
                    "Schedule additive hot, warm and cold copies for one exact case. Enter a media ID that matches "
                    "the .forensicpack-media marker on each labelled root.")
    flow.text("name", "Schedule name", preset.get("name", "case-tiers"), True)
    flow.text("case_id", "Case ID", preset.get("case_id", ""), True)
    flow.text("hot", "Hot folder | media ID", "", True)
    flow.text("warm", "Warm folder | media ID", "", True)
    flow.text("cold", "Cold folder | media ID", "", True)
    flow.text("warm_after", "Warm after (days)", "1", True)
    flow.text("cold_after", "Cold after (days)", "30", True)

    ttk.Button(flow.bar, text="Review and run", command=lambda: flow.run(build_tiering_args, ("name", "case_id", "hot", "warm",
                                                                                 "cold"))).pack(side="right")
    return flow.win


def scrub(parent, preset=None):
    preset = preset or {}
    flow = Workflow(parent, "Recheck retained packages",
                    "Run sequential local integrity checks for selected run IDs. One run ID per line.")
    text = flow.text("runs", "Run IDs", preset.get("runs", ""), True)

    ttk.Button(flow.bar, text="Review and run", command=lambda: flow.run(build_scrub_args, ("runs",))).pack(side="right")
    return flow.win

def build_verify_delivery_args(values):
    args = ["verify-delivery", "--manifest", values["manifest"], "--archive-dir", values["archive_dir"]]
    if values["manifest_sha256"].strip():
        args += ["--manifest-sha256", values["manifest_sha256"].strip()]
    for key, flag in (("trusted_public_key", "--trusted-public-key"), ("signature", "--signature")):
        if values[key].strip():
            args += [flag, values[key].strip()]
    if not values["manifest_sha256"].strip() and not (values["trusted_public_key"].strip()
                                                      and values["signature"].strip()):
        raise ValueError("Supply a manifest SHA-256 or both a trusted public key and signature")
    if bool(values["trusted_public_key"].strip()) != bool(values["signature"].strip()):
        raise ValueError("Supply the trusted public key and signature together")
    if values["ask_password"]:
        args.append("--ask-password")
    return args


def build_chunk_recover_args(values):
    args = ["chunk-recover", "--input", values["input"], "--index-sha256", values["index_sha256"].strip(),
            "--output", values["output"]]
    offline = values["chunks"].strip()
    remote = values["config"].strip() and values["remote"].strip()
    if not offline and not remote:
        raise ValueError("Supply an offline chunks folder or a config with remote profile:prefix")
    if offline:
        args += ["--chunks", offline]
    if remote:
        args += ["--config", values["config"].strip(), "--remote", values["remote"].strip()]
    for key, flag in (("manifest", "--manifest"), ("trusted_public_key", "--trusted-public-key"),
                      ("signature", "--signature")):
        if values[key].strip():
            args += [flag, values[key].strip()]
    if values["ask_password"]:
        if not values["manifest"].strip():
            raise ValueError("Supply the manifest with the password prompt")
        args.append("--ask-password")
    return args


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
    args += ["--warm-after", str(warm), "--cold-after", str(cold)]
    return args


def build_scrub_args(values):
    runs = [line.strip() for line in values["runs"].splitlines() if line.strip()]
    if not runs:
        raise ValueError("Enter at least one run ID")
    args = ["scrub"]
    for run in runs:
        args += ["--run", run]
    return args
