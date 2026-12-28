"""Signed events stay separate from ordinary operator notes."""
import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from signed_custody import check_local, export_signed, record_signed


def custody_dialog(app, store, row):
    win = tk.Toplevel(app)
    win.title("ForensicPack • Signed custody")
    win.transient(app)
    run = row["run_id"]
    frame = ttk.Frame(win, padding=16)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    frame.rowconfigure(8, weight=1)
    ttk.Label(frame, text=f"{row['case_name']}   •   {run}\nManifest SHA-256   {row['manifest_sha256']}",
              wraplength=720).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
    fields = []
    result = tk.Text(frame, width=88, height=12, wrap="word", state="disabled")

    def show(text):
        result.configure(state="normal")
        result.delete("1.0", "end")
        result.insert("end", text)
        result.configure(state="disabled")

    def browse(field):
        value = filedialog.askopenfilename(parent=win, title="Choose independently trusted public key")
        if value:
            field.set(value)

    for i, label in enumerate(("Trusted public key", "Independent head (optional)", "Released by",
                               "Received by", "Purpose / location"), 1):
        field = tk.StringVar(win)
        fields.append(field)
        field.trace_add("write", lambda *_: show("Inputs changed. Verify again."))
        ttk.Label(frame, text=label).grid(row=i, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(frame, textvariable=field, width=54).grid(row=i, column=1, sticky="ew", pady=3)
        if i == 1:
            ttk.Button(frame, text="Browse", command=lambda f=field: browse(f)).grid(row=i, column=2, padx=6)
    ttk.Label(frame, text="A signature authenticates a key. Keep the latest head digest separately to detect truncation.",
              wraplength=700).grid(row=6, column=0, columnspan=3, sticky="w", pady=8)
    bar = ttk.Frame(frame)
    bar.grid(row=7, column=0, columnspan=3, sticky="ew", pady=(0, 8))
    result.grid(row=8, column=0, columnspan=3, sticky="nsew")

    def act(action):
        public, head, sender, recipient, purpose = [f.get().strip() for f in fields]
        try:
            if not public:
                raise ValueError("Choose a trusted public key first")
            if action == "sign":
                private = filedialog.askopenfilename(parent=win, title="Select private signing key for this event")
                if not private:
                    return
                if not messagebox.askyesno("Append signed event", f"{run}\n{sender} → {recipient}\n{purpose}",
                                           parent=win):
                    return
                report = record_signed(run, sender, recipient, purpose, private, public, store=store,
                                       expected_head=head or None)
                fields[1].set("")
                prefix = "Event appended. Retain the new checkpoint independently."
            elif action == "export":
                path = filedialog.asksaveasfilename(parent=win, title="Export to a new file", defaultextension=".json")
                if not path:
                    return
                report = export_signed(run, path, public, store=store, expected_head=head or None)
                prefix = "Signed chain exported."
            else:
                report, entries = check_local(run, public, store=store, expected_head=head or None)
                prefix = "Signatures and retained manifest verified."
            lines = [prefix, f"Events   {report['events']}", f"Head SHA-256   {report['head_sha256']}",
                     f"Key SHA-256   {report['trusted_key_sha256']}",
                     "Independent checkpoint matched" if report["completeness"] == "checkpoint_matched"
                     else "Chain completeness unconfirmed"]
            if action == "verify":
                for entry in entries:
                    ev = entry["event"]
                    lines.append(f"\n{ev['recorded_utc']}   {ev['sender']} → {ev['recipient']}   •   {ev['purpose']}")
            show("\n".join(lines))
        except (OSError, ValueError, TypeError, RuntimeError, KeyError, sqlite3.Error) as exc:
            show(f"Review required • {exc}")

    for label, action in (("Verify chain", "verify"), ("Sign transfer", "sign"), ("Export signed chain", "export")):
        ttk.Button(bar, text=label, command=lambda a=action: act(a)).pack(side="left", padx=(0, 8))
    show("Select the trusted public key and verify the chain to display signed events.")
    return win
