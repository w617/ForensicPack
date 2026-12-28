"""Modal offline case operations. Tk calls stay on the main thread."""
from pathlib import Path
from functools import partial
from queue import Queue, Empty
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from case_workflow import complete_case, verify_delivery


def case_action(app, verify=False):
    title = "Verify Delivery" if verify else "Complete Case"
    if app._thread and app._thread.is_alive():
        messagebox.showinfo(title, "Finish the active session first.", parent=app)
        return
    if verify:
        manifest = filedialog.askopenfilename(title="Select package manifest JSON", parent=app)
        if not manifest:
            return
        directory = filedialog.askdirectory(title="Select archive folder", parent=app)
        if not directory:
            return
        signed = messagebox.askyesnocancel(
            title, "Verify a detached signature using a separately trusted PEM public key?\n"
            "Yes: signature required. No: independently trusted SHA-256 only.", parent=app)
        if signed is None:
            return
        if signed:
            key = filedialog.askopenfilename(title="Select independently provisioned public key (PEM)", parent=app)
            if not key:
                return
            signature = filedialog.askopenfilename(title="Select detached manifest signature", parent=app)
            if not signature:
                return
            operation = partial(verify_delivery, trusted_public_key=Path(key), signature=Path(signature))
            args = (Path(manifest), Path(directory))
        else:
            digest = simpledialog.askstring(title, "Manifest SHA-256 from a trusted separate channel", parent=app)
            if not digest:
                return
            operation = verify_delivery
            args = (Path(manifest), Path(directory), digest.strip())
    else:
        case_id = simpledialog.askstring(title, "Case ID", parent=app)
        if not case_id or not case_id.strip():
            return
        source = filedialog.askdirectory(title="Select one stable case folder", parent=app)
        if not source:
            return
        output = filedialog.askdirectory(title="Select an empty folder outside the source parent", parent=app)
        if not output:
            return
        destinations = []
        if messagebox.askyesno(title, "Create a verified secondary copy?", parent=app):
            destination = filedialog.askdirectory(title="Select a separate backup folder", parent=app)
            if not destination:
                return
            destinations.append(Path(destination))
        if not messagebox.askokcancel(title, f"Case {case_id}\n{source}\n→ {output}\n\n"
                "Create an unencrypted Smart ZIP with embedded case metadata and retain originals? "
                "The review receipt is unsigned. This operation must run to completion.", parent=app):
            return
        operation = complete_case
        args = (Path(source), Path(output), case_id.strip(), destinations)

    window = tk.Toplevel(app)
    window.title(title)
    window.transient(app)
    window.protocol("WM_DELETE_WINDOW", lambda: None)
    ttk.Label(window, text="Verifying evidence. Keep storage connected.", padding=18).pack()
    bar = ttk.Progressbar(window, mode="indeterminate")
    bar.pack(fill="x", padx=18, pady=12)
    bar.start()
    window.grab_set()
    results = Queue()

    def run():
        try:
            result = operation(*args)
            results.put((True, result))
        except Exception as exc:
            results.put((False, str(exc)))

    def poll():
        try:
            ok, result = results.get_nowait()
        except Empty:
            window.after(150, poll)
            return
        bar.stop()
        window.grab_release()
        window.destroy()
        if not ok:
            messagebox.showerror(title, result, parent=app)
        elif verify:
            messagebox.showinfo(title, f"Verified {result['members']} members and archive SHA-256.\n"
                                f"Signature: {result['signature_status']}\n"
                                f"Trusted key SHA-256: {result['trusted_key_sha256'] or 'Not requested'}\n"
                                "Certificate chain and revocation not checked.", parent=app)
        else:
            messagebox.showinfo(title, f"Ready for examiner review. Originals retained.\n{result['receipt']}", parent=app)

    Thread(target=run, daemon=False).start()
    window.after(150, poll)
