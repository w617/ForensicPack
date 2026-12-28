"""Desktop forms for finite CLI jobs, isolated from the Tk process."""
import argparse
import contextlib
import io
import multiprocessing
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from cli import build_parser, run_cli

COMMANDS = """storage-catalog schedule watch-once scrub set-case-policy vault-store vault-restore
remote-send remote-restore replicate storage-plan benchmark profile-zip ntfs-capture ntfs-verify
ntfs-restore par2-create par2-recover inspect-publications recover-publication verify-delivery
verify-signed-custody export-records verify-records transfer-verify complete-case lab-export
lab-import lab-list lab-policy lab-assign lab-check""".split()


def forms():
    group = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    return {name: group.choices[name] for name in COMMANDS}


def arguments(command, fields):
    args = [command]
    for action, value in fields:
        flag = action.option_strings[:1]
        if action.nargs == 0:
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


def worker(args, pipe):
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            code = run_cli(args)
        except SystemExit as exc:
            code = exc.code
        except Exception as exc:
            print(f"Review required — {type(exc).__name__}")
            code = 1
    pipe.send((code, output.getvalue()))
    pipe.close()


def operations(parent):
    win = tk.Toplevel(parent)
    win.title("ForensicPack • Operations")
    win.geometry(f"900x{min(780, win.winfo_screenheight()-90)}")
    panel = ttk.Frame(win, padding=16)
    panel.pack(fill="both", expand=True)
    choices = forms()
    selector = ttk.Combobox(panel, values=list(choices), state="readonly")
    selector.pack(fill="x")
    selector.current(0)
    description = ttk.Label(panel, wraplength=780)
    description.pack(anchor="w", pady=8)
    form = ttk.Frame(panel)
    form.pack(fill="x")
    form.columnconfigure(1, weight=1)
    fields = []
    status = tk.StringVar(value="Ready")
    bar = ttk.Frame(panel)
    bar.pack(fill="x", pady=8)
    ttk.Label(bar, textvariable=status).pack(side="left")
    result = ScrolledText(panel, height=8, wrap="word", state="disabled")
    result.pack(fill="both", expand=True)

    def show(value):
        result.configure(state="normal")
        result.delete("1.0", "end")
        result.insert("1.0", value)
        result.configure(state="disabled")

    def render(event=None):
        fields.clear()
        for widget in form.winfo_children():
            widget.destroy()
        parser = choices[selector.get()]
        description.configure(text="* Required   •   Use separate lines for multiple entries. Separate paired values with |. "
                              "Use independently trusted keys and digests. Stop all runners before acknowledging a crash.")
        show(parser.format_help())
        status.set("Ready")
        for row, a in enumerate(parser._actions):
            if a.dest in ("help", "ask_password"):
                continue
            label = a.dest.replace("_", " ").capitalize() + (" *" if a.required else "")
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", padx=5)
            if a.nargs == 0:
                var = tk.BooleanVar()
                widget = ttk.Checkbutton(form, variable=var)
                getter = var.get
            elif isinstance(a, argparse._AppendAction):
                widget = tk.Text(form, height=2, width=40)
                getter = lambda w=widget: w.get("1.0", "end-1c")
            elif a.choices:
                widget = ttk.Combobox(form, state="readonly", values=[
                    v for v in a.choices if v != "serve"])
                getter = widget.get
            else:
                var = tk.StringVar()
                widget = ttk.Entry(form, textvariable=var)
                getter = var.get
                if a.type is Path:
                    for col, (title, picker) in enumerate([
                            ("File", filedialog.askopenfilename), ("Folder", filedialog.askdirectory)], 2):
                        def choose(p=picker, v=var):
                            path = p(parent=win)
                            if path:
                                v.set(path)
                        ttk.Button(form, text=title, command=choose).grid(row=row, column=col)
            widget.grid(row=row, column=1, sticky="ew", pady=2)
            fields.append((a, getter))

    def start():
        try:
            args = arguments(selector.get(), [(a, get()) for a, get in fields])
        except ValueError as exc:
            return messagebox.showerror("Check fields", str(exc), parent=win)
        if not messagebox.askyesno("Confirm operation", "\n".join(args), parent=win, default="no"):
            return
        ctx = multiprocessing.get_context("spawn")
        rx, tx = ctx.Pipe(False)
        job = ctx.Process(target=worker, args=(args, tx))
        try:
            job.start()
        except OSError as exc:
            rx.close()
            return show(str(exc))
        finally:
            tx.close()
        selector.configure(state="disabled")
        button.configure(state="disabled")
        win.protocol("WM_DELETE_WINDOW", win.bell)
        status.set("Running • Keep ForensicPack open")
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
            status.set("Review required" if code or job.exitcode else "Command completed • Review results below")
            show(report)
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            selector.configure(state="readonly")
            button.configure(state="normal")
        win.after(100, poll)

    button = ttk.Button(bar, text="Review and run", command=start)
    button.pack(side="right")
    selector.bind("<<ComboboxSelected>>", render)
    render()
    return win
