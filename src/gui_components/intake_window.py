"""Modal, multi-source evidence queue. All filesystem scans and packaging run off Tk."""
import queue
import threading
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from intake import IntakeItem, PRESETS, validate_items, prepare_queue, run_queue, save_queue, load_queue
from models import CancellationToken, JobCancelled, JobSkipped
from utils import application_data_dir
from gui_components.themes import theme
from gui_components.help_window import open_help
from gui_components.evidence_browser import EvidenceBrowser


class IntakeWindow(tk.Toplevel):
    def __init__(self, parent, base):
        super().__init__(parent)
        self.configure(bg=theme.BG)
        self.title("ForensicPack — Evidence Intake Queue")
        self.geometry("1250x720")
        self.minsize(980, 560)
        self.transient(parent)
        self.grab_set()
        self.parent = parent
        self.base = base
        self.items = []
        self.messages = queue.Queue()
        self.worker = None
        self.token = None
        self.phase = ""
        self.destination = tk.StringVar(value=parent._dst_var.get().strip())
        self.preset = tk.StringVar(value=PRESETS[0])
        self.status = tk.StringVar(value="Add files or folders. Sources will be retained.")
        self.buttons = []
        self.sizes = []
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text="Evidence intake", font=("Segoe UI", 18, "bold")).pack(anchor="w", pady=(2, 6))
        ttk.Label(top, text="Drag evidence from the built-in browser to the queue or destination. Originals are retained.",
                  font=("Segoe UI", 10, "bold"), wraplength=1100).pack(anchor="w")
        actions = ttk.Frame(top)
        actions.pack(fill="x", pady=6)
        for label, action in [("Browse Files", self.browse_files), ("Add Folder", self.browse_folder),
                              ("Remove", self.remove), ("Move Up", lambda: self.move(-1)),
                              ("Move Down", lambda: self.move(1)), ("Save Queue", self.save), ("Load Queue", self.load)]:
            button = ttk.Button(actions, text=label, command=action)
            button.pack(side="left", padx=2)
            self.buttons.append(button)
        body = ttk.Panedwindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=10)
        browser_panel = ttk.Frame(body)
        body.add(browser_panel, weight=2)
        self.queue_drop_zone = ttk.Frame(body, padding=(8, 0, 0, 0))
        body.add(self.queue_drop_zone, weight=3)
        self.drop = ttk.Label(self.queue_drop_zone, text="Evidence queue — drag files or folders here",
                              relief="groove", padding=12, anchor="center")
        self.drop.pack(fill="x", pady=(0, 5))
        view = ttk.Frame(self.queue_drop_zone)
        view.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(view, style="Runs.Treeview", columns=("path", "preset", "size", "state"), show="headings", selectmode="browse")
        for key, label, width in [("path", "Source path", 460), ("preset", "Preset", 170),
                                  ("size", "Estimated size", 110), ("state", "Status", 110)]:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width)
        scroll = ttk.Scrollbar(view, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(fill="both", expand=True)
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.tree, self.add_paths)
        options = ttk.Frame(self, padding=10)
        options.pack(fill="x")
        ttk.Label(options, text="Per-item preset:").pack(side="left")
        self.combo = ttk.Combobox(options, textvariable=self.preset, values=PRESETS, state="readonly", width=26)
        self.combo.pack(side="left", padx=4)
        button = ttk.Button(options, text="Apply to selected", command=self.apply_preset)
        button.pack(side="left")
        self.buttons.append(button)
        ttk.Button(options, text="Help (F1)", command=lambda: open_help(self, "Evidence Intake")).pack(side="right")
        self.bind("<F1>", lambda _e: open_help(self, "Evidence Intake"))
        pathrow = ttk.Frame(self, padding=(10, 0))
        pathrow.pack(fill="x")
        self.destination_drop_zone = pathrow
        self.destination_label = ttk.Label(pathrow, text="Destination (drop folder):")
        self.destination_label.pack(side="left")
        self.entry = ttk.Entry(pathrow, textvariable=self.destination)
        self.entry.pack(side="left", fill="x", expand=True, padx=6)
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.entry, self.drop_destination)
        button = ttk.Button(pathrow, text="Browse", command=self.browse_destination)
        button.pack(side="right")
        self.buttons.append(button)
        self.browser = EvidenceBrowser(browser_panel, self, parent._src_var.get().strip())
        self.browser.pack(fill="both", expand=True)
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.drop, self.add_paths)
        footer = ttk.Frame(self, padding=10)
        footer.pack(fill="x")
        button = ttk.Button(footer, text="Review & Start", command=self.review)
        button.pack(side="left")
        self.buttons.append(button)
        self.cancel_button = ttk.Button(footer, text="Cancel Task", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=6)
        ttk.Button(footer, text="Close", command=self.close).pack(side="right")
        from gui_components.performance_panel import PerformancePanel
        self.performance_panel = PerformancePanel(self, lambda msg: self.status.set(msg))
        self.performance_panel.pack(fill="x", padx=10)
        status_line = ttk.Label(self, textvariable=self.status, wraplength=900, padding=(10, 4))
        status_line.pack(fill="x")
        # Reserve the action and destination rows before assigning remaining height to the browser.
        for widget in (status_line, self.performance_panel, footer, pathrow, options):
            widget.pack_configure(side="bottom", before=body)

        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(100, self.poll)

    def drag_feedback(self, target, count):
        self.drop.configure(text=f"Release to add {count} item(s)" if target == "queue"
                            else "Evidence queue — drag files or folders here")
        self.destination_label.configure(text="Release to set destination" if target == "destination"
                                         else "Destination (drop folder):")

    def busy(self):
        return bool(self.phase)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for i, item in enumerate(self.items):
            size = f"{self.sizes[i] / 1048576:,.1f} MiB" if i < len(self.sizes) else "Not scanned"
            self.tree.insert("", "end", iid=str(i), values=(str(item.path), item.preset, size, "Ready"))
        self.status.set(f"{len(self.items)} item(s). No source data is moved or deleted by intake.")

    def add_paths(self, paths):
        if self.busy() or not paths:
            return
        try:
            self.items = validate_items([*self.items, *(IntakeItem(Path(p)) for p in paths)])
            self.sizes = []
            self.refresh()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Intake rejected", str(exc), parent=self)

    def browse_files(self):
        self.add_paths(filedialog.askopenfilenames(parent=self, title="Select evidence files"))

    def browse_folder(self):
        path = filedialog.askdirectory(parent=self, mustexist=True)
        if path:
            self.add_paths([path])

    def selected(self):
        ids = self.tree.selection()
        return int(ids[0]) if ids else None

    def remove(self):
        i = self.selected()
        if i is not None:
            self.items.pop(i)
            self.sizes = []
            self.refresh()

    def move(self, delta):
        i = self.selected()
        if i is not None and 0 <= i + delta < len(self.items):
            self.items[i], self.items[i + delta] = self.items[i + delta], self.items[i]
            self.sizes = []
            self.refresh()
            self.tree.selection_set(str(i + delta))

    def apply_preset(self):
        i = self.selected()
        if i is not None:
            self.items[i] = replace(self.items[i], preset=self.preset.get())
            self.sizes = []
            self.refresh()

    def drop_destination(self, paths):
        if self.busy():
            return
        from intake import checked_stat
        import stat
        try:
            if len(paths) != 1 or not stat.S_ISDIR(checked_stat(Path(paths[0])).st_mode):
                raise ValueError("Select exactly one accessible folder for the destination.")
            self.destination.set(str(paths[0]))
            self.status.set("Destination selected. Review & Start to validate the queue.")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Destination", str(exc), parent=self)

    def browse_destination(self):
        path = filedialog.askdirectory(parent=self, mustexist=True)
        if path:
            self.destination.set(path)

    def save(self):
        folder = application_data_dir() / "Queues"
        folder.mkdir(parents=True, exist_ok=True)
        path = filedialog.asksaveasfilename(parent=self, initialdir=str(folder), defaultextension=".json",
                                            filetypes=[("Queue", "*.json")], title="Save queue (includes evidence paths)")
        if path:
            try:
                save_queue(path, self.items, self.destination.get())
            except (OSError, ValueError) as exc:
                messagebox.showerror("Save Queue", str(exc), parent=self)

    def load(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Queue", "*.json")])
        if path:
            try:
                self.items, destination = load_queue(path)
                self.destination.set(destination)
                self.sizes = []
                self.refresh()
            except (OSError, ValueError, KeyError, TypeError) as exc:
                messagebox.showerror("Load Queue", str(exc), parent=self)

    def set_busy(self, phase):
        self.phase = phase
        self.browser.set_enabled(not phase)
        for button in self.buttons:
            button.configure(state="disabled" if phase else "normal")
        self.entry.configure(state="disabled" if phase else "normal")
        self.combo.configure(state="disabled" if phase else "readonly")
        self.cancel_button.configure(state="normal" if phase else "disabled")

    def launch(self, phase, action):
        self.set_busy(phase)
        performance = self.performance_panel.begin() if phase == "run" else None
        self.token = CancellationToken(performance=performance)
        token = self.token
        def work():
            try:
                self.messages.put(("complete", phase, action(token)))
            except (JobCancelled, JobSkipped):
                self.messages.put(("error", phase, "Cancelled."))
            except Exception as exc:
                self.messages.put(("error", phase, str(exc) or type(exc).__name__))
        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def review(self):
        if not self.destination.get().strip():
            messagebox.showerror("Intake", "Select a destination.", parent=self)
            return
        base = replace(self.base, output_dir=Path(self.destination.get()).resolve())
        items = list(self.items)
        self.status.set("Scanning size and checking readable paths / output collisions…")
        self.launch("review", lambda token: (base, items, prepare_queue(items, base, token)))

    def poll(self):
        try:
            while True:
                kind, index, data = self.messages.get_nowait()
                if kind == "complete":
                    self.performance_panel.finish()
                    self.set_busy("")
                    if index == "review":
                        base, items, plan = data
                        self.sizes = plan["sizes"]
                        self.refresh()
                        summary = f"Destination: {base.output_dir}\n{len(items)} items, {sum(self.sizes)/1048576:,.1f} MiB source.\nEstimated destination requirement: {plan['required']/1048576:,.1f} MiB.\nAvailable: {plan['free']/1048576:,.1f} MiB.\n"
                        summary += "\n".join(f"{item.path.name}: {cfg.archive_fmt}, {cfg.compress_level_label}" for item, cfg in zip(plan["items"][:15], plan["configs"][:15]))
                        if len(items) > 15:
                            summary += "\nAdditional items: see queue."
                        summary += "\n\nOne job at a time. SHA-256 member checks required. Source deletion, skip-existing and resume disabled. Start?"
                        if self.token.state_for(0):
                            self.status.set("Review cancelled.")
                            continue
                        if messagebox.askokcancel("Review intake", summary, parent=self):
                            self.launch("run", lambda token: run_queue(items, base, token, lambda *msg: self.messages.put(msg)))
                    else:
                        self.status.set(f"Queue finished. Report: {data}")
                        messagebox.showinfo("Queue finished", f"See per-item outcomes and report:\n{data}", parent=self)
                elif kind == "error":
                    self.performance_panel.finish()
                    self.set_busy("")
                    self.status.set(data)
                    messagebox.showerror("Intake", data, parent=self)
                elif kind in {"state", "progress"} and self.tree.exists(str(index)):
                    self.tree.set(str(index), "state", data if kind == "state" else f"{data[1]} {data[0]*100:.0f}%")
                elif kind in {"status", "log"}:
                    self.status.set(str(data))
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def cancel(self):
        if self.token:
            self.token.request_cancel()
            self.status.set("Cancelling…")

    def close(self):
        if self.busy():
            messagebox.showinfo("Intake", "Cancel or finish the current task before closing.", parent=self)
            return
        self.destroy()
