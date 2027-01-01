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
from gui_components.evidence_browser import EvidenceBrowser, evidence_table
from gui_components.icons import glyph
from gui_components.design import BODY


class IntakeWindow(tk.Toplevel):
    def __init__(self, parent, base):
        super().__init__(parent)
        self.configure(bg=theme.BG)
        self.title("ForensicPack — Evidence Intake Queue")
        self.geometry(f"{min(1340, self.winfo_screenwidth() - 40)}x{min(800, self.winfo_screenheight() - 90)}")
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
        self.status = tk.StringVar(self)
        self.buttons = []
        self.sizes = []
        top = ttk.Frame(self, padding=(18, 14, 18, 10))
        top.pack(fill="x")
        ttk.Label(top, text="Evidence intake", style="Title.TLabel").pack(side="left")
        self.shield = glyph(self, "Verification", theme.FG2, 17)
        ttk.Label(top, text="Originals retained", image=self.shield, compound="left",
                  style="Muted.TLabel").pack(side="left", padx=16)
        ttk.Button(top, text="Help (F1)", style="Quiet.TButton",
                   command=lambda: open_help(self, "Evidence Intake")).pack(side="right")
        self.bind("<F1>", lambda _e: open_help(self, "Evidence Intake"))

        def action(parent, label, command, **options):
            button = ttk.Button(parent, text=label, command=command, width=-1, **options)
            self.buttons.append(button)
            return button

        body = ttk.Panedwindow(self, orient="horizontal")
        browser_panel = ttk.Frame(body)
        body.add(browser_panel, weight=2)
        self.queue_drop_zone = ttk.Frame(body, padding=(8, 0, 0, 0))
        body.add(self.queue_drop_zone, weight=3)
        header = ttk.Frame(self.queue_drop_zone)
        header.pack(fill="x", pady=(0, 8))
        self.queue_title = tk.StringVar(self, "Package queue  (0)")
        ttk.Label(header, textvariable=self.queue_title, style="Heading.TLabel").pack(side="left")
        action(header, "Save queue", self.save, style="Quiet.TButton").pack(side="right")
        action(header, "Load queue", self.load, style="Quiet.TButton").pack(side="right", padx=4)
        tools = ttk.Frame(self.queue_drop_zone)
        tools.pack(fill="x", pady=(0, 8))
        self.remove_button = action(tools, "Remove", self.remove, style="Quiet.TButton")
        self.remove_button.pack(side="right")
        self.down = action(tools, "Down", lambda: self.move(1), style="Quiet.TButton")
        self.down.pack(side="right", padx=4)
        self.up = action(tools, "Up", lambda: self.move(-1), style="Quiet.TButton")
        self.up.pack(side="right")
        action(tools, "Add files", self.browse_files).pack(side="left")
        action(tools, "Add folder", self.browse_folder).pack(side="left", padx=(6, 0))

        options = ttk.Frame(self.queue_drop_zone)
        options.pack(fill="x", side="bottom", pady=(8, 0))
        ttk.Label(options, text="Preset", style="Muted.TLabel", width=7).pack(side="left")
        self.combo = ttk.Combobox(options, textvariable=self.preset, values=PRESETS, state="readonly", width=16)
        self.combo.pack(side="left", fill="x", expand=True, padx=(0, 8), ipady=2)
        self.apply_button = action(options, "Apply to selected", self.apply_preset)
        self.apply_button.pack(side="right")
        path = ttk.Frame(self.queue_drop_zone)
        path.pack(side="bottom", fill="x", pady=(8, 0))
        self.path_preview = tk.StringVar(self, "")
        ttk.Label(path, text="Path", style="Muted.TLabel", width=7).pack(side="left")
        preview = ttk.Entry(path, textvariable=self.path_preview, state="readonly")
        preview.pack(fill="x", expand=True, ipady=2)
        self.drop = ttk.Label(self.queue_drop_zone, text="Drop files or folders here", style="Muted.TLabel")
        self.drop.pack(side="bottom", fill="x", pady=(6, 0))
        view = ttk.Frame(self.queue_drop_zone)
        view.pack(fill="both", expand=True)
        self.tree = evidence_table(view, columns=("order", "path", "preset", "state", "size"),
                                   show="headings", selectmode="browse")
        for key, label, width, minimum in [("order", "#", 44, 40), ("path", "Item", 145, 120),
                                           ("preset", "Preset", 152, 122), ("state", "Status", 120, 90),
                                           ("size", "Size", 109, 96)]:
            anchor = "e" if key == "size" else "center" if key == "order" else "w"
            self.tree.heading(key, text=label, anchor=anchor)
            self.tree.column(key, width=width, minwidth=minimum, anchor=anchor, stretch=key in {"path", "preset"})
        for key, color in (("failed", theme.RED), ("success", theme.GREEN), ("warning", theme.YELLOW),
                           ("cancelled", theme.FG2), ("running", theme.ACCENT)):
            self.tree.tag_configure(key, foreground=color)
        self.tree.bind("<<TreeviewSelect>>", self.update_selection)
        self.tree.bind("<Configure>", self.keep_selection_visible)
        self.preview = preview
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.tree, self.add_paths)

        # Reserve the destination and review controls before giving space to the lists.
        footer = ttk.Frame(self, padding=(18, 10, 18, 14))
        footer.pack(side="bottom", fill="x")
        self.review_button = action(footer, "Review & start", self.review, style="Accent.TButton")
        self.review_button.pack(side="right")
        self.cancel_button = ttk.Button(footer, text="Cancel task", command=self.cancel, state="disabled")
        self.close_button = ttk.Button(footer, text="Close", command=self.close, style="Quiet.TButton")
        self.close_button.pack(side="right", padx=6)
        self.status_label = ttk.Label(footer, textvariable=self.status, width=1, anchor="w")
        self.status_label.pack(side="left", fill="x", expand=True, padx=(0, 10))
        from gui_components.performance_panel import PerformancePanel
        self.performance_panel = PerformancePanel(self, lambda msg: self.status.set(msg))
        pathrow = ttk.Frame(self, padding=(18, 10, 18, 0))
        pathrow.pack(side="bottom", fill="x")
        self.destination_drop_zone = pathrow
        self.destination_label = ttk.Label(pathrow, text="Destination", style="Heading.TLabel")
        self.destination_label.pack(side="left")
        self.entry = ttk.Entry(pathrow, textvariable=self.destination)
        self.entry.pack(side="left", fill="x", expand=True, padx=10, ipady=2)
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.entry, self.drop_destination)
        action(pathrow, "Browse", self.browse_destination).pack(side="left")
        self.performance_toggle = ttk.Button(pathrow, text="Performance ▾", command=self.toggle_performance, style="Quiet.TButton")
        self.performance_toggle.pack(side="right", padx=(6, 0))
        tk.Frame(self, bg=theme.BORDER, height=1).pack(side="bottom", fill="x", padx=18)
        body.pack(fill="both", expand=True, padx=18, pady=(6, 14))
        self.footer = footer
        self.browser = EvidenceBrowser(browser_panel, self, parent._src_var.get().strip())
        self.browser.pack(fill="both", expand=True)
        if parent._has_tkdnd and not parent._is_elevated:
            parent._register_file_drop(self.drop, self.add_paths)
        self.update_selection()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self._poll_id = self.after(100, self.poll)

    def toggle_performance(self):
        if self.performance_panel.winfo_manager():
            self.performance_panel.pack_forget()
            self.performance_toggle.configure(text="Performance ▾")
        else:
            self.performance_panel.pack(side="bottom", after=self.footer, fill="x", padx=12, pady=4)
            self.performance_toggle.configure(text="Performance ▴")

    def keep_selection_visible(self, _event):
        # Opening the performance panel can narrow the viewport to a single row.
        if selected := self.tree.selection():
            self.tree.see(selected[0])

    def update_selection(self, *_):
        i = self.selected()
        selected = i is not None and i < len(self.items)
        self.path_preview.set(str(self.items[i].path) if selected else "")
        self.preview.xview_moveto(0)
        for button, allowed in ((self.remove_button, selected), (self.apply_button, selected),
                                (self.up, selected and i > 0), (self.down, selected and i + 1 < len(self.items)),
                                (self.review_button, bool(self.items))):
            button.configure(state="normal" if allowed and not self.busy() else "disabled")

    def drag_feedback(self, target, count):
        label = "item" if count == 1 else "items"
        self.drop.configure(text=f"Release to add {count} {label}" if target == "queue"
                            else "Drop files or folders here")
        self.destination_label.configure(text="Release to set destination" if target == "destination"
                                         else "Destination")

    def busy(self):
        return bool(self.phase)

    def refresh(self, focus=0):
        self.tree.delete(*self.tree.get_children())
        # Longer presets must stay distinct from the adjacent status column.
        labels = {item.preset for item in self.items}
        width = max((self.tk.call("font", "measure", BODY, label) for label in labels), default=0)
        self.tree.column("preset", minwidth=max(122, width + 18))
        for i, item in enumerate(self.items):
            size = f"{self.sizes[i] / 1048576:,.1f} MiB" if i < len(self.sizes) else "—"
            self.tree.insert("", "end", iid=str(i), values=(i + 1, item.path.name or str(item.path),
                                                              item.preset, "Ready", size))
        self.queue_title.set(f"Package queue  ({len(self.items):,})")
        if self.items:
            iid = str(min(focus, len(self.items) - 1))
            self.tree.selection_set(iid)
            self.tree.focus(iid)
            self.tree.see(iid)
        self.update_selection()
        self.status.set("")

    def add_paths(self, paths):
        if self.busy() or not paths:
            return
        try:
            self.items = validate_items([*self.items, *(IntakeItem(Path(p)) for p in paths)])
            self.sizes = []
            self.refresh(len(self.items) - 1)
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
            self.refresh(i)

    def move(self, delta):
        i = self.selected()
        if i is not None and 0 <= i + delta < len(self.items):
            self.items[i], self.items[i + delta] = self.items[i + delta], self.items[i]
            self.sizes = []
            self.refresh(i + delta)

    def apply_preset(self):
        i = self.selected()
        if i is not None:
            self.items[i] = replace(self.items[i], preset=self.preset.get())
            self.sizes = []
            self.refresh(i)

    def drop_destination(self, paths):
        if self.busy():
            return
        from intake import checked_stat
        import stat
        try:
            if len(paths) != 1 or not stat.S_ISDIR(checked_stat(Path(paths[0])).st_mode):
                raise ValueError("Select exactly one accessible folder for the destination.")
            self.destination.set(str(paths[0]))
            self.status.set("Destination selected.")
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
        if phase:
            self.close_button.pack_forget()
            self.cancel_button.pack(before=self.status_label, side="right", padx=6)
        else:
            self.cancel_button.pack_forget()
            self.close_button.pack(before=self.status_label, side="right", padx=6)
        self.update_selection()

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
        self.status.set("Checking sizes, paths and output conflicts…")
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
                        condition = plan["drive_condition"]
                        summary += f"\n\nDrive health — {condition['status'].upper()}"
                        for warning in condition["warnings"][:4]:
                            summary += "\n" + warning
                        if len(condition["warnings"]) > 4:
                            summary += "\nReview all drives in Drive Health Center."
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
                    if kind == "state":
                        self.tree.item(str(index), tags=(data,))
                        self.tree.set(str(index), "state", data.capitalize())
                    else:
                        self.tree.set(str(index), "state", f"{data[1]} {data[0]*100:.0f}%")
                elif kind in {"status", "log"}:
                    self.status.set(str(data))
        except queue.Empty:
            pass
        self._poll_id = self.after(100, self.poll)

    def cancel(self):
        if self.token:
            self.token.request_cancel()
            self.status.set("Cancelling…")

    def close(self):
        if self.busy():
            messagebox.showinfo("Intake", "Cancel or finish the current task before closing.", parent=self)
            return
        self.after_cancel(self._poll_id)
        self.destroy()
