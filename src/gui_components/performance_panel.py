"""Live workload controls with optional overnight idle automation."""
import tkinter as tk
from tkinter import ttk

from performance import (MODES, GIB, PerformanceControl, get_current_priority,
                         set_priority_class, set_windows_priority, set_keep_awake,
                         windows_idle_seconds, idle_mode)
from gui_components.help_window import open_help


class PerformancePanel(ttk.Frame):
    def __init__(self, parent, log):
        super().__init__(parent, padding=(6, 4))
        self.log = log
        self.control = PerformanceControl()
        self.active = False
        self.original_priority = None
        self.awake_applied = False
        self.mode = tk.StringVar(value="Balanced")
        self.keep_awake = tk.BooleanVar(value=False)
        self.auto_idle = tk.BooleanVar(value=False)
        self.idle_minutes = tk.StringVar(value="15")
        self.note = tk.StringVar(value="Balanced: storage-aware resource limits.")
        self.metrics = tk.StringVar(value="Resource monitoring starts with packaging.")
        self.last_pressure = ""
        row = ttk.Frame(self)
        row.pack(fill="x")
        ttk.Label(row, text="Live performance:").pack(side="left")
        self.selector = ttk.Combobox(row, values=MODES, textvariable=self.mode,
                                     state="readonly", width=11)
        self.selector.pack(side="left", padx=6)
        self.selector.bind("<<ComboboxSelected>>", self.manual_change)
        self.awake_button = ttk.Checkbutton(row, text="Keep PC awake", variable=self.keep_awake,
                                            command=self.change_awake)
        self.awake_button.pack(side="left", padx=6)
        self.auto_button = ttk.Checkbutton(row, text="Auto Turbo after", variable=self.auto_idle,
                                           command=self.change_auto)
        self.auto_button.pack(side="left", padx=6)
        self.idle_spin = ttk.Spinbox(row, from_=1, to=120, textvariable=self.idle_minutes,
                                     width=4, state="disabled")
        self.idle_spin.pack(side="left")
        ttk.Label(row, text="min idle").pack(side="left", padx=(3, 6))
        ttk.Button(row, text="?", style="Help.TButton", command=lambda: open_help(self.winfo_toplevel(), "Live Performance")).pack(side="left")
        ttk.Label(self, textvariable=self.note, wraplength=950).pack(fill="x", pady=(3, 0))
        ttk.Label(self, textvariable=self.metrics, wraplength=950).pack(fill="x")
        self._poll_id = self.after(1000, self.poll)
        self.bind("<Destroy>", self.on_destroy, add="+")

    def begin(self):
        if self.active:
            return self.control
        self.active = True
        self.last_pressure = ""
        self.original_priority = get_current_priority()
        if self.auto_idle.get():
            self.mode.set(self.auto_mode())
        self.control.start_monitor()
        self.change()
        self.change_awake()
        return self.control

    def finish(self):
        if not self.active:
            return
        self.active = False
        self.control.stop_monitor()
        if self.awake_applied:
            if not set_keep_awake(False):
                self.log("[PERFORMANCE] Could not clear system wake request; exiting the application clears the thread request.")
            self.awake_applied = False
        if self.original_priority is not None:
            if not set_priority_class(self.original_priority):
                self.log("[PERFORMANCE] Could not restore original Windows priority.")
            self.original_priority = None
        if self.auto_idle.get():
            self.mode.set("Balanced")
            self.control.set_mode("Balanced")
        self.metrics.set("Resource monitoring stopped; no active packaging session.")
        self.note.set("Ready — selected mode applies to the next packaging run.")

    def on_destroy(self, event):
        if event.widget is self:
            self.finish()
            try:
                self.after_cancel(self._poll_id)
            except tk.TclError:
                pass

    def set_available(self, enabled):
        """Live adjustments apply to packaging and intake, including active jobs."""
        self.selector.configure(state="readonly" if enabled else "disabled")
        for widget in (self.awake_button, self.auto_button):
            widget.configure(state="normal" if enabled else "disabled")
        self._sync_idle_field()

    def _sync_idle_field(self):
        editable = self.auto_button.instate(["!disabled"]) and self.auto_idle.get()
        self.idle_spin.configure(state="normal" if editable else "disabled")

    def manual_change(self, _event=None):
        self.auto_idle.set(False)
        self._sync_idle_field()
        self.change()

    def auto_mode(self):
        try:
            minutes = int(self.idle_minutes.get())
        except ValueError:
            return "Balanced"
        return idle_mode(windows_idle_seconds(), minutes)

    def change_auto(self):
        self._sync_idle_field()
        if self.active and self.auto_idle.get():
            self.mode.set(self.auto_mode())
            self.change()
        elif self.active:
            self.mode.set("Balanced")
            self.change()

    def change(self, _event=None):
        mode = self.mode.get()
        self.control.set_mode(mode)
        notes = {"Quiet": "One new job / one hash worker; active work drains.",
                 "Balanced": "Conservative storage cap; reduced aggregate hash budget.",
                 "Turbo": "Maximum permitted hash/child threads; storage and configured ceilings remain."}
        self.note.set(notes[mode])
        if self.active:
            applied = self.original_priority is not None and set_windows_priority(mode)
            self.log(f"[PERFORMANCE] {mode}; live limits updated; Windows priority {'applied' if applied else 'unavailable'}.")

    def poll(self):
        if self.active:
            if self.auto_idle.get():
                target = self.auto_mode()
                if target != self.mode.get():
                    self.mode.set(target)
                    self.change()
            snap = self.control.snapshot()

            def fmt(key, unit="", divisor=1):
                value = snap.get(key)
                return "—" if value is None else f"{value / divisor:.1f}{unit}"

            self.metrics.set(
                f"CPU {fmt('cpu', '%')} | Memory {fmt('memory', '%')} | System disk read/write "
                f"{fmt('read_mib')}/{fmt('write_mib')} MiB/s | "
                f"Jobs {snap['active_jobs']}/{snap['job_cap'] or '—'} | "
                f"Hash workers {snap['active_hashes']}/{snap['hash_budget']} | "
                f"Destination free {fmt('output_free', ' GiB', GIB)}"
                + (f" | Scratch available {fmt('scratch_free', ' GiB', GIB)}" if 'scratch_free' in snap else "")
                + (f" | Limited: {snap['pressure']}" if snap['pressure'] else "")
            )
            if snap["pressure"] != self.last_pressure:
                self.log("[PERFORMANCE] " + (snap["pressure"] or "Resource headroom restored."))
                self.last_pressure = snap["pressure"]
        self._poll_id = self.after(1000, self.poll)

    def change_awake(self):
        if not self.active:
            return
        if self.keep_awake.get():
            if not self.awake_applied:
                self.awake_applied = set_keep_awake(True)
                self.log("[PERFORMANCE] System wake request " + ("enabled (display may sleep)." if self.awake_applied else "unavailable."))
        elif self.awake_applied:
            if set_keep_awake(False):
                self.awake_applied = False
                self.log("[PERFORMANCE] System wake request cleared.")
            else:
                self.log("[PERFORMANCE] Could not clear system wake request.")
