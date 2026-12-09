"""Operator-controlled live speed and sleep request, scoped to a running session."""
import tkinter as tk
from tkinter import ttk

from performance import (MODES, PerformanceControl, get_current_priority,
                         set_priority_class, set_windows_priority, set_keep_awake)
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
        self.note = tk.StringVar(value="Balanced: configured worker counts.")
        ttk.Label(self, text="Live performance:").pack(side="left")
        self.selector = ttk.Combobox(self, values=MODES, textvariable=self.mode,
                                     state="readonly", width=11)
        self.selector.pack(side="left", padx=6)
        self.selector.bind("<<ComboboxSelected>>", self.change)
        ttk.Checkbutton(self, text="Keep PC awake during run", variable=self.keep_awake,
                        command=self.change_awake).pack(side="left", padx=6)
        ttk.Button(self, text="ⓘ", width=3, command=lambda: open_help(self.winfo_toplevel(), "Live Performance")).pack(side="left")
        ttk.Label(self, textvariable=self.note, wraplength=550).pack(side="left", padx=8)
        self.bind("<Destroy>", self.on_destroy, add="+")

    def begin(self):
        if self.active:
            return self.control
        self.active = True
        self.original_priority = get_current_priority()
        self.change()
        self.change_awake()
        return self.control

    def finish(self):
        if not self.active:
            return
        self.active = False
        if self.awake_applied:
            if not set_keep_awake(False):
                self.log("[PERFORMANCE] Could not clear system wake request; exiting the application clears the thread request.")
            self.awake_applied = False
        if self.original_priority is not None:
            if not set_priority_class(self.original_priority):
                self.log("[PERFORMANCE] Could not restore original Windows priority.")
            self.original_priority = None

    def on_destroy(self, event):
        if event.widget is self:
            self.finish()

    def change(self, _event=None):
        mode = self.mode.get()
        self.control.set_mode(mode)
        notes = {"Quiet": "1 job / 1 hash worker; active work drains.",
                 "Balanced": "Configured worker counts.",
                 "Turbo": "Up to 4 jobs / 8 hash workers per job (or higher configured baseline)."}
        self.note.set(notes[mode])
        if self.active:
            applied = self.original_priority is not None and set_windows_priority(mode)
            self.log(f"[PERFORMANCE] {mode}; live worker limits updated; Windows priority {'applied' if applied else 'unavailable'}.")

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
