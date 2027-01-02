import os
import subprocess
import sys
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from gui_components.common import FONT_HEAD, FONT_MAIN, ScrollableFrame
from gui_components import design
from gui_components.themes import theme
from utils import application_data_dir, metadata_output_dir


def _open_in_shell(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.run(["open", str(path)], check=False)
    else:
        subprocess.run(["xdg-open", str(path)], check=False)


def apply_ui_refresh(app_class) -> None:
    """Apply the examiner workspace layout without changing the engine API."""
    if getattr(app_class, "_ui_refresh_applied", False):
        return
    app_class._ui_refresh_applied = True

    original_card = app_class._card
    original_advanced = app_class._build_advanced_options_panel
    original_update_last_report = app_class._update_last_report_path

    def card(self, parent, title):
        title_map = {
            "Source & Destination": "Paths",
            "Basic Archive Setup": "Archive",
            "Hash Algorithms": "Hashes",
            "Case Metadata (Optional)": "Case details",
            "Advanced Runtime Policies": "Advanced Settings",
        }
        return original_card(self, parent, title_map.get(title, title))

    def open_application_data(self):
        try:
            _open_in_shell(application_data_dir())
        except Exception as exc:
            messagebox.showerror("Open Failed", f"Could not open the ForensicPack data folder:\n{exc}")

    def current_metadata_dir(self) -> Path:
        output_text = self._dst_var.get().strip() if hasattr(self, "_dst_var") else ""
        if not output_text:
            return application_data_dir()
        return metadata_output_dir(Path(output_text))

    def open_metadata_folder(self):
        try:
            _open_in_shell(current_metadata_dir(self))
        except Exception as exc:
            messagebox.showerror("Open Failed", f"Could not open the metadata folder:\n{exc}")

    def toggle_advanced(self):
        visible = bool(getattr(self, "_advanced_visible", False))
        if visible:
            self._advanced_host.pack_forget()
            self._advanced_visible = False
            self._advanced_toggle_btn.config(text="Show Advanced Settings  ▾")
        else:
            self._advanced_host.pack(fill="x", after=self._advanced_toggle_row)
            self._advanced_visible = True
            self._advanced_toggle_btn.config(text="Hide Advanced Settings  ▴")

    def build_advanced(self, parent):
        original_advanced(self, parent)
        # Move the destructive option out of the normal intake card.
        if hasattr(self, "_delete_cb"):
            try:
                self._delete_cb.master.pack_forget()
            except tk.TclError:
                pass
        danger = self._card(parent, "Source deletion")
        delete_cb = tk.Checkbutton(
            danger,
            text="Delete originals after successful verification",
            variable=self._delete_src_var,
            highlightbackground=theme.BG2,
            bg=theme.BG2,
            fg=theme.RED,
            activebackground=theme.BG2,
            activeforeground=theme.WHITE,
            selectcolor=theme.BG3,
            font=FONT_MAIN,
            cursor="hand2",
        )
        delete_cb.pack(anchor="w")
        self._field_help(danger, "Delete Source")
        self._delete_cb = delete_cb
        self._register_mutable(delete_cb)
        self._verify_disabled_widgets.append((delete_cb, "normal"))
        tk.Label(
            danger,
            text="Permanent. Type DELETE at review to confirm.",
            fg=theme.FG2,
            bg=theme.BG2,
            font=design.SMALL,
            wraplength=300,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

    def build_controls(self, parent):
        ctrl = tk.Frame(parent, bg=parent.cget("bg"))
        ctrl.pack(fill="x", pady=6)
        actions = tk.Frame(ctrl, bg=parent.cget("bg"))
        actions.pack(fill="x")

        def dropdown(name):
            button = ttk.Menubutton(actions, text=name, width=-1)
            menu = tk.Menu(button, tearoff=False)
            button.configure(menu=menu)
            button.pack(side="left", padx=(0, 6))
            return button, menu

        opened, menu = dropdown("Open")
        menu.add_command(label="Destination", command=self._open_output_folder)
        menu.add_command(label="Metadata folder", command=self._open_metadata_folder)
        menu.add_command(label="App data folder", command=self._open_application_data)
        menu.add_separator()
        menu.add_command(label="Last report", command=self._open_last_report)
        menu.add_command(label="Last summary", command=self._show_last_completion_summary)
        menu.add_command(label="Job history", command=self._open_job_history)
        from gui_components.review_centers import Exceptions, Filesystems, open_center
        menu.add_separator()
        menu.add_command(label="Filesystem Compatibility Center", command=lambda: open_center(self, Filesystems))
        menu.add_command(label="Error and Exception Center", command=lambda: open_center(self, Exceptions))

        more_btn, more_menu = dropdown("Actions")
        from gui_components.case_actions import case_action
        more_menu.add_command(label="Complete case…", command=lambda: case_action(self))
        more_menu.add_command(label="Verify delivery…", command=lambda: case_action(self, verify=True))
        more_menu.add_separator()
        more_menu.add_command(label="Copy report path", command=self._copy_last_report_path)
        more_menu.add_command(label="Save session log…", command=self._save_log)
        more_menu.add_command(label="Clear session log", command=self._clear_log)
        more_menu.add_separator()
        more_menu.add_command(label="Verbose console", command=self._open_verbose)
        more_menu.add_command(label="Copy diagnostic snapshot", command=self._copy_diagnostic_snapshot)
        more_menu.add_command(label="Run diagnostics", command=self._run_diagnostics)
        more_menu.add_command(label="Relaunch as administrator…", command=self._manual_uac_relaunch)
        more_menu.add_command(label="Reset saved settings…", command=self._reset_saved_settings)
        self._more_actions_btn = more_btn
        _, self._field_menu = dropdown("Field help")
        self._field_sections = {}
        self._field_help(actions, "Quick Actions", controls=[opened, more_btn])
        self._open_output_btn = self._open_metadata_btn = self._open_report_btn = self._history_btn = opened

        # Preserve legacy widget attributes used by existing code/tests.
        self._copy_report_btn = more_btn
        self._summary_btn = more_btn
        self._diag_snapshot_btn = more_btn
        self._verbose_btn = more_btn
        self._diag_btn = more_btn
        self._uac_btn = more_btn
        self._clear_btn = more_btn
        self._save_log_btn = more_btn

        self._status_var = tk.StringVar(value="Ready")
        self._stats_var = tk.StringVar()

        def toggle_performance():
            panel = self._performance_panel
            if panel.winfo_manager():
                panel.pack_forget()
            else:
                panel.pack(fill="x")
            update_toggle()

        def update_toggle(*_):
            panel = self._performance_panel
            arrow = "▾" if panel.winfo_manager() else "▴"
            self._performance_toggle.configure(text=f"Performance   {panel.mode.get()}   {arrow}")

        self._performance_toggle = ttk.Button(actions, command=toggle_performance, width=-1, style="Quiet.TButton")
        self._performance_toggle.pack(side="right")
        self._performance_panel.mode.trace_add("write", update_toggle)
        update_toggle()

    def build_ui(self):
        self.geometry(f"{min(1400, self.winfo_screenwidth()-30)}x{min(840, self.winfo_screenheight()-90)}")
        self.minsize(1040, 640)

        design.defaults(self)
        from gui_components.workspace import Workspace
        self.workspace = Workspace(self)
        package_host = self.workspace.package
        storage_bar = ttk.Frame(package_host)
        storage_bar.pack(fill="x", padx=16, pady=(18, 0))
        ttk.Label(storage_bar, text="Packaging", style="Title.TLabel").pack(side="left")
        self._start_btn = ttk.Button(storage_bar, text="Start Processing", style="Accent.TButton", command=self._start)
        self._start_btn.pack(side="right")
        self._cancel_btn = ttk.Button(storage_bar, text="Cancel all", command=self._cancel, width=-1, state="disabled")
        from drive_health_dialog import open_drive_health
        health = ttk.Button(storage_bar, text="Drive Health Center", command=lambda: open_drive_health(self, packaging=True))
        health.pack(side="right", padx=8)

        footer = tk.Frame(package_host, bg=theme.BG, bd=0)
        footer.pack(side="bottom", fill="x", padx=16, pady=(0, 12))
        from gui_components.performance_panel import PerformancePanel
        self._performance_panel = PerformancePanel(
            footer, lambda msg: self._ui_queue.put(("log", (f"[{self._time()}] {msg}", theme.FG2))))
        self._build_controls(footer)
        self._field_help(storage_bar, "Drive Health Center", controls=[health])
        self._field_help(storage_bar, "Preflight", controls=[self._start_btn])

        self._paned = ttk.PanedWindow(package_host, orient=tk.HORIZONTAL)
        self._paned.pack(fill="both", expand=True, padx=16, pady=(10, 4))
        left_container = ttk.Frame(self._paned)
        self._paned.add(left_container, weight=1)
        scroll_frame = ScrollableFrame(left_container, bg=theme.BG)
        scroll_frame.pack(fill="both", expand=True)
        left = scroll_frame.scroll_window
        right = ttk.Frame(self._paned)
        self._paned.add(right, weight=2)
        def first_size(event):
            if event.width >= 600:
                self._paned.unbind("<Configure>", initial_size)
                self._paned.sashpos(0, min(490, max(365, int(event.width * .44))))

        initial_size = self._paned.bind("<Configure>", first_size, add="+")
        self._left_root = left

        self._build_paths_panel(left)
        self._build_archive_panel(left)
        self._build_hash_panel(left)
        self._build_case_panel(left)

        self._advanced_toggle_row = tk.Frame(left, bg=theme.BG)
        self._advanced_toggle_row.pack(fill="x", pady=(0, 10))
        self._advanced_toggle_btn = tk.Button(
            self._advanced_toggle_row,
            text="Show Advanced Settings  ▾",
            command=self._toggle_advanced_settings,
            bg=theme.BG3,
            fg=theme.ACCENT,
            font=(design.FACE, 10, "bold"),
            relief="flat",
            activebackground=theme.BORDER,
            activeforeground=theme.WHITE,
            cursor="hand2",
            padx=12,
            pady=7,
        )
        self._advanced_toggle_btn.pack(fill="x")
        self._advanced_host = tk.Frame(left, bg=theme.BG)
        self._advanced_host.pack(fill="x")
        self._build_advanced_options_panel(self._advanced_host)
        self._advanced_visible = False
        self._advanced_host.pack_forget()

        self._build_queue_panel(right)
        self._build_log_panel(right)
        self._apply_mode_state()
        self.workspace.show("Dashboard")
        self.after_idle(self.workspace.colors)
        self.after(100, self.workspace.tick)

    def update_last_report_path(self):
        output_text = self._dst_var.get().strip()
        if not output_text:
            return
        output_path = Path(output_text)
        metadata_path = metadata_output_dir(output_path)
        if not metadata_path.exists():
            return
        candidates = sorted(metadata_path.glob("ForensicPack_Report_*.txt"), key=lambda item: item.stat().st_mtime)
        if candidates:
            self._last_report_path = str(candidates[-1])
            self._last_output_dir = str(output_path)
        else:
            original_update_last_report(self)

    def browse_state_db_btn(self, parent):
        def pick():
            default_path = application_data_dir() / "forensicpack_state.db"
            current = self._state_db_var.get().strip() if hasattr(self, "_state_db_var") else ""
            current_path = Path(current) if current else default_path
            selected = filedialog.asksaveasfilename(
                title="Select Resume Database Path",
                initialdir=str(current_path.parent),
                initialfile=current_path.name,
                defaultextension=".db",
                filetypes=[("SQLite DB", "*.db *.sqlite *.sqlite3"), ("All Files", "*.*")],
            )
            if selected:
                self._state_db_var.set(selected)

        button = ttk.Button(parent, text="Browse…", command=pick, width=-1)
        button.pack(side="right", padx=(6, 0))
        self._register_mutable(button)
        if hasattr(self, "_verify_disabled_widgets"):
            self._verify_disabled_widgets.append((button, "normal"))
        return button

    app_class._card = card
    app_class._build_ui = build_ui
    app_class._build_controls = build_controls
    app_class._build_advanced_options_panel = build_advanced
    app_class._toggle_advanced_settings = toggle_advanced
    app_class._open_application_data = open_application_data
    app_class._current_metadata_dir = current_metadata_dir
    app_class._open_metadata_folder = open_metadata_folder
    app_class._update_last_report_path = update_last_report_path
    app_class._browse_state_db_btn = browse_state_db_btn
