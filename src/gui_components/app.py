import os
import queue
import re
import subprocess
import sys
import threading
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from gui_components.themes import theme
from gui_components import design
from gui_components.review_centers import failure_detail
from gui_components.common import FONT_MAIN, FONT_HEAD, FONT_MONO, FONT_TITLE, ScrollableFrame, natural_text_key
from gui_components.panels import estimate_eta_seconds, format_duration, build_paths_panel, build_archive_panel

from engine import (
    APP_AUTHOR,
    APP_NAME,
    APP_VERSION,
    ARCHIVE_FORMATS,
    COMPRESSION_LEVELS,
    HASH_NAMES,
    CancellationToken,
    JobCallbacks,
    JobConfig,
    find_7zip,
    run_verify_session,
    run_session,
)

from drive_review import DriveHealthStop
from gui_assets import TITLE_BANNER_CANDIDATES, resolve_first_existing_gui_asset, resolve_gui_asset_path
from gui_state import (
    WidgetStateBinding,
    apply_gui_preset,
    apply_widget_bindings,
    available_preset_names,
    phase_eta_seconds,
    retry_item_names,
    build_run_summary,
    estimate_eta_seconds,
    format_duration,
    friendly_phase_label,
    load_gui_settings,
    matches_queue_filter,
    push_recent_value,
    queue_filter_counts,
    requires_destructive_confirmation,
    save_gui_settings,
    settings_path,
    status_to_queue_state,
    summarize_completion,
    validate_destructive_confirmation,
    build_windows_elevation_command,
    is_permission_error,
)


@dataclass(frozen=True)
class _SessionFailure:
    message: str
    permission: bool


@dataclass(frozen=True)
class _PackFields:
    writing: bool
    skip_existing: bool
    seven_zip: bool
    split_size: bool
    hashing: bool
    verification_temp: bool
    source_deletion: bool


class ForensicPackApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1140x680")
        self.minsize(1000, 600)
        self.configure(bg=theme.BG)
        self._window_icon_image: tk.PhotoImage | None = None
        self._title_banner_image: tk.PhotoImage | None = None
        self._selected_item_names: list[str] | None = None
        self._settings = load_gui_settings()
        self._thread = None
        self._token: CancellationToken | None = None
        self._skip_archive_hash_cb: tk.Checkbutton | None = None
        self._ui_queue: queue.Queue[tuple] = queue.Queue()
        self._queue_rows: list[dict[str, object]] = []
        self._running_jobs: set[int] = set()
        self._queue_filter = "All"
        self._queue_filter_buttons: dict[str, tk.Button] = {}
        self._mutable_bindings: list[WidgetStateBinding] = []
        self._controls_locked = False
        self._run_started_at: float | None = None
        self._last_elapsed_seconds = 0.0
        self._current_phase = "idle"
        self._last_report_path = ""
        self._last_pack_paths: tuple[Path, Path] | None = None
        self._last_output_dir = ""
        self._last_completion_summary = ""
        self._last_issue_lines: list[str] = []
        self._completion_win: tk.Toplevel | None = None
        self._path_recent_menus: dict[str, tuple[ttk.Menubutton, tk.Menu, tk.StringVar]] = {}
        from windows_locks import is_elevated
        self._is_elevated = is_elevated()
        self._has_tkdnd = self._init_optional_tkdnd()
        self._apply_window_icon()
        self._build_ui()
        self._apply_style()
        self.bind("<F1>", lambda _event: self._open_help())
        self.after(50, self._drain_ui_queue)

    def _init_optional_tkdnd(self) -> bool:
        try:
            from tkinterdnd2 import TkinterDnD
            TkinterDnD.require(self)
            return True
        except (ImportError, RuntimeError, tk.TclError, AttributeError):
            return False

    def _apply_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=theme.BG)
        style.configure("Card.TFrame", background=theme.BG2, relief="flat")
        style.configure("TNotebook", background=theme.BG, bordercolor=theme.BORDER, borderwidth=1)
        style.configure("TNotebook.Tab", background=theme.BG3, foreground=theme.FG,
                        padding=(14, 9), font=FONT_MAIN)
        style.map("TNotebook.Tab", background=[("selected", theme.BG2), ("active", theme.BG3)],
                  foreground=[("selected", theme.ACCENT), ("active", theme.WHITE)])
        style.configure("TLabelframe", background=theme.BG2, bordercolor=theme.BORDER,
                        lightcolor=theme.BORDER, darkcolor=theme.BORDER)
        style.configure("TLabelframe.Label", background=theme.BG2, foreground=theme.FG2, font=FONT_MAIN)
        style.configure("Metric.TLabel", background=theme.BG2, foreground=theme.WHITE)

        style.configure("TLabel", background=theme.BG, foreground=theme.FG, font=FONT_MAIN)
        # Uniform controls in all ttk workspaces and modal tools.
        style.configure("TButton", background=theme.BG3, foreground=theme.WHITE,
                        bordercolor=theme.BORDER, lightcolor=theme.BG3, darkcolor=theme.BG3,
                        padding=(10, 7), font=(design.FACE, 10, "bold"))
        style.map("TButton", background=[("disabled", theme.BG2), ("active", theme.BG2)],
                  foreground=[("disabled", theme.FG2), ("active", theme.ACCENT)],
                  bordercolor=[("focus", theme.ACCENT)])
        for name in ("TEntry", "TCombobox", "TSpinbox"):
            style.configure(name, fieldbackground=theme.BG2, background=theme.BG3,
                            foreground=theme.WHITE, bordercolor=theme.BORDER,
                            arrowcolor=theme.FG, insertcolor=theme.WHITE,
                            lightcolor=theme.BG2, darkcolor=theme.BG2, padding=4)
            style.map(name, fieldbackground=[("disabled", theme.BG3), ("readonly", theme.BG2)],
                      foreground=[("disabled", theme.FG2), ("readonly", theme.WHITE)],
                      bordercolor=[("focus", theme.ACCENT)])
        style.configure("Treeview", background=theme.BG2, fieldbackground=theme.BG2,
                        foreground=theme.FG, bordercolor=theme.BORDER, rowheight=32, font=(design.FACE, 11))
        style.map("Treeview", background=[("selected", theme.ACCENT)],
                  foreground=[("selected", theme.BG)])
        style.configure("Treeview.Heading", background=theme.BG3, foreground=theme.FG,
                        bordercolor=theme.BORDER, lightcolor=theme.BG3, darkcolor=theme.BG3,
                        padding=(6, 5), font=FONT_HEAD)
        style.map("Treeview.Heading", background=[("active", theme.BG2)])
        for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(name, background=theme.BG3, troughcolor=theme.BG2,
                            arrowcolor=theme.FG2, bordercolor=theme.BORDER,
                            lightcolor=theme.BG3, darkcolor=theme.BG3)
            style.map(name, background=[("active", theme.BG2)])
        style.configure("TCheckbutton", background=theme.BG, foreground=theme.FG)
        style.configure("TRadiobutton", background=theme.BG, foreground=theme.FG)
        self.option_add("*Text.background", theme.BG2)
        self.option_add("*Text.foreground", theme.FG)
        self.option_add("*Text.insertBackground", theme.WHITE)
        self.option_add("*Text.selectBackground", theme.ACCENT)
        self.option_add("*Text.selectForeground", theme.BG)
        self.option_add("*TCombobox*Listbox.background", theme.BG2)
        self.option_add("*TCombobox*Listbox.foreground", theme.FG)
        self.option_add("*TCombobox*Listbox.selectBackground", theme.ACCENT)
        self.option_add("*TCombobox*Listbox.selectForeground", theme.BG)
        style.configure("Horizontal.TProgressbar", troughcolor=theme.BG3, background=theme.ACCENT, lightcolor=theme.ACCENT, darkcolor=theme.ACCENT, bordercolor=theme.BORDER)
        style.configure("Green.Horizontal.TProgressbar", troughcolor=theme.BG3, background=theme.GREEN, lightcolor=theme.GREEN, darkcolor=theme.GREEN, bordercolor=theme.BORDER)
        style.configure("Yellow.Horizontal.TProgressbar", troughcolor=theme.BG3, background=theme.YELLOW, lightcolor=theme.YELLOW, darkcolor=theme.YELLOW, bordercolor=theme.BORDER)
        style.configure("Red.Horizontal.TProgressbar", troughcolor=theme.BG3, background=theme.RED, lightcolor=theme.RED, darkcolor=theme.RED, bordercolor=theme.BORDER)

        design.styles(self)

    def _build_ui(self):
        title_frame = tk.Frame(self, bg=theme.BG2, height=60)
        title_frame.pack(fill="x", side="top")
        title_frame.pack_propagate(False)
        has_banner = self._build_title_brand(title_frame)
        if not has_banner:
            tk.Label(title_frame, text=APP_NAME, font=FONT_TITLE, fg=theme.WHITE, bg=theme.BG2).pack(side="left", pady=10, padx=(0, 2))
        tk.Label(title_frame, text=f"v{APP_VERSION}  .  {APP_AUTHOR}", font=FONT_MAIN, fg=theme.FG2, bg=theme.BG2).pack(side="left", padx=10, pady=10)
        self._theme_btn = tk.Button(
            title_frame, text="\u263e", font=(design.FACE, 14), fg=theme.FG2, bg=theme.BG2,
            relief="flat", bd=0, activebackground=theme.BG3, activeforeground=theme.WHITE,
            cursor="hand2", command=self._toggle_theme,
        )
        self._theme_btn.pack(side="right", padx=8, pady=10)
        tk.Label(title_frame, text="DFIR Auto-Archiver", font=(design.FACE, 10), fg=theme.PURPLE, bg=theme.BG2).pack(side="right", padx=18, pady=10)

        footer = tk.Frame(self, bg=theme.BG, bd=0, highlightthickness=1, highlightbackground=theme.BORDER)
        footer.pack(side="bottom", fill="x", padx=16, pady=(0, 12))
        self._build_controls(footer)

        self._paned = ttk.PanedWindow(self, orient=tk.HORIZONTAL)
        self._paned.pack(fill="both", expand=True, padx=16, pady=(12, 4))
        left_container = ttk.Frame(self._paned)
        self._paned.add(left_container, weight=1)
        scroll_frame = ScrollableFrame(left_container, bg=theme.BG)
        scroll_frame.pack(fill="both", expand=True)
        left = scroll_frame.scroll_window
        right = ttk.Frame(self._paned)
        self._paned.add(right, weight=2)
        self._left_root = left

        tk.Label(left, text="Basic Workflow", font=(design.FACE, 10, "bold"), fg=theme.WHITE, bg=theme.BG).pack(anchor="w", pady=(2, 6))
        self._build_paths_panel(left)
        self._build_archive_panel(left)
        self._build_hash_panel(left)

        tk.Label(left, text="Advanced Options", font=(design.FACE, 10, "bold"), fg=theme.WHITE, bg=theme.BG).pack(anchor="w", pady=(6, 6))
        self._build_advanced_options_panel(left)
        self._build_case_panel(left)
        self._build_queue_panel(right)
        self._build_log_panel(right)
        self._apply_mode_state()

    def _build_title_brand(self, parent) -> bool:
        banner = self._load_title_banner()
        if banner is None:
            self._build_title_icon(parent)
            return False
        tk.Label(parent, image=banner, bg=theme.BG2, bd=0, highlightthickness=0).pack(side="left", padx=(16, 8), pady=10)
        return True

    def _load_title_banner(self) -> tk.PhotoImage | None:
        banner_path = resolve_first_existing_gui_asset(TITLE_BANNER_CANDIDATES)
        if banner_path is None:
            return None
        try:
            banner_image = tk.PhotoImage(file=str(banner_path))
        except tk.TclError:
            return None
        max_width = 260
        max_height = 38
        scale_x = max(1, (banner_image.width() + max_width - 1) // max_width)
        scale_y = max(1, (banner_image.height() + max_height - 1) // max_height)
        scale = max(scale_x, scale_y)
        if scale > 1:
            banner_image = banner_image.subsample(scale, scale)
        self._title_banner_image = banner_image
        return self._title_banner_image

    def _build_title_icon(self, parent):
        steel_fill = "#536070"
        steel_line = "#e6edf3"
        steel_accent = "#8aa8c7"
        icon = tk.Canvas(parent, width=38, height=32, bg=theme.BG2, highlightthickness=0, bd=0)
        icon.create_polygon(
            7,
            7,
            25,
            7,
            31,
            13,
            31,
            25,
            7,
            25,
            fill=steel_fill,
            outline=steel_line,
            width=2,
        )
        icon.create_oval(11, 11, 15, 15, fill=theme.BG2, outline=steel_line, width=1)
        icon.create_line(15, 18, 26, 18, fill=steel_line, width=2)
        icon.create_line(15, 21.5, 22, 21.5, fill=steel_accent, width=2)
        icon.pack(side="left", padx=(16, 10), pady=10)

    def _asset_path(self, filename: str) -> Path:
        return resolve_gui_asset_path(filename)

    def _apply_window_icon(self) -> None:
        png_path = self._asset_path("forensicpack_icon.png")
        ico_path = self._asset_path("forensicpack_icon.ico")
        if sys.platform.startswith("win") and ico_path.is_file():
            try:
                self.iconbitmap(default=str(ico_path))
            except tk.TclError:
                pass
        if png_path.is_file():
            try:
                self._window_icon_image = tk.PhotoImage(file=str(png_path))
                self.iconphoto(True, self._window_icon_image)
            except tk.TclError:
                self._window_icon_image = None

    def _register_mutable(self, widget, enabled_state="normal", disabled_state="disabled"):
        self._mutable_bindings.append(
            WidgetStateBinding(widget=widget, enabled_state=enabled_state, disabled_state=disabled_state)
        )

    def _set_mutable_controls_enabled(self, enabled: bool) -> None:
        self._controls_locked = not enabled
        apply_widget_bindings(self._mutable_bindings, enabled=enabled)
        for role, (button, _, _) in self._path_recent_menus.items():
            if enabled:
                self._refresh_recent_path_menu(role)
            else:
                button.configure(state="disabled")
        if enabled:
            self._apply_mode_state()
        else:
            self._mask_password()

    def _card(self, parent, title):
        outer = ttk.Frame(parent, style="Card.TFrame")
        outer.pack(fill="x", pady=(0, 10))
        heading = tk.Frame(outer, bg=theme.BG2)
        heading.pack(fill="x", padx=14, pady=(12, 9))
        tk.Label(heading, text=title, font=FONT_HEAD, fg=theme.WHITE, bg=theme.BG2).pack(side="left")
        inner = tk.Frame(outer, bg=theme.BG2)
        inner.pack(fill="x", padx=14, pady=(0, 12))
        return inner

    def _current_run_mode(self) -> str:
        if hasattr(self, "_run_mode_var"):
            return self._run_mode_var.get()
        return str(self._settings.get("run_mode", "pack"))

    def _choose_source_path(self) -> str:
        if self._current_run_mode() == "verify":
            selected_file = filedialog.askopenfilename(
                title="Select Archive File",
                filetypes=[
                    ("Supported archives", "*.zip *.7z *.001 *.tar.gz *.tar.bz2"),
                    ("All Files", "*.*"),
                ],
            )
            if selected_file:
                return selected_file
        selected_dir = filedialog.askdirectory(mustexist=False)
        return selected_dir or ""

    def _browse_btn(self, parent, var, role: str):
        def _pick():
            selected = self._choose_source_path() if role == "source" else filedialog.askdirectory(mustexist=False)
            if selected:
                var.set(selected)
        btn = ttk.Button(parent, text="Browse…", command=_pick, width=-1)
        btn.pack(side="right", padx=(6, 0))
        self._register_mutable(btn)
        return btn

    def _refresh_recent_path_menu(self, role: str) -> None:
        entry = self._path_recent_menus.get(role)
        if entry is None:
            return
        button, menu, var = entry
        menu.delete(0, "end")
        key = "recent_sources" if role == "source" else "recent_outputs"
        values = list(self._settings.get(key, []))
        if not values:
            menu.add_command(label="No recent paths yet", state="disabled")
            button.config(state="disabled")
            return
        for value in values:
            menu.add_command(label=value, command=lambda current=value: var.set(current))
        button.config(state="normal")

    def _recent_btn(self, parent, role: str, var: tk.StringVar):
        btn = ttk.Menubutton(parent, text="Recent", width=-1)
        menu = tk.Menu(btn, tearoff=False)
        btn.config(menu=menu)
        btn.pack(side="right", padx=(6, 0))
        self._path_recent_menus[role] = (btn, menu, var)
        self._refresh_recent_path_menu(role)
        return btn

    def _register_file_drop(self, widget, receiver) -> None:
        if not self._has_tkdnd or self._is_elevated:
            return
        try:
            from tkinterdnd2 import DND_FILES, COPY, REFUSE_DROP
            widget.drop_target_register(DND_FILES)

            def receive(event):
                if self._controls_locked or (self._thread is not None and self._thread.is_alive()):
                    return REFUSE_DROP
                try:
                    values = tuple(self.tk.splitlist(event.data))
                    if not values:
                        return REFUSE_DROP
                    receiver(values)
                    return COPY
                except (tk.TclError, ValueError):
                    return REFUSE_DROP

            widget.dnd_bind("<<Drop>>", receive)
        except (tk.TclError, AttributeError, ImportError):
            pass

    def _register_drop_target(self, widget, setter) -> None:
        self._register_file_drop(widget, lambda values: setter(str(values[0])) if len(values) == 1 else None)

    def _open_intake(self):
        from gui_components.intake_window import IntakeWindow

        if self._current_run_mode() != "pack" or self._dry_run_var.get():
            messagebox.showinfo("Evidence Intake", "Select Pack mode and disable Dry Run to use the packaging queue.")
            return
        if self._thread is not None and self._thread.is_alive():
            messagebox.showwarning("Session Running", "Finish the active session first.")
            return
        window = getattr(self, "_intake_window", None)
        if window is not None and window.winfo_exists():
            window.lift()
            return
        history = getattr(self, "_history_window", None)
        if history and history.winfo_exists() and history.worker and history.worker.is_alive():
            messagebox.showwarning("Task Running", "Finish the active Job History task first.")
            return
        metadata = {key: var.get() for key, var in self._meta_vars.items()} if self._use_metadata_var.get() else None
        self._intake_window = IntakeWindow(self, self._build_config(self._selected_hash_algorithms(), metadata, None))

    def _browse_state_db_btn(self, parent):
        def _pick():
            initial_output = self._dst_var.get().strip() if hasattr(self, "_dst_var") else ""
            initial_dir = initial_output or str(Path.home())
            initial_file = "forensicpack_state.db"
            current = self._state_db_var.get().strip() if hasattr(self, "_state_db_var") else ""
            if current:
                current_path = Path(current)
                initial_dir = str(current_path.parent)
                initial_file = current_path.name
            selected = filedialog.asksaveasfilename(
                title="Select State DB Path",
                initialdir=initial_dir,
                initialfile=initial_file,
                defaultextension=".db",
                filetypes=[("SQLite DB", "*.db *.sqlite *.sqlite3"), ("All Files", "*.*")],
            )
            if selected:
                self._state_db_var.set(selected)

        btn = ttk.Button(parent, text="Browse…", command=_pick, width=-1)
        btn.pack(side="right", padx=(6, 0))
        self._register_mutable(btn)
        if hasattr(self, "_verify_disabled_widgets"):
            self._verify_disabled_widgets.append((btn, "normal"))
        return btn

    def _clear_state_db_btn(self, parent):
        btn = ttk.Button(parent, text="Default", command=lambda: self._state_db_var.set(""), width=-1)
        btn.pack(side="right", padx=(6, 0))
        self._register_mutable(btn)
        if hasattr(self, "_verify_disabled_widgets"):
            self._verify_disabled_widgets.append((btn, "normal"))
        return btn

    def _open_help(self, title=None, selected=None):
        from gui_components.help_window import open_help

        return open_help(self, title, selected)

    def _field_help(self, parent, title, message=None, *, get_selected=None, controls=None):
        """F1 opens the focused field's topic. The menu also covers disabled fields."""
        from help_content import TOPICS

        def show(_event=None):
            if title in TOPICS:
                self._open_help(title, get_selected() if get_selected else None)
            else:
                messagebox.showinfo(title, message or "", parent=self)
            return "break"

        group = TOPICS[title][0] if title in TOPICS else "Other"
        if group not in self._field_sections:
            section = tk.Menu(self._field_menu, tearoff=False)
            self._field_sections[group] = section
            self._field_menu.add_cascade(label=group, menu=section)
        section = self._field_sections[group]
        section.add_command(label=title, command=show)
        for control in controls if controls is not None else parent.winfo_children():
            if not isinstance(control, (tk.Frame, tk.Label)):
                control.bind("<F1>", show)

    def _labeled_entry(self, parent, label, var, show=None):
        row = tk.Frame(parent, bg=theme.BG2)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=label, width=18, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        entry = tk.Entry(row, textvariable=var, show=show, disabledbackground=theme.BG3, disabledforeground=theme.FG, bg=theme.BG3, fg=theme.WHITE, insertbackground=theme.WHITE, relief="flat", font=FONT_MAIN, highlightthickness=1, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT)
        entry.pack(side="left", fill="x", expand=True)
        self._register_mutable(entry)
        return entry

    @staticmethod
    def _auto_scrollbar(scrollbar, content, *, horizontal=False):
        def update(first, last):
            scrollbar.set(first, last)
            if float(first) <= 0 and float(last) >= 1:
                if scrollbar.winfo_manager():
                    scrollbar.pack_forget()
            elif not scrollbar.winfo_manager():
                scrollbar.pack(before=content, side="bottom" if horizontal else "right",
                               fill="x" if horizontal else "y")
        return update

    def _build_paths_panel(self, parent):
        # Fill the left pane. Allow horizontal scrolling only when a narrow
        # sash or high DPI would otherwise put controls outside the viewport.
        canvas = parent.master
        if isinstance(canvas, tk.Canvas):
            canvas.configure(width=1)
            host = canvas.master
            item = canvas.find_all()[0]
            bar = ttk.Scrollbar(host, orient="horizontal", command=canvas.xview)
            canvas.configure(xscrollcommand=bar.set, yscrollcommand=self._auto_scrollbar(host.scrollbar, canvas))

            def fit(_event):
                available = canvas.winfo_width()
                needed = parent.winfo_reqwidth()
                if parent.winfo_width() != max(available, needed):
                    canvas.itemconfigure(item, width=max(available, needed))
                if needed > available and not bar.winfo_manager():
                    bar.pack(side="bottom", fill="x", before=canvas)
                elif needed <= available and bar.winfo_manager():
                    bar.pack_forget()
                    canvas.xview_moveto(0)

            canvas.bind("<Configure>", fit, add="+")
            parent.bind("<Configure>", fit, add="+")

        inner = self._card(parent, "Source & Destination")
        self._src_var = tk.StringVar(value=str(self._settings.get("source_dir", "")))
        self._dst_var = tk.StringVar(value=str(self._settings.get("output_dir", "")))
        self._path_labels: dict[str, tk.Label] = {}
        self._path_entries: dict[str, tk.Entry] = {}
        for role, label, var in [("source", "Source Folder", self._src_var), ("output", "Output Folder", self._dst_var)]:
            heading = tk.Frame(inner, bg=theme.BG2)
            heading.pack(fill="x")
            lbl = tk.Label(heading, text=label, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN)
            lbl.pack(side="left")
            self._path_labels[role] = lbl
            row = tk.Frame(inner, bg=theme.BG2)
            row.pack(fill="x", pady=(2, 8))
            self._recent_btn(row, role, var)
            self._browse_btn(row, var, role)
            entry = tk.Entry(row, textvariable=var, width=12, bg=theme.BG3, fg=theme.WHITE,
                             disabledbackground=theme.BG3, disabledforeground=theme.FG,
                             insertbackground=theme.WHITE, relief="flat", font=FONT_MAIN,
                             highlightthickness=1, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT)
            entry.pack(side="left", fill="x", expand=True, ipady=5)
            self._path_entries[role] = entry
            self._register_mutable(entry)
            self._register_drop_target(entry, var.set)
            self._field_help(row, label)

        self._delete_src_var = tk.BooleanVar(value=bool(self._settings.get("delete_source", False)))
        delete_row = tk.Frame(inner, bg=theme.BG2)
        delete_row.pack(fill="x", pady=(6, 0))
        self._delete_cb = tk.Checkbutton(delete_row, text="Delete source item after successful verification", variable=self._delete_src_var, bg=theme.BG2, fg=theme.RED, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=FONT_MAIN, cursor="hand2")
        self._delete_cb.pack(side="left")
        self._register_mutable(self._delete_cb)
        self._skip_existing_var = tk.BooleanVar(value=bool(self._settings.get("skip_existing", False)))
        skip_row = tk.Frame(inner, bg=theme.BG2)
        skip_row.pack(fill="x", pady=(4, 0))
        self._skip_existing_cb = tk.Checkbutton(skip_row, text="Skip archives that pass a structure check", highlightbackground=theme.BG2, variable=self._skip_existing_var, bg=theme.BG2, fg=theme.FG, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=FONT_MAIN, cursor="hand2")
        self._skip_existing_cb.pack(side="left")
        self._skip_existing_cb.configure(command=self._refresh_pack_fields)
        self._field_help(skip_row, "Skip Existing Archives", "When enabled, ForensicPack verifies an existing output archive first. If verification passes, that item is skipped instead of repacked.")
        self._register_mutable(self._skip_existing_cb)
        selector_row = tk.Frame(inner, bg=theme.BG2)
        selector_row.pack(fill="x", pady=(6, 0))
        self._select_items_btn = ttk.Button(selector_row, text="Select items…", command=self._open_item_selector)
        self._select_items_btn.pack(side="left")
        self._register_mutable(self._select_items_btn)
        self._clear_selection_btn = ttk.Button(selector_row, text="Use all", width=-1, style="Toolbar.TButton", command=self._clear_item_selection)
        self._register_mutable(self._clear_selection_btn)
        self._field_help(selector_row, "Scan & Select Items")
        self._selected_items_var = tk.StringVar()
        self._update_selected_items_label()
        selection = tk.Label(selector_row, textvariable=self._selected_items_var, fg=theme.FG2, bg=theme.BG2,
                             font=design.SMALL, wraplength=110, justify="right")
        selection.pack(side="right")
        selector_row.bind("<Configure>", lambda event: selection.configure(wraplength=max(
            95, event.width - self._select_items_btn.winfo_reqwidth() - self._clear_selection_btn.winfo_reqwidth()-18)))
        self._path_hint_lbl = tk.Label(inner, fg=theme.FG2, bg=theme.BG2, font=FONT_MAIN,
                                       wraplength=300, justify="left")

    def _clear_item_selection(self):
        self._selected_item_names = None
        self._update_selected_items_label()

    def _set_widget_state(self, widget, state: str) -> None:
        try:
            widget.configure(state=state)
        except Exception:
            try:
                widget.config(state=state)
            except Exception:
                pass

    def _apply_selected_preset(self) -> None:
        from help_content import preset_preview

        settings = self._collect_settings_payload()
        name = self._preset_var.get()
        if not messagebox.askokcancel("Preview Preset", preset_preview(settings, name), parent=self):
            return
        self._settings = apply_gui_preset(settings, name)
        self._apply_settings_to_controls(self._settings)
        self._status_var.set(f"Preset applied: {self._preset_var.get()}")

    def _apply_settings_to_controls(self, settings: dict[str, object]) -> None:
        if self._controls_locked:
            return
        self._run_mode_var.set(str(settings.get("run_mode", "pack")))
        self._fmt_var.set(str(settings.get("archive_fmt", ARCHIVE_FORMATS[0])))
        self._level_var.set(str(settings.get("compress_level_label", "Normal (5)")))
        self._split_enabled.set(bool(settings.get("split_enabled", False)))
        self._split_size_var.set(str(settings.get("split_size_str", "4")))
        self._delete_src_var.set(bool(settings.get("delete_source", False)))
        self._skip_existing_var.set(bool(settings.get("skip_existing", False)))
        self._resume_var.set(bool(settings.get("resume_enabled", False)))
        self._dry_run_var.set(bool(settings.get("dry_run", False)))
        self._fast_scan_var.set(str(settings.get("scan_mode", "deterministic")) == "fast")
        self._skip_archive_hash_var.set(str(settings.get("archive_hash_mode", "always")) == "skip")
        self._report_json_var.set(bool(settings.get("report_json", False)))
        self._embed_manifest_in_archive_var.set(bool(settings.get("embed_manifest_in_archive", True)))
        self._auto_threads_var.set(bool(settings.get("auto_threads", False)))
        self._threads_var.set(int(settings.get("threads", 4)))
        self._progress_interval_var.set(int(settings.get("progress_interval_ms", 200)))
        self._hash_threads_var.set(int(settings.get("hash_threads", 4)))
        self._state_db_var.set(str(settings.get("state_db_path", "")))
        self._verify_temp_var.set(str(settings.get("verify_temp_dir", "")))
        self._use_metadata_var.set(bool(settings.get("use_metadata", False)))
        for label, var in self._meta_vars.items():
            var.set(str(settings.get("metadata_" + label.lower().replace(" ", "_"), "")))
        selected_hashes = {str(value) for value in settings.get("hash_algorithms", ["SHA256"])}
        for alg, var in self._hash_vars.items():
            var.set(alg in selected_hashes)
        self._preset_var.set(str(settings.get("selected_preset", "Custom")))
        self._apply_mode_state()

    def _on_mode_changed(self, _event=None) -> None:
        if _event is not None:
            self._run_mode_var.set(self._mode_combo.get().lower())
        if self._preset_var.get() != "Custom":
            self._preset_var.set("Custom")
        self._apply_mode_state()

    def _apply_mode_state(self) -> None:
        if self._controls_locked:
            return
        mode = self._current_run_mode()
        is_verify = mode == "verify"
        self._path_labels["source"].config(text="Archive or folder" if is_verify else "Source folder")
        self._path_labels["output"].config(text="Report folder" if is_verify else "Output folder")
        hint = ""
        if self._is_elevated:
            hint = "Explorer drops are unavailable in administrator mode."
        elif self._has_tkdnd:
            hint = "Drop folders into the path fields."
        self._path_hint_lbl.config(text=hint)
        if hint:
            self._path_hint_lbl.pack(anchor="w", pady=(4, 0))
        else:
            self._path_hint_lbl.pack_forget()
        if is_verify:
            self._archive_hint_lbl.pack(anchor="w", pady=(4, 0))
        else:
            self._archive_hint_lbl.pack_forget()
        self._update_queue_placeholder()
        self._start_btn.config(text="Start Verification" if is_verify else "Start Processing")
        if hasattr(self, "_performance_panel"):
            self._performance_panel.set_available(not is_verify)
        pack_state = "disabled" if is_verify else "normal"
        readonly_state = "disabled" if is_verify else "readonly"
        for widget in (self._metadata_cb, self._select_items_btn, self._clear_selection_btn):
            self._set_widget_state(widget, pack_state)
        self._set_widget_state(self._format_cb, readonly_state)
        for widget, default_state in getattr(self, "_verify_disabled_widgets", []):
            self._set_widget_state(widget, "disabled" if is_verify else default_state)
        if is_verify:
            self._use_metadata_var.set(False)
        self._on_format_changed()
        self._on_metadata_toggle()

    def _reset_saved_settings(self):
        if self._controls_locked:
            messagebox.showinfo("Session Running", "Finish the active session before resetting settings.")
            return
        if not messagebox.askyesno("Reset Saved Settings", "Clear persisted GUI settings and blank Source/Output fields?"):
            return
        settings_file = settings_path()
        try:
            if settings_file.exists():
                settings_file.unlink()
        except OSError as exc:
            messagebox.showerror("Reset Failed", f"Could not remove settings file:\n{exc}")
            return
        self._settings = load_gui_settings(path=settings_file)
        self._pw_var.set("")
        self._mask_password()
        self._src_var.set("")
        self._dst_var.set("")
        self._selected_item_names = None
        self._update_selected_items_label()
        self._last_report_path = ""
        self._last_output_dir = ""
        self._apply_settings_to_controls(self._settings)
        self._refresh_recent_path_menu("source")
        self._refresh_recent_path_menu("output")
        self._status_var.set("Saved settings reset.")
        messagebox.showinfo("Settings Reset", f"Saved settings were reset.\n{settings_file}")

    def _update_selected_items_label(self):
        if self._selected_item_names is None:
            self._clear_selection_btn.pack_forget()
            self._selected_items_var.set("All top-level items")
            return
        self._clear_selection_btn.pack(side="left", after=self._select_items_btn, padx=(6, 0))
        count = len(self._selected_item_names)
        self._selected_items_var.set(f"{count:,} selected" if count else "No items selected")

    def _scan_source_items(self) -> list[Path]:
        source_text = self._src_var.get()
        if not source_text.strip():
            raise ValueError("Please select a source folder first.")
        source_dir = Path(source_text)
        if not source_dir.is_dir():
            raise ValueError(f"Source folder not found: {source_dir}")
        return sorted(source_dir.iterdir(), key=lambda item: natural_text_key(item.name))

    def _open_item_selector(self):
        try:
            items = self._scan_source_items()
        except (ValueError, OSError) as exc:
            messagebox.showerror("Source Required", failure_detail("Selection", exc, self._src_var.get()))
            return
        if not items:
            messagebox.showinfo("No Items", "No direct children were found in the source folder.")
            return

        selected_lookup = set(self._selected_item_names or [item.name for item in items])
        chosen: list[str] | None = None
        dialog = tk.Toplevel(self)
        dialog.title("Select Source Items")
        dialog.configure(bg=theme.BG2)
        dialog.transient(self)
        dialog.grab_set()
        dialog.geometry("540x420")
        dialog.minsize(460, 360)

        header = tk.Label(
            dialog,
            text="Select which direct children from the source folder should be processed.",
            fg=theme.FG,
            bg=theme.BG2,
            font=FONT_MAIN,
            wraplength=500,
            justify="left",
        )
        header.pack(anchor="w", padx=14, pady=(12, 8))

        sort_row = tk.Frame(dialog, bg=theme.BG2)
        sort_row.pack(fill="x", padx=14, pady=(0, 8))
        tk.Label(sort_row, text="Sort:", fg=theme.FG2, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        sort_var = tk.StringVar(value="Name (A-Z)")
        sort_cb = ttk.Combobox(
            sort_row,
            textvariable=sort_var,
            values=["Name (A-Z)", "Name (Z-A)", "Folders First (A-Z)", "Folders First (Z-A)"],
            state="readonly",
            width=20,
        )
        sort_cb.pack(side="left", padx=(6, 0))

        list_frame = tk.Frame(dialog, bg=theme.BG2)
        list_frame.pack(fill="both", expand=True, padx=14, pady=(0, 8))
        canvas = tk.Canvas(list_frame, bg=theme.BG2, highlightthickness=0)
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        items_frame = tk.Frame(canvas, bg=theme.BG2)
        canvas_window = canvas.create_window((0, 0), window=items_frame, anchor="nw")
        items_frame.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(canvas_window, width=e.width))

        check_vars = {item.name: tk.BooleanVar(value=item.name in selected_lookup) for item in items}
        count_var = tk.StringVar()

        def _refresh_count():
            selected_count = sum(1 for var in check_vars.values() if var.get())
            count_var.set(f"Selected: {selected_count} / {len(items)}")

        def _natural_name_key(item: Path) -> tuple[object, ...]:
            parts = re.split(r"(\d+)", item.name.lower())
            return tuple(int(part) if part.isdigit() else part for part in parts)

        def _sorted_items() -> list[Path]:
            mode = sort_var.get()
            if mode == "Name (Z-A)":
                return sorted(items, key=_natural_name_key, reverse=True)
            if mode == "Folders First (A-Z)":
                return sorted(items, key=lambda item: (not item.is_dir(), _natural_name_key(item)))
            if mode == "Folders First (Z-A)":
                by_name = sorted(items, key=_natural_name_key, reverse=True)
                return sorted(by_name, key=lambda item: not item.is_dir())
            return sorted(items, key=_natural_name_key)

        def _render_items():
            for widget in items_frame.winfo_children():
                widget.destroy()
            for item in _sorted_items():
                row = tk.Frame(items_frame, bg=theme.BG2)
                row.pack(fill="x", pady=1)
                prefix = "[DIR]" if item.is_dir() else "[FILE]"
                cb = tk.Checkbutton(
                    row,
                    text=f"{prefix} {item.name}",
                    variable=check_vars[item.name],
                    command=_refresh_count,
                    bg=theme.BG2,
                    fg=theme.WHITE,
                    activebackground=theme.BG2,
                    activeforeground=theme.WHITE,
                    selectcolor=theme.BG3,
                    font=FONT_MAIN,
                    anchor="w",
                    relief="flat",
                    padx=6,
                    cursor="hand2",
                )
                cb.pack(fill="x")
            _refresh_count()

        def _on_selector_wheel(event):
            if getattr(event, "num", None) == 4:
                delta = -1
            elif getattr(event, "num", None) == 5:
                delta = 1
            else:
                delta = int(-1 * (event.delta / 120)) if event.delta else 0
            if delta:
                canvas.yview_scroll(delta, "units")
                return "break"
            return None

        for widget in (canvas, items_frame):
            widget.bind("<MouseWheel>", _on_selector_wheel)
            widget.bind("<Button-4>", _on_selector_wheel)
            widget.bind("<Button-5>", _on_selector_wheel)

        sort_cb.bind("<<ComboboxSelected>>", lambda _e: _render_items())
        _render_items()
        tk.Label(dialog, textvariable=count_var, fg=theme.FG2, bg=theme.BG2, font=(design.FACE, 10)).pack(anchor="w", padx=14, pady=(0, 8))

        controls = tk.Frame(dialog, bg=theme.BG2)
        controls.pack(fill="x", padx=14, pady=(0, 12))

        def _select_all():
            for var in check_vars.values():
                var.set(True)
            _refresh_count()

        def _clear_all():
            for var in check_vars.values():
                var.set(False)
            _refresh_count()

        def _apply():
            nonlocal chosen
            selected_names = [item.name for item in items if check_vars[item.name].get()]
            if not selected_names:
                messagebox.showwarning("No Items Selected", "Select at least one item or click Use All.")
                return
            chosen = selected_names
            dialog.destroy()

        tk.Button(controls, text="Select All", command=_select_all, bg=theme.BG3, fg=theme.FG, relief="flat", cursor="hand2", padx=10).pack(side="left")
        tk.Button(controls, text="Clear", command=_clear_all, bg=theme.BG3, fg=theme.FG, relief="flat", cursor="hand2", padx=10).pack(side="left", padx=(6, 0))
        tk.Button(controls, text="Cancel", command=dialog.destroy, bg=theme.BG3, fg=theme.FG, relief="flat", cursor="hand2", padx=12).pack(side="right")
        tk.Button(controls, text="Apply Selection", command=_apply, bg=theme.ACCENT, fg=theme.BG, relief="flat", cursor="hand2", padx=12).pack(side="right", padx=(0, 8))

        self.wait_window(dialog)
        if chosen is not None:
            self._selected_item_names = chosen
            self._update_selected_items_label()

    def _resolved_selected_items(self, source_dir: Path) -> list[str] | None:
        if self._selected_item_names is None:
            return None
        names = {item.name for item in source_dir.iterdir()}
        requested = list(self._selected_item_names)
        missing = [name for name in requested if name not in names]
        if missing:
            raise ValueError(f"{len(missing)} selected name(s) missing or changed. Review the selection.\n"
                             + "\n".join(repr(name) for name in missing[:8]))
        if len(requested) != len(set(requested)):
            raise ValueError("Duplicate selection. Review the source items.")
        return requested

    def _build_case_panel(self, parent):
        inner = self._card(parent, "Case Metadata (Optional)")
        self._use_metadata_var = tk.BooleanVar(value=bool(self._settings.get("use_metadata", False)))
        self._metadata_cb = tk.Checkbutton(inner, text="Include in manifest and reports", highlightbackground=theme.BG2, variable=self._use_metadata_var, command=self._on_metadata_toggle, bg=theme.BG2, fg=theme.FG, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=FONT_MAIN, cursor="hand2")
        self._metadata_cb.pack(anchor="w")
        self._register_mutable(self._metadata_cb)
        self._meta_fields_frame = tk.Frame(inner, bg=theme.BG2)
        self._meta_vars = {
            "Examiner": tk.StringVar(value=str(self._settings.get("metadata_examiner", ""))),
            "Case ID": tk.StringVar(value=str(self._settings.get("metadata_case_id", ""))),
            "Evidence ID": tk.StringVar(value=str(self._settings.get("metadata_evidence_id", ""))),
            "Notes": tk.StringVar(value=str(self._settings.get("metadata_notes", ""))),
        }
        entries = [self._labeled_entry(self._meta_fields_frame, label, var) for label, var in self._meta_vars.items()]
        self._field_help(inner, "Case Metadata", controls=[self._metadata_cb, *entries])
        self._on_metadata_toggle()

    def _on_metadata_toggle(self):
        enabled = not self._controls_locked and self._current_run_mode() == "pack" and self._use_metadata_var.get()
        state = "normal" if enabled else "disabled"
        if self._use_metadata_var.get():
            self._meta_fields_frame.pack(fill="x", pady=(6, 0))
        else:
            self._meta_fields_frame.pack_forget()
        for child in self._meta_fields_frame.winfo_children():
            for widget in child.winfo_children():
                if isinstance(widget, (tk.Entry, tk.Label)):
                    try:
                        widget.config(state=state)
                    except tk.TclError:
                        pass

    def _build_archive_panel(self, parent):
        inner = self._card(parent, "Basic Archive Setup")
        def selector(label, setting, default, choices, topic, callback=None, apply=None):
            row = tk.Frame(inner, bg=theme.BG2)
            row.pack(fill="x", pady=4)
            tk.Label(row, text=label, width=12, anchor="w", fg=theme.FG, bg=theme.BG2,
                     font=FONT_MAIN).pack(side="left")
            var = tk.StringVar(value=str(self._settings.get(setting, default)))
            combo = ttk.Combobox(row, textvariable=var, values=choices, state="readonly", width=10, font=FONT_MAIN)
            if callback:
                combo.bind("<<ComboboxSelected>>", callback)
            self._register_mutable(combo, enabled_state="readonly")
            combo.pack(side="left", fill="x", expand=True)
            if apply:
                button = ttk.Button(row, text="Apply", width=5, command=apply)
                button.pack(side="left", padx=(6, 0))
                self._register_mutable(button)
            self._field_help(row, topic, get_selected=var.get)
            return var, combo

        self._run_mode_var, self._mode_combo = selector("Mode", "run_mode", "pack", ["Pack", "Verify"], "Mode",
                                                        self._on_mode_changed)
        # Persist the engine's mode name independently of the label in the form.
        self._mode_combo.configure(textvariable="")
        self._run_mode_var.trace_add("write", lambda *_: self._mode_combo.set(self._run_mode_var.get().capitalize()))
        self._mode_combo.set(self._run_mode_var.get().capitalize())
        self._preset_var, _ = selector("Preset", "selected_preset", "Custom", available_preset_names(),
                                      "Preset", apply=self._apply_selected_preset)
        self._fmt_var, self._format_cb = selector("Format", "archive_fmt", ARCHIVE_FORMATS[0], ARCHIVE_FORMATS,
                                                  "Archive Format", self._on_format_changed)
        self._level_var, self._level_cb = selector("Compression", "compress_level_label", "Normal (5)",
                                                  list(COMPRESSION_LEVELS), "Compression")
        self._archive_hint_lbl = tk.Label(inner, text="Format detected automatically.", fg=theme.FG2, bg=theme.BG2, font=design.SMALL,
                                          wraplength=300, justify="left")
        self._archive_hint_lbl.pack(anchor="w", pady=(4, 0))

    def _build_advanced_options_panel(self, parent):
        inner = self._card(parent, "Advanced Runtime Policies")
        self._verify_disabled_widgets: list[tuple[object, str]] = []
        split_row = tk.Frame(inner, bg=theme.BG2)
        split_row.pack(fill="x", pady=3)
        self._split_enabled = tk.BooleanVar(value=bool(self._settings.get("split_enabled", False)))
        self._split_cb = tk.Checkbutton(split_row, highlightbackground=theme.BG2, text="Split 7z archives", variable=self._split_enabled, command=self._on_split_toggle, bg=theme.BG2, fg=theme.FG, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=FONT_MAIN, cursor="hand2")
        self._split_cb.pack(side="left")
        self._register_mutable(self._split_cb)
        self._split_size_var = tk.StringVar(value=str(self._settings.get("split_size_str", "4")))
        self._split_entry = tk.Entry(split_row, textvariable=self._split_size_var, bg=theme.BG3, fg=theme.WHITE, insertbackground=theme.WHITE, relief="flat", font=FONT_MAIN, width=6, highlightthickness=1, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT, state="disabled", disabledbackground=theme.BG3, disabledforeground=theme.FG2)
        self._split_entry.pack(side="left", padx=(6, 0))
        self._register_mutable(self._split_entry)
        tk.Label(split_row, text="GB", fg=theme.FG2, bg=theme.BG2, font=FONT_MAIN).pack(side="left", padx=4)
        self._field_help(split_row, "Split Archive Policy", "Automatically segments large evidence collections into fixed-size volumes (e.g., 4GB for FAT32 compatibility or DVD storage).")

        row3 = tk.Frame(inner, bg=theme.BG2)
        row3.pack(fill="x", pady=3)
        tk.Label(row3, text="Concurrent jobs", width=18, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        self._threads_var = tk.IntVar(value=int(self._settings.get("threads", 4)))
        self._threads_spin = tk.Spinbox(row3, from_=1, to=16, textvariable=self._threads_var, bg=theme.BG3, fg=theme.WHITE, width=5, disabledbackground=theme.BG3, disabledforeground=theme.FG, relief="flat", font=FONT_MAIN, buttonbackground=theme.BG3)
        self._threads_spin.pack(side="left")
        self._register_mutable(self._threads_spin)
        self._verify_disabled_widgets.append((self._threads_spin, "normal"))
        self._auto_threads_var = tk.BooleanVar(value=bool(self._settings.get("auto_threads", False)))
        self._auto_threads_cb = tk.Checkbutton(row3, highlightbackground=theme.BG2, text="Auto", variable=self._auto_threads_var, bg=theme.BG2, fg=theme.FG2, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=(design.FACE, 10), cursor="hand2")
        self._auto_threads_cb.pack(side="left", padx=(8, 0))
        self._register_mutable(self._auto_threads_cb)
        self._verify_disabled_widgets.append((self._auto_threads_cb, "normal"))
        self._field_help(row3, "Concurrency Policy", "Auto can reduce concurrency based on storage layout. The job limit still applies.")

        hash_threads_row = tk.Frame(inner, bg=theme.BG2)
        hash_threads_row.pack(fill="x", pady=3)
        tk.Label(hash_threads_row, text="Hash threads", width=18, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        self._hash_threads_var = tk.IntVar(value=int(self._settings.get("hash_threads", 4)))
        self._hash_threads_spin = tk.Spinbox(hash_threads_row, from_=1, to=32, textvariable=self._hash_threads_var, bg=theme.BG3, fg=theme.WHITE, width=5, disabledbackground=theme.BG3, disabledforeground=theme.FG, relief="flat", font=FONT_MAIN, buttonbackground=theme.BG3)
        self._hash_threads_spin.pack(side="left")
        self._register_mutable(self._hash_threads_spin)
        tk.Label(hash_threads_row, text="per job", fg=theme.FG2, bg=theme.BG2, font=(design.FACE, 10)).pack(side="left", padx=(8, 0))
        self._field_help(hash_threads_row, "Hashing Parallelism", "Controls internal parallelism of the manifest engine. Allows the tool to read and hash multiple files in parallel before writing the manifest.")

        pw_row = tk.Frame(inner, bg=theme.BG2)
        pw_row.pack(fill="x", pady=3)
        tk.Label(pw_row, text="7z password", width=18, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        self._pw_var = tk.StringVar()
        self._pw_entry = tk.Entry(pw_row, textvariable=self._pw_var, show="*", disabledbackground=theme.BG3, disabledforeground=theme.FG, width=10, bg=theme.BG3, fg=theme.WHITE, insertbackground=theme.WHITE, relief="flat", font=FONT_MAIN, highlightthickness=1, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT)
        self._pw_entry.pack(side="left", fill="x", expand=True)
        self._register_mutable(self._pw_entry)
        self._show_pw = tk.BooleanVar(value=False)
        self._show_pw_cb = tk.Checkbutton(pw_row, highlightbackground=theme.BG2, text="Show", variable=self._show_pw, command=lambda: self._pw_entry.config(show="" if self._show_pw.get() else "*"), bg=theme.BG2, fg=theme.FG2, activebackground=theme.BG2, selectcolor=theme.BG3, font=(design.FACE, 10), cursor="hand2")
        self._show_pw_cb.pack(side="left", padx=6)
        self._register_mutable(self._show_pw_cb)
        self._field_help(pw_row, "Password")

        flags_row = tk.Frame(inner, bg=theme.BG2)
        flags_row.pack(fill="x", pady=(6, 3))
        self._resume_var = tk.BooleanVar(value=bool(self._settings.get("resume_enabled", False)))
        self._dry_run_var = tk.BooleanVar(value=bool(self._settings.get("dry_run", False)))
        self._fast_scan_var = tk.BooleanVar(value=str(self._settings.get("scan_mode", "deterministic")) == "fast")
        self._skip_archive_hash_var = tk.BooleanVar(value=str(self._settings.get("archive_hash_mode", "always")) == "skip")
        self._report_json_var = tk.BooleanVar(value=bool(self._settings.get("report_json", False)))
        self._embed_manifest_in_archive_var = tk.BooleanVar(value=bool(self._settings.get("embed_manifest_in_archive", True)))
        for text, var in [
            ("Resume", self._resume_var),
            ("Dry Run", self._dry_run_var),
            ("Fast Scan", self._fast_scan_var),
            ("Skip Archive Hash", self._skip_archive_hash_var),
            ("JSON Report", self._report_json_var),
            ("Embed Manifest", self._embed_manifest_in_archive_var),
        ]:
            flag_row = tk.Frame(flags_row, bg=theme.BG2)
            flag_row.pack(fill="x", anchor="w")
            cb = tk.Checkbutton(flag_row, highlightbackground=theme.BG2, text=text, variable=var, bg=theme.BG2, fg=theme.FG, activebackground=theme.BG2, activeforeground=theme.WHITE, selectcolor=theme.BG3, font=FONT_MAIN, cursor="hand2")
            cb.pack(side="left", padx=(0, 8))
            if text == "Skip Archive Hash":
                self._skip_archive_hash_cb = cb
            elif text == "Embed Manifest":
                self._embed_manifest_cb = cb
            if text in {"Resume", "Dry Run", "Skip Archive Hash"}:
                cb.configure(command=self._refresh_pack_fields)
            self._register_mutable(cb)
            if text in {"Resume", "Dry Run", "Fast Scan"}:
                self._verify_disabled_widgets.append((cb, "normal"))
            
            help_topics = {
                "Resume": "Session Resume",
                "Dry Run": "Simulation Mode",
                "Fast Scan": "Optimized Scanning",
                "Skip Archive Hash": "Phase Skipping",
                "JSON Report": "JSON Output",
                "Embed Manifest": "Manifest In Archive",
            }
            self._field_help(flag_row, help_topics[text])

        adv_row = tk.Frame(inner, bg=theme.BG2)
        adv_row.pack(fill="x", pady=3)
        tk.Label(adv_row, text="Update every (ms)", width=18, anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="left")
        self._progress_interval_var = tk.IntVar(value=int(self._settings.get("progress_interval_ms", 200)))
        self._progress_interval_spin = tk.Spinbox(adv_row, from_=0, to=5000, textvariable=self._progress_interval_var, bg=theme.BG3, fg=theme.WHITE, width=7, disabledbackground=theme.BG3, disabledforeground=theme.FG, relief="flat", font=FONT_MAIN, buttonbackground=theme.BG3)
        self._progress_interval_spin.pack(side="left")
        self._register_mutable(self._progress_interval_spin)
        self._verify_disabled_widgets.append((self._progress_interval_spin, "normal"))
        self._field_help(adv_row, "Progress Interval", "Throttles progress event updates to reduce UI overhead. Lower values update more frequently, higher values reduce noise.")

        temp_row = tk.Frame(inner, bg=theme.BG2)
        temp_row.pack(fill="x", pady=3)
        tk.Label(temp_row, text="Temporary verification folder", anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="top", anchor="w", pady=(6, 2))
        self._verify_temp_var = tk.StringVar(value=str(self._settings.get("verify_temp_dir", "")))
        self._verify_temp_entry = tk.Entry(temp_row, textvariable=self._verify_temp_var, width=10, bg=theme.BG3, fg=theme.WHITE,
                                         disabledbackground=theme.BG3, disabledforeground=theme.FG, relief="flat", highlightthickness=1,
                                         highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT,
                                         insertbackground=theme.WHITE, font=FONT_MAIN)
        self._verify_temp_entry.pack(side="left", fill="x", expand=True)
        self._register_mutable(self._verify_temp_entry)
        def pick_temp():
            selected = filedialog.askdirectory(title="Temporary drive/folder for 7z verification", mustexist=True)
            if selected:
                self._verify_temp_var.set(selected)
        browse = ttk.Button(temp_row, text="Browse…", command=pick_temp, width=-1)
        browse.pack(side="right", padx=(6, 0))
        self._register_mutable(browse)
        reset = ttk.Button(temp_row, text="System", width=-1, command=lambda: self._verify_temp_var.set(""))
        reset.pack(side="right", padx=(6, 0))
        self._register_mutable(reset)
        self._verify_temp_controls = (self._verify_temp_entry, browse, reset)
        self._field_help(temp_row, "Verification temporary storage", "7z readback extracts into this folder. Leave blank for the system temporary folder. Space is checked and extraction can be cancelled.")

        db_row = tk.Frame(inner, bg=theme.BG2)
        db_row.pack(fill="x", pady=3)
        tk.Label(db_row, text="Resume database", anchor="w", fg=theme.FG, bg=theme.BG2, font=FONT_MAIN).pack(side="top", anchor="w", pady=(6, 2))
        self._state_db_var = tk.StringVar(value=str(self._settings.get("state_db_path", "")))
        self._state_db_entry = tk.Entry(db_row, textvariable=self._state_db_var, width=10, disabledbackground=theme.BG3, disabledforeground=theme.FG, bg=theme.BG3, fg=theme.WHITE, insertbackground=theme.WHITE, relief="flat", font=FONT_MAIN, highlightthickness=1, highlightbackground=theme.BORDER, highlightcolor=theme.ACCENT)
        self._state_db_entry.pack(side="left", fill="x", expand=True)
        self._register_mutable(self._state_db_entry)
        self._verify_disabled_widgets.append((self._state_db_entry, "normal"))
        self._browse_state_db_btn(db_row)
        self._clear_state_db_btn(db_row)
        self._field_help(db_row, "State Database Path", "Leave blank to use the resume database in app data.")

    def _mask_password(self):
        self._show_pw.set(False)
        self._pw_entry.configure(show="*")

    def _pack_fields(self, algorithms: list[str]) -> _PackFields:
        """Share availability rules between the widgets and the submitted job."""
        pack = self._current_run_mode() == "pack"
        writing = pack and not self._dry_run_var.get()
        skip_existing = pack and not self._resume_var.get()
        # Existing archives can be checked before a dry run, including encrypted volumes.
        checking_existing = skip_existing and self._skip_existing_var.get()
        seven_zip = (writing or checking_existing) and self._fmt_var.get() == "7z"
        hashing = pack and bool(algorithms)
        return _PackFields(
            writing=writing,
            skip_existing=skip_existing,
            seven_zip=seven_zip,
            split_size=seven_zip and self._split_enabled.get(),
            hashing=hashing,
            verification_temp=writing and seven_zip and hashing,
            source_deletion=writing and hashing and not self._skip_archive_hash_var.get(),
        )

    def _refresh_pack_fields(self) -> None:
        if self._controls_locked:
            return
        fields = self._pack_fields(self._selected_hash_algorithms())
        self._update_hash_note()
        if not fields.source_deletion:
            self._delete_src_var.set(False)
        if not fields.seven_zip:
            self._mask_password()
            if self._current_run_mode() != "pack" or self._fmt_var.get() != "7z":
                self._pw_var.set("")
                self._split_enabled.set(False)
        self._level_cb.configure(state="readonly" if fields.writing else "disabled")
        for enabled, widgets in (
            (fields.writing, (self._intake_btn, self._embed_manifest_cb)),
            (fields.skip_existing, (self._skip_existing_cb,)),
            (fields.seven_zip, (self._split_cb, self._pw_entry, self._show_pw_cb)),
            (fields.split_size, (self._split_entry,)),
            (fields.hashing, (self._hash_threads_spin,)),
            (fields.writing and fields.hashing, (self._skip_archive_hash_cb,)),
            (fields.verification_temp, self._verify_temp_controls),
            (fields.source_deletion, (self._delete_cb,)),
        ):
            for widget in widgets:
                widget.configure(state="normal" if enabled else "disabled")

    def _on_split_toggle(self):
        self._refresh_pack_fields()

    def _on_format_changed(self, _event=None):
        from utils import SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL

        is_zip = self._fmt_var.get() == "ZIP"
        if hasattr(self, "_level_cb"):
            self._level_cb.config(values=[
                label for label in COMPRESSION_LEVELS if is_zip or label not in (SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL)
            ])
        if not is_zip and self._level_var.get() in (SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL):
            self._level_var.set("Normal (5)")
        self._refresh_archive_hash_option_state()

    def _build_hash_panel(self, parent):
        inner = self._card(parent, "Hash Algorithms")
        self._hash_vars = {}
        selected_hashes = {str(value) for value in self._settings.get("hash_algorithms", ["SHA256"])}
        row = tk.Frame(inner, bg=theme.BG2)
        row.pack(fill="x")
        for index, alg in enumerate(HASH_NAMES):
            if index and index % 2 == 0:
                row = tk.Frame(inner, bg=theme.BG2)
                row.pack(fill="x")
            var = tk.BooleanVar(value=(alg in selected_hashes))
            self._hash_vars[alg] = var
            cb = tk.Checkbutton(
                row,
                text={"SHA1": "SHA-1", "SHA256": "SHA-256", "SHA512": "SHA-512"}.get(alg, alg),
                highlightbackground=theme.BG2,
                variable=var,
                command=self._on_hash_selection_changed,
                bg=theme.BG2,
                fg=theme.FG,
                activebackground=theme.BG2,
                activeforeground=theme.WHITE,
                selectcolor=theme.BG3,
                font=FONT_MAIN,
                cursor="hand2",
                padx=1,
            )
            cb.configure(width=10, anchor="w")
            cb.pack(side="left", fill="x", expand=True)
            self._register_mutable(cb)
            self._field_help(row, alg, controls=[cb])
        self._hash_note = tk.Label(inner, bg=theme.BG2, font=design.SMALL, wraplength=300, justify="left")
        self._field_help(inner, "Member Verification", controls=[])

    def _update_hash_note(self):
        hashes = self._selected_hash_algorithms()
        if self._current_run_mode() == "verify":
            text = "Use Reverify to check member hashes."
        elif not hashes:
            text = "Source and member checks off. Package checksums retained."
        elif "SHA256" not in hashes and not self._dry_run_var.get():
            text = "SHA-256 added for member verification."
        else:
            self._hash_note.pack_forget()
            return
        self._hash_note.configure(text=text, fg=theme.FG2 if hashes else theme.YELLOW)
        self._hash_note.pack(anchor="w", pady=(5, 0))

    def _selected_hash_algorithms(self) -> list[str]:
        return [alg for alg, var in self._hash_vars.items() if var.get()]

    def _refresh_archive_hash_option_state(self) -> None:
        if not self._selected_hash_algorithms():
            self._skip_archive_hash_var.set(False)
        self._refresh_pack_fields()

    def _on_hash_selection_changed(self) -> None:
        self._refresh_archive_hash_option_state()

    def _build_queue_panel(self, parent):
        outer = ttk.Frame(parent, style="Card.TFrame")
        outer.pack(fill="x", pady=(0, 10))
        outer.pack_propagate(False)
        # Keep the run controls visible when the left settings pane scrolls.
        parent.bind("<Configure>", lambda e: outer.configure(height=max(175, min(400, int(e.height * .56)))), add="+")
        header = tk.Frame(outer, bg=theme.BG2)
        header.pack(fill="x", padx=12, pady=(10, 4))
        self._queue_title = tk.Label(header, text="Queue", font=FONT_HEAD, fg=theme.WHITE, bg=theme.BG2)
        self._queue_title.pack(side="left")
        self._queue_count_lbl = tk.Label(header, font=design.SMALL, fg=theme.FG2, bg=theme.BG2)
        self._queue_count_lbl.pack(side="left", padx=(5, 0))
        self._field_help(header, "Performance", controls=[])
        self._field_help(header, "Live Performance", controls=[self._performance_toggle])
        self._queue_filters = filters = tk.Frame(outer, bg=theme.BG2)
        self._queue_sort_var = tk.StringVar(value="Name")
        self._queue_sort_order_var = tk.StringVar(value="Asc")
        order = ttk.Menubutton(filters, text="Sort", width=5)
        menu = tk.Menu(order, tearoff=False)
        order.configure(menu=menu)
        order.pack(side="right")
        for name in ["Name", "Status", "Phase"]:
            menu.add_radiobutton(label=name, variable=self._queue_sort_var, value=name, command=self._apply_queue_filter)
        menu.add_separator()
        for name, code in [("Ascending", "Asc"), ("Descending", "Desc")]:
            menu.add_radiobutton(label=name, variable=self._queue_sort_order_var, value=code, command=self._apply_queue_filter)
        compact = ttk.Menubutton(filters, text="All", width=14)
        compact_menu = tk.Menu(compact, tearoff=False)
        compact.configure(menu=compact_menu)
        self._compact_filters = compact, compact_menu
        for name in ["All", "Running", "Done", "Failed", "Skipped"]:
            compact_menu.add_command(label=name, command=lambda value=name: self._set_queue_filter(value))
            btn = tk.Button(filters, text=f"{name} (0)", command=lambda value=name: self._set_queue_filter(value),
                            relief="flat", bd=0, activebackground=theme.BORDER, activeforeground=theme.WHITE,
                            font=FONT_MAIN, cursor="hand2", padx=4, pady=4)
            btn.pack(side="left", padx=(0, 4))
            self._queue_filter_buttons[name] = btn
        def fit_filters(_event=None):
            required = sum(button.winfo_reqwidth() + 4 for button in self._queue_filter_buttons.values())
            if required + order.winfo_reqwidth() > filters.winfo_width():
                if not compact.winfo_manager():
                    for button in self._queue_filter_buttons.values():
                        button.pack_forget()
                    compact.pack(side="left")
            elif compact.winfo_manager():
                compact.pack_forget()
                for button in self._queue_filter_buttons.values():
                    button.pack(side="left", padx=(0, 4))

        filters.bind("<Configure>", fit_filters)
        self._fit_queue_filters = fit_filters
        self._queue_divider = tk.Frame(outer, bg=theme.BORDER, height=1)
        self._queue_divider.pack(fill="x", padx=14, pady=(4, 6))
        self._queue_placeholder = tk.Frame(outer, bg=theme.BG2)
        self._queue_placeholder.pack(fill="both", expand=True, padx=14)
        from gui_components.pack_preview import RoutePreview
        prompt = tk.Frame(self._queue_placeholder, bg=theme.BG2)
        prompt.pack(fill="x", expand=True)
        self._route = RoutePreview(prompt, self)
        self._queue_message = tk.Label(prompt, font=FONT_MAIN, fg=theme.FG2, bg=theme.BG2)
        self._queue_message.pack()
        self._queue_placeholder.bind("<Configure>", self._fit_queue_hint)
        self._run_hint_lbl = tk.Label(prompt, fg=theme.FG2, bg=theme.BG2, font=design.SMALL,
                                      justify="center", wraplength=430)
        self._run_hint_lbl.pack(pady=(2, 8))
        for variable in (self._delete_src_var, self._dry_run_var):
            variable.trace_add("write", self._preview_safety)
        browser = tk.Frame(header, bg=theme.BG2)
        browser.pack(side="right")
        self._intake_btn = ttk.Button(browser, text="Evidence browser", style="Toolbar.TButton", command=self._open_intake)
        self._intake_btn.pack(side="left")
        self._register_mutable(self._intake_btn)
        self._field_help(browser, "Evidence Intake")
        self._show_all = ttk.Button(prompt, text="Show all items", command=lambda: self._set_queue_filter("All"))
        canvas_frame = tk.Frame(outer, bg=theme.BG2)
        self._queue_region = canvas_frame
        self._queue_canvas = tk.Canvas(canvas_frame, bg=theme.BG2, highlightthickness=0, height=180)
        y_scroll = ttk.Scrollbar(canvas_frame, orient="vertical", command=self._queue_canvas.yview)
        x_scroll = ttk.Scrollbar(canvas_frame, orient="horizontal", command=self._queue_canvas.xview)
        self._queue_canvas.configure(yscrollcommand=self._auto_scrollbar(y_scroll, self._queue_canvas),
                                     xscrollcommand=self._auto_scrollbar(x_scroll, self._queue_canvas, horizontal=True))
        self._queue_canvas.pack(side="left", fill="both", expand=True)
        self._queue_inner = tk.Frame(self._queue_canvas, bg=theme.BG2)
        self._queue_canvas_window = self._queue_canvas.create_window((0, 0), window=self._queue_inner, anchor="nw")
        self._queue_inner.bind("<Configure>", lambda _e: self._queue_canvas.configure(scrollregion=self._queue_canvas.bbox("all")))
        self._queue_canvas.bind("<Configure>", self._resize_queue)
        self._queue_inner.bind("<Configure>", self._resize_queue, add="+")

    def _resize_queue(self, _event=None):
        width = max(self._queue_canvas.winfo_width(), self._queue_inner.winfo_reqwidth())
        if self._queue_inner.winfo_width() != width:
            self._queue_canvas.itemconfigure(self._queue_canvas_window, width=width)

    def _fit_queue_hint(self, event=None):
        host = self._queue_placeholder
        wrap = max(180, host.winfo_width() - 6)
        self._run_hint_lbl.configure(wraplength=wrap)
        self._queue_message.configure(wraplength=wrap)
        required = (self._route.winfo_reqheight() + self._queue_message.winfo_reqheight()
                    + self._run_hint_lbl.winfo_reqheight() + 30)
        if not self._queue_rows and host.winfo_width() >= 300 and host.winfo_height() >= required:
            self._route.pack(fill="x", before=self._queue_message, pady=(0, 14))
        else:
            self._route.pack_forget()

    def _update_queue_placeholder(self):
        self._queue_title.config(text="Queue" if self._queue_rows else "Preview")
        if self._queue_rows:
            self._queue_message.configure(text="No matching items", fg=theme.FG2)
            self._run_hint_lbl.configure(text="")
            self._show_all.pack()
        else:
            self._show_all.pack_forget()
            self._preview_safety()
        self._fit_queue_hint()

    def _preview_safety(self, *_):
        if self._queue_rows or self._controls_locked:
            return
        verify = self._current_run_mode() == "verify"
        deleting = not verify and not self._dry_run_var.get() and self._delete_src_var.get()
        if verify:
            title, note = "Originals unchanged", ""
        elif self._dry_run_var.get():
            title, note = "Dry run", "Reports only. No archives created."
        elif deleting:
            title, note = "Delete originals after verification", "Requires typing DELETE at review."
        else:
            title, note = "Originals retained", ""
        self._queue_message.configure(text=title, fg=theme.RED if deleting else theme.FG2)
        self._run_hint_lbl.configure(text=note)
        self._fit_queue_hint()

    def _build_queue_rows(self, item_names: list[str]):
        for widget in self._queue_inner.winfo_children():
            widget.destroy()
        self._queue_rows.clear()
        self._queue_count_lbl.config(text=f"{len(item_names):,}" if item_names else "")
        self._queue_title.config(text="Queue" if item_names else "Preview")
        for idx, name in enumerate(item_names):
            row_bg = theme.BG2 if idx % 2 == 0 else theme.BG3
            row = tk.Frame(self._queue_inner, bg=row_bg)
            # Two short lines leave progress and controls visible together.
            actions = tk.Frame(row, bg=row_bg)
            actions.pack(side="right", padx=4)
            body = tk.Frame(row, bg=row_bg)
            body.pack(fill="both", expand=True, padx=6, pady=4)
            body.columnconfigure(1, weight=1)
            status_lbl = tk.Label(body, text="Queued", fg=theme.FG2, bg=row_bg,
                                  font=(design.FACE, 10, "bold"), anchor="w")
            status_lbl.grid(row=0, column=0, sticky="w", padx=(0, 8))
            name_display = name if len(name) <= 64 else name[:42] + "…" + name[-21:]
            name_lbl = tk.Label(body, text=name_display, fg=theme.FG, bg=row_bg,
                                font=FONT_MAIN, anchor="w", width=10)
            name_lbl.grid(row=0, column=1, sticky="ew")
            phase_lbl = tk.Label(body, text="queued", fg=theme.FG2, bg=row_bg,
                                 font=design.SMALL, width=14, anchor="w", wraplength=98, justify="left")
            # Retain phase text for sorting but only display it when it adds detail.
            body.columnconfigure(0, minsize=phase_lbl.winfo_reqwidth() + 8)
            phase_lbl.grid(row=1, column=0, sticky="w", padx=(0, 8))
            phase_lbl.grid_remove()
            status_lbl.grid_configure(rowspan=2)
            pb = ttk.Progressbar(body, mode="determinate", length=90, style="Horizontal.TProgressbar")
            pb.grid(row=1, column=1, sticky="ew", pady=3)
            skip_btn = tk.Button(
                actions,
                text="Skip",
                command=lambda job_id=idx: self._request_skip_job(job_id),
                bg=theme.BG3,
                fg=theme.YELLOW,
                font=(design.FACE, 10, "bold"),
                relief="flat",
                activebackground=theme.YELLOW,
                activeforeground=theme.BG,
                cursor="hand2",
                padx=8,
                pady=3,
                state="disabled",
            )
            why_btn = tk.Button(
                actions,
                text="Why",
                command=lambda job_id=idx: self._show_failure_reason(job_id),
                bg=theme.BG3,
                fg=theme.RED,
                font=(design.FACE, 10, "bold"),
                relief="flat",
                activebackground=theme.RED,
                activeforeground=theme.WHITE,
                cursor="hand2",
                padx=8,
                pady=3,
                state="disabled",
            )
            self._queue_rows.append(
                {
                    "index": idx,
                    "name": name,
                    "frame": row,
                    "status_lbl": status_lbl,
                    "phase_lbl": phase_lbl,
                    "progress": pb,
                    "skip_btn": skip_btn,
                    "why_btn": why_btn,
                    "why_visible": False,
                    "failure_reason": "",
                    "state": "queued",
                    "start_time": None,
                }
            )
            self._sync_skip_button_state(self._queue_rows[-1])
            self._sync_why_button_state(self._queue_rows[-1])
        self._apply_queue_filter()
        self._refresh_queue_filter_counts()
        self._queue_canvas.xview_moveto(0)
        self._queue_canvas.yview_moveto(0)

    def _sync_skip_button_state(self, row: dict[str, object]) -> None:
        skip_btn = row.get("skip_btn")
        if not isinstance(skip_btn, tk.Button):
            return
        state = str(row.get("state", ""))
        can_skip = (
            self._token is not None
            and self._thread is not None
            and self._thread.is_alive()
            and state in {"queued", "running"}
            and self._token.state_for(row["index"]) is None
        )
        skip_btn.config(state="normal" if can_skip else "disabled")
        if can_skip:
            skip_btn.pack(side="right", padx=(0, 6))
        else:
            skip_btn.pack_forget()

    def _disable_all_skip_buttons(self) -> None:
        for row in self._queue_rows:
            skip_btn = row.get("skip_btn")
            if isinstance(skip_btn, tk.Button):
                skip_btn.config(state="disabled")
                skip_btn.pack_forget()

    def _sync_why_button_state(self, row: dict[str, object]) -> None:
        why_btn = row.get("why_btn")
        if not isinstance(why_btn, tk.Button):
            return
        state = str(row.get("state", ""))
        should_show = state in {"error", "warning", "skipped", "cancelled"}
        is_visible = bool(row.get("why_visible", False))
        if should_show and not is_visible:
            why_btn.pack(side="right", padx=(0, 6))
            row["why_visible"] = True
        elif not should_show and is_visible:
            why_btn.pack_forget()
            row["why_visible"] = False
        if should_show:
            reason = str(row.get("failure_reason", "")).strip()
            why_btn.config(state="normal" if reason else "disabled")
        else:
            why_btn.config(state="disabled")

    def _show_failure_reason(self, job_id: int) -> None:
        if job_id >= len(self._queue_rows):
            return
        row = self._queue_rows[job_id]
        name = str(row.get("name", f"Job {job_id}"))
        reason = str(row.get("failure_reason", "")).strip() or "No failure details were captured."
        messagebox.showerror(f"Failure Detail - {name}", reason)

    def _request_skip_job(self, job_id: int) -> None:
        if self._token is None or job_id >= len(self._queue_rows):
            return
        row = self._queue_rows[job_id]
        state = str(row.get("state", ""))
        if state not in {"queued", "running"}:
            return
        self._token.request_skip(job_id)
        row["failure_reason"] = "Job skipped by operator request."
        phase_lbl = row.get("phase_lbl")
        if isinstance(phase_lbl, tk.Label):
            phase_lbl.config(text="skip requested", fg=theme.YELLOW)
        skip_btn = row.get("skip_btn")
        if isinstance(skip_btn, tk.Button):
            skip_btn.config(text="Pending", state="disabled")
        self._ui_queue.put(("log", (f"[{self._time()}] [!] Skip requested for job {job_id}", theme.YELLOW)))

    def _set_queue_filter(self, selected: str):
        self._queue_filter = selected
        self._compact_filters[0].configure(text=self._queue_filter_buttons[selected].cget("text"))
        self._apply_queue_filter()

    def _queue_sort_key(self, row: dict[str, object]) -> tuple[object, ...]:
        mode = self._queue_sort_var.get()
        if mode == "Status":
            return natural_text_key(str(row.get("state", "")))
        if mode == "Phase":
            phase_lbl = row.get("phase_lbl")
            phase_text = phase_lbl.cget("text") if isinstance(phase_lbl, tk.Label) else ""
            return natural_text_key(str(phase_text))
        return natural_text_key(str(row.get("name", "")))

    def _apply_queue_filter(self):
        for row in self._queue_rows:
            row["frame"].pack_forget()
        filtered_rows = [row for row in self._queue_rows if matches_queue_filter(str(row["state"]), self._queue_filter)]
        reverse = self._queue_sort_order_var.get() == "Desc"
        for row in sorted(filtered_rows, key=self._queue_sort_key, reverse=reverse):
            if matches_queue_filter(str(row["state"]), self._queue_filter):
                row["frame"].pack(fill="x", pady=1, anchor="w")
        if self._queue_rows:
            self._queue_filters.pack(fill="x", padx=12, before=self._queue_divider)
        else:
            self._queue_filters.pack_forget()
        if filtered_rows:
            self._queue_placeholder.pack_forget()
            self._queue_region.pack(fill="both", expand=True, padx=14, pady=(0, 10))
        else:
            self._queue_region.pack_forget()
            self._update_queue_placeholder()
            self._queue_placeholder.pack(fill="both", expand=True, padx=14)
        for name, btn in self._queue_filter_buttons.items():
            is_active = name == self._queue_filter
            bg = theme.get_color("TINT") if is_active else theme.BG2
            btn.config(bg=bg, highlightbackground=bg, fg=theme.ACCENT if is_active else theme.FG2)

    def _refresh_queue_filter_counts(self):
        counts = queue_filter_counts([str(row["state"]) for row in self._queue_rows])
        compact, menu = self._compact_filters
        for index, (name, btn) in enumerate(self._queue_filter_buttons.items()):
            label = f"{name} ({counts.get(name, 0)})"
            btn.configure(text=label)
            menu.entryconfigure(index, label=label)
            if name == self._queue_filter:
                compact.configure(text=label)
        self._fit_queue_filters()

    def _build_controls(self, parent):
        ctrl = tk.Frame(parent, bg=parent.cget("bg"))
        ctrl.pack(fill="x", pady=6)
        quick = tk.Frame(ctrl, bg=parent.cget("bg"))
        quick.pack(side="left")
        self._open_report_btn = tk.Button(quick, text="Open Last Report", command=self._open_last_report, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._open_report_btn.pack(side="left", padx=(0, 8))
        self._copy_report_btn = tk.Button(quick, text="Copy Last Report Path", command=self._copy_last_report_path, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._copy_report_btn.pack(side="left", padx=(0, 8))
        self._open_output_btn = tk.Button(quick, text="Open Output Folder", command=self._open_output_folder, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._open_output_btn.pack(side="left", padx=(0, 8))
        self._summary_btn = tk.Button(quick, text="Show Last Summary", command=self._show_last_completion_summary, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._summary_btn.pack(side="left", padx=(0, 8))
        self._diag_snapshot_btn = tk.Button(quick, text="Copy Diagnostic Snapshot", command=self._copy_diagnostic_snapshot, bg=theme.BG3, fg=theme.YELLOW, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.WHITE, cursor="hand2", padx=10, pady=8)
        self._diag_snapshot_btn.pack(side="left", padx=(0, 8))
        self._verbose_btn = tk.Button(quick, text="Verbose Console", command=self._open_verbose, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._verbose_btn.pack(side="left", padx=(0, 8))
        self._diag_btn = tk.Button(quick, text="Run Diagnostics", command=self._run_diagnostics, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._diag_btn.pack(side="left", padx=(0, 8))
        self._uac_btn = tk.Button(quick, text="Relaunch as Admin", command=self._manual_uac_relaunch, bg=theme.BG3, fg=theme.YELLOW, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.WHITE, cursor="hand2", padx=10, pady=8)
        self._uac_btn.pack(side="left", padx=(0, 8))
        self._clear_btn = tk.Button(quick, text="Clear Log", command=self._clear_log, bg=theme.BG3, fg=theme.FG2, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._clear_btn.pack(side="left", padx=(0, 8))
        self._save_log_btn = tk.Button(quick, text="Save Log", command=self._save_log, bg=theme.BG3, fg=theme.ACCENT, font=(design.FACE, 10), relief="flat", activebackground=theme.BORDER, activeforeground=theme.FG, cursor="hand2", padx=10, pady=8)
        self._save_log_btn.pack(side="left")
        self._field_help(quick, "Quick Actions", "Copy report path, open output folder, inspect verbose logs, run diagnostics, relaunch as admin, and clear the live log.")

        stats = tk.Frame(ctrl, bg=parent.cget("bg"))
        stats.pack(side="right")
        self._status_var = tk.StringVar(value="Ready")
        self._stats_var = tk.StringVar(value="Processed 0/0 | Phase: idle | Elapsed: 00:00 | ETA: --:--")
        tk.Label(stats, textvariable=self._stats_var, fg=theme.FG2, bg=theme.BG, font=(design.FACE, 10)).pack(side="right")
        tk.Label(stats, textvariable=self._status_var, fg=theme.FG2, bg=theme.BG, font=(design.FACE, 10, "bold")).pack(side="right", padx=(0, 12))

    def _build_log_panel(self, parent):
        outer = ttk.Frame(parent, style="Card.TFrame")
        outer.pack(fill="both", expand=True)
        header = tk.Frame(outer, bg=theme.BG2)
        header.pack(fill="x", padx=14, pady=(10, 8))
        tk.Label(header, text="Session log", font=FONT_HEAD, fg=theme.WHITE, bg=theme.BG2).pack(side="left")
        tk.Label(header, textvariable=self._status_var, font=design.SMALL, fg=theme.ACCENT,
                 bg=theme.get_color("TINT"), padx=8, pady=3).pack(side="right")
        self._session_stats = tk.Frame(outer, bg=theme.BG2)
        self._prog_overall = ttk.Progressbar(self._session_stats, orient="horizontal", mode="determinate", length=100)
        self._prog_overall.pack(fill="x", pady=(0, 8))
        self._session_metrics = []
        self._estimate_cells = []
        metrics = tk.Frame(self._session_stats, bg=theme.BG2)
        metrics.pack(fill="x")
        for column, title in enumerate(("Processed", "Elapsed", "Est. time left", "Est. finish")):
            cell = tk.Frame(metrics, bg=theme.BG2)
            if column < 2:
                cell.pack(side="left", fill="x", expand=True)
            else:
                self._estimate_cells.append(cell)
            tk.Label(cell, text=title, font=design.SMALL, fg=theme.FG2, bg=theme.BG2).pack(anchor="w")
            value = tk.Label(cell, fg=theme.WHITE, bg=theme.BG2, font=design.STRONG)
            value.pack(anchor="w")
            self._session_metrics.append(value)
        self._phase = tk.Label(header, fg=theme.FG2, bg=theme.BG2, font=design.SMALL)
        self._phase.pack(side="left", padx=10)
        self._log_frame = log_frame = tk.Frame(outer, bg=theme.BG2)
        log_frame.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self._log = tk.Text(log_frame, bg=theme.BG, fg=theme.FG, font=FONT_MONO, padx=10, pady=8, wrap="word", relief="flat", highlightthickness=1, highlightbackground=theme.BORDER, state="disabled", cursor="arrow")
        scrollbar = ttk.Scrollbar(log_frame, command=self._log.yview)
        self._log.configure(yscrollcommand=self._auto_scrollbar(scrollbar, self._log))
        self._log.pack(side="left", fill="both", expand=True)
        self._log_hint = tk.Label(self._log, text="No events",
                                  font=design.SMALL, fg=theme.FG2, bg=theme.BG)
        self._log_hint.place(x=10, y=8)
        for tag, colour in [("info", theme.FG), ("success", theme.GREEN), ("warn", theme.YELLOW), ("error", theme.RED), ("accent", theme.ACCENT), ("white", theme.WHITE), ("muted", theme.FG2), ("purple", theme.PURPLE)]:
            self._log.tag_configure(tag, foreground=colour)
        self._update_runtime_stats()

    def _log_write(self, message: str, colour: str = theme.FG):
        # Existing engine callbacks use fixed colours. Map their meaning to the live palette.
        colour_map = {
            "#3fb950": "success", "#d29922": "warn", "#f85149": "error", "#58a6ff": "accent",
            "#f0f6fc": "white", "#8b949e": "muted", "#bc8cff": "purple",
            theme.GREEN: "success", theme.YELLOW: "warn", theme.RED: "error", theme.ACCENT: "accent",
            theme.WHITE: "white", theme.FG2: "muted", theme.PURPLE: "purple", theme.FG: "info",
        }
        self._log.configure(state="normal")
        if self._log_hint.winfo_manager():
            self._log_hint.place_forget()
        self._log.insert("end", message + "\n", colour_map.get(colour, "info"))
        self._log.configure(state="disabled")
        self._log.see("end")

    def _clear_log(self):
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        self._log_hint.place(x=10, y=8)
        self._log.configure(state="disabled")

    def _save_log(self):
        content = self._log.get("1.0", "end-1c")
        if not content.strip():
            messagebox.showinfo("Log Empty", "There is nothing in the log to save.")
            return
        default_name = f"forensicpack_log_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        path = filedialog.asksaveasfilename(
            title="Save Session Log",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            Path(path).write_text(content, encoding="utf-8")
            self._status_var.set(f"Log saved to {Path(path).name}")
        except OSError as exc:
            messagebox.showerror("Save Failed", f"Could not save log:\n{exc}")

    def _copy_last_report_path(self):
        if not self._last_report_path:
            messagebox.showinfo("No Report", "No report has been generated yet.")
            return
        self.clipboard_clear()
        self.clipboard_append(self._last_report_path)
        self._status_var.set("Last report path copied.")

    def _open_path_in_shell(self, path: Path, missing_title: str) -> None:
        if not path.exists():
            messagebox.showerror(missing_title, f"Path not found:\n{path}")
            return
        try:
            if os.name == "nt":
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.run(["open", str(path)], check=False)
            else:
                subprocess.run(["xdg-open", str(path)], check=False)
        except Exception as exc:
            messagebox.showerror("Open Failed", f"Could not open path:\n{exc}")

    def _open_last_report(self):
        if not self._last_report_path:
            messagebox.showinfo("No Report", "No report has been generated yet.")
            return
        self._open_path_in_shell(Path(self._last_report_path), "Report Missing")

    def _open_output_folder(self):
        target = self._dst_var.get().strip() or self._last_output_dir
        if not target:
            messagebox.showinfo("No Output Folder", "No output folder is available yet.")
            return
        self._open_path_in_shell(Path(target), "Folder Missing")

    def _build_diagnostic_snapshot(self) -> str:
        lines = [
            f"{APP_NAME} v{APP_VERSION}",
            f"Mode: {self._current_run_mode()}",
            f"Source/Input: {self._src_var.get().strip()}",
            f"Output/Reports: {self._dst_var.get().strip()}",
            f"Last Report: {self._last_report_path or '(none)'}",
            f"Current Phase: {self._current_phase}",
            f"Status: {self._status_var.get()}",
        ]
        if self._last_completion_summary:
            lines.extend(["", "Completion Summary", self._last_completion_summary])
        if self._last_issue_lines:
            lines.extend(["", "Warnings / Issues", *self._last_issue_lines])
        return "\n".join(lines)

    def _copy_diagnostic_snapshot(self) -> None:
        snapshot = self._build_diagnostic_snapshot()
        self.clipboard_clear()
        self.clipboard_append(snapshot)
        self._status_var.set("Diagnostic snapshot copied.")

    def _show_last_completion_summary(self) -> None:
        if not self._last_completion_summary:
            messagebox.showinfo("No Summary", "No completion summary is available yet.")
            return
        self._show_completion_summary_dialog()

    def _write_probe_status(self, path: Path) -> str:
        try:
            path.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path,
                                             prefix=".forensicpack_probe_", suffix=".tmp") as probe:
                probe.write("ok")
                probe.flush()
            return "OK"
        except Exception as exc:
            return f"FAIL ({exc})"

    def _discover_verify_targets_preview(self, input_path: Path) -> list[Path]:
        from core_v2 import _discover_verify_targets
        return [path for path, _ in _discover_verify_targets(input_path)]

    def _build_preflight_report(self, config: JobConfig) -> tuple[list[tuple[str, str]], list[str], bool]:
        """Describe the pending job without creating an output folder or testing writes."""
        from utils import resolve_state_db_path
        verify = self._current_run_mode() == "verify"
        fields = [
            ("Input" if verify else "Source", str(config.source_dir.resolve(strict=False))),
            ("Reports" if verify else "Destination", str(config.output_dir.resolve(strict=False))),
        ]
        issues: list[str] = []
        hard_block = False
        existing = config.output_dir.absolute()
        while not existing.exists() and existing.parent != existing:
            existing = existing.parent
        if not existing.is_dir() or not os.access(existing, os.W_OK):
            issues.append("Output folder or nearest existing parent is unavailable or lacks write access.")
            hard_block = True
        if verify:
            targets = self._discover_verify_targets_preview(config.source_dir)
            if not targets:
                issues.append("No supported archives found.")
                hard_block = True
            fields.extend([
                ("Archives", f"{len(targets):,}   ·   " + ("Single file" if config.source_dir.is_file() else "Recursive")),
                ("Hashes", ", ".join(config.hash_algorithms or ["SHA256"])),
                ("Report formats", "TXT, CSV, JSON" if config.report_json else "TXT, CSV"),
            ])
            return fields, issues, hard_block

        if not config.source_dir.is_dir():
            issues.append("Source folder missing.")
            hard_block = True
        else:
            from engine import classify_source_items
            items, excluded = classify_source_items(config.source_dir, config)
            if excluded:
                issues.append("Automatic exclusions detected. Choose a separate destination or select items explicitly.")
                fields.append(("Excluded names", ", ".join(repr(item.name) for item in excluded)))
                hard_block = True
            if config.selected_item_names is not None:
                selected = set(config.selected_item_names)
                items = [item for item in items if item.name in selected]
                if len(items) != len(config.selected_item_names):
                    issues.append("Selected names changed. Review the selection.")
                    hard_block = True
            if not items:
                issues.append("No source items selected.")
                hard_block = True
            folders = sum(item.is_dir() for item in items)
            files = len(items) - folders
            fields.append(("Top-level items", f"{folders:,} folder{'s' if folders != 1 else ''}   ·   "
                           f"{files:,} file{'s' if files != 1 else ''}"))
            fields.append(("Selection" if config.selected_item_names is not None else "Included names",
                           ", ".join(repr(item.name) for item in items)))
            if config.delete_source and any(not os.access(item, os.W_OK) for item in items):
                issues.append("Permissions may prevent source deletion.")
        fields.extend([
            ("Archive", f"{config.archive_fmt}   ·   {config.compress_level_label}"),
            ("Hashes", ", ".join(config.hash_algorithms) or "Disabled"),
            ("Originals", "Delete after verification" if config.delete_source else "Keep"),
        ])
        if config.archive_fmt == "7z":
            executable = find_7zip()
            fields.append(("7-Zip", str(executable or "Missing")))
            if not executable:
                issues.append("7-Zip is required to create and verify 7z archives.")
                hard_block = True
        if config.split_enabled:
            fields.append(("Volume size", f"{config.split_size_str} GB"))
        if config.skip_existing:
            fields.append(("Existing archives", "Skip after structure check"))
        if config.resume_enabled:
            state_db = resolve_state_db_path(config)
            fields.append(("Resume database", f"{state_db} ({'existing' if state_db.exists() else 'new'})"))
        fields.extend((key, value) for key, value in (config.case_metadata or {}).items() if value)
        if not config.hash_algorithms:
            issues.append("Source and member hashes are off. Package SHA-256 checksums remain. Source deletion is blocked.")
        if config.delete_source:
            issues.append("Originals will be deleted after successful verification.")
        return fields, issues, hard_block

    def _confirm_preflight(self, config: JobConfig) -> bool:
        # Never open local history to report a storage overlap. Even saving
        # GUI settings could otherwise modify the selected evidence.
        from pack_guard import check_storage
        try:
            check_storage(config)
            settings = settings_path().resolve()
            source = config.source_dir.resolve()
            if settings.is_relative_to(source):
                relative = settings.relative_to(source)
                if (not relative.parts or not config.selected_item_names
                        or os.path.normcase(relative.parts[0]) in
                        {os.path.normcase(name) for name in config.selected_item_names}):
                    raise ValueError("Keep GUI settings outside the evidence selection.")
        except (OSError, ValueError, RuntimeError) as exc:
            messagebox.showerror("Storage check failed", str(exc), parent=self)
            return False
        try:
            fields, issues, hard_block = self._build_preflight_report(config)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Preflight failed", failure_detail("Preflight", exc, config.source_dir), parent=self)
            return False
        verify = self._current_run_mode() == "verify"
        checking = not verify and not hard_block
        dialog = tk.Toplevel(self)
        dialog.title("Preflight Review")
        dialog.configure(bg=theme.BG)
        dialog.transient(self)
        dialog.grab_set()
        dialog.geometry(f"800x{min(546, dialog.winfo_screenheight()-80)}")
        dialog.minsize(680, 460)
        dialog.bind("<Escape>", lambda _: dialog.destroy())

        header = ttk.Frame(dialog)
        header.pack(fill="x", padx=18, pady=(14, 12))
        title = "Verify archives" if verify else "Dry run" if config.dry_run else "Review package"
        ttk.Label(header, text=title, style="Title.TLabel").pack(side="left")
        notice = tk.Label(header, text="Checking drives…" if checking else "Blocked" if hard_block else "",
                          fg=theme.ACCENT if checking else theme.RED, bg=theme.BG, font=design.STRONG)
        notice.pack(side="right")

        review_panel = ttk.Frame(dialog)
        review_panel.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        review_panel.rowconfigure(0, weight=1)
        review_panel.columnconfigure(0, weight=1)
        text = tk.Text(review_panel, bg=theme.BG2, fg=theme.FG, font=design.BODY, wrap="word", padx=18, pady=10,
                       relief="flat", highlightthickness=0, height=6, spacing1=6, width=1,
                       tabs=(dialog.tk.call("font", "measure", design.SMALL, "Resume database       "),))
        text.grid(row=0, column=0, sticky="nsew")
        design.scrollbars(text)
        text.tag_configure("key", font=design.SMALL, foreground=theme.FG2)
        text.tag_configure("section", font=design.STRONG, foreground=theme.WHITE, spacing1=14, spacing3=2)
        text.tag_configure("problem", font=design.STRONG, foreground=theme.RED)
        text.tag_configure("warning", foreground=theme.YELLOW)
        text.tag_configure("raw", font=design.MONO, spacing1=0)
        expanded = False
        drive_notes = ""

        def render_review():
            text.configure(state="normal")
            text.delete("1.0", "end")
            for issue in issues:
                text.insert("end", issue + "\n", "problem" if hard_block or config.delete_source else "warning")
            if drive_notes:
                text.insert("end", "Drive health\n", "section")
                for line in drive_notes.splitlines():
                    tone = "problem" if " CRITICAL" in line else "warning" if " WARNING" in line or " UNKNOWN" in line else ()
                    text.insert("end", line + "\n", tone)
            text.insert("end", "Verification\n" if verify else "Packaging\n", "section")
            for key, value in fields:
                text.insert("end", key + "\t", "key")
                text.insert("end", str(value) + "\n", "problem" if key == "Originals" and config.delete_source else ())
            if expanded:
                text.insert("end", "\n" + build_run_summary(config), "raw")
                text.yview_moveto(1)
            else:
                text.yview_moveto(0)
            text.configure(state="disabled")

        render_review()
        confirm_var = tk.StringVar(dialog)
        if requires_destructive_confirmation(config):
            confirm_row = tk.Frame(dialog, bg=theme.BG)
            confirm_row.pack(fill="x", padx=14, pady=(0, 8))
            tk.Label(confirm_row, text="Type DELETE to confirm", fg=theme.YELLOW, bg=theme.BG, font=FONT_MAIN).pack(side="left")
            tk.Entry(confirm_row, textvariable=confirm_var, bg=theme.BG3, fg=theme.WHITE, insertbackground=theme.WHITE, relief="flat", width=24).pack(side="left", padx=(8, 0))
        result = {"approved": False}

        def _start():
            if checking:
                return
            if hard_block:
                messagebox.showerror("Preflight Failed", "Resolve the blocking preflight findings before continuing.")
                return
            if requires_destructive_confirmation(config) and not validate_destructive_confirmation(confirm_var.get()):
                messagebox.showwarning("Confirmation Required", "Run cancelled. DELETE confirmation did not match.")
                return
            result["approved"] = True
            dialog.destroy()

        actions = tk.Frame(dialog, bg=theme.BG)
        actions.pack(fill="x", padx=14, pady=(0, 12))
        if not verify:
            def toggle_details():
                nonlocal expanded
                expanded = not expanded
                more.configure(text="Hide details" if expanded else "Session details")
                render_review()

            more = ttk.Button(actions, text="Session details", style="Quiet.TButton", command=toggle_details)
            more.pack(side="left")
        start = tk.Button(actions, command=_start, relief="flat", cursor="hand2", padx=24, pady=6,
                          highlightthickness=0, font=(design.FACE, 10, "bold"), activeforeground="#ffffff",
                          activebackground=theme.get_color("HOVER"))
        start.pack(side="right")
        ttk.Button(actions, text="Cancel", command=dialog.destroy).pack(side="right", padx=(0, 8))

        def update_button():
            disabled = checking or hard_block
            if not verify:
                more.configure(state="disabled" if checking else "normal")
            start.configure(text="Checking…" if checking else "Blocked" if hard_block else "Start",
                            state="disabled" if disabled else "normal",
                            bg=theme.BG3 if disabled else theme.get_color("PRIMARY"), fg="#ffffff",
                            disabledforeground=theme.FG2)

        update_button()
        pending = None
        if checking:
            from drive_health_dialog import packaging_review
            response = queue.Queue()

            def poll():
                nonlocal hard_block, checking, pending, drive_notes
                try:
                    hard_block, alerts, details = response.get_nowait()
                except queue.Empty:
                    pending = dialog.after(75, poll)
                    return
                checking = False
                pending = None
                notice.configure(text="Blocked by drive health" if hard_block else
                                 "Review drive health" if alerts else "Drive health checked",
                                 fg=theme.RED if hard_block else theme.YELLOW if alerts else theme.GREEN)
                drive_notes = details
                render_review()
                update_button()

            threading.Thread(target=packaging_review, args=(config, response), daemon=True).start()
            pending = dialog.after(75, poll)
        self.wait_window(dialog)
        if pending:
            self.after_cancel(pending)
        # Break the polling closure on Tk's thread before a worker can collect it.
        poll = None
        return bool(result["approved"])

    def _stage_retry(self, dialog: tk.Toplevel) -> None:
        if self._thread is not None and self._thread.is_alive():
            messagebox.showwarning("Session Running", "Finish the active session first.")
            return
        if self._last_pack_paths is None or self._current_run_mode() != "pack":
            messagebox.showwarning("Retry Unavailable", "Retry is only available for the last packaging session.")
            return
        source, output = self._last_pack_paths
        if (not self._src_var.get().strip() or not self._dst_var.get().strip()
                or Path(self._src_var.get()).resolve() != source
                or Path(self._dst_var.get()).resolve() != output):
            messagebox.showwarning("Paths Changed", "Restore the last session source and destination before selecting retries.")
            return
        names = retry_item_names(self._queue_rows)
        if not names:
            messagebox.showinfo("Nothing to Retry", "No failed or cancelled packaging jobs.")
            return
        try:
            available = {item.name for item in source.iterdir()}
        except OSError as exc:
            messagebox.showerror("Source Unavailable", str(exc))
            return
        selected = [name for name in names if name in available]
        if len(selected) != len(names):
            messagebox.showwarning("Missing Sources", "Some source names changed or disappeared. Review the selection.")
            return
        self._selected_item_names = selected
        self._update_selected_items_label()
        self._delete_src_var.set(False)
        self._skip_existing_var.set(False)
        self._resume_var.set(False)
        self._refresh_pack_fields()
        self._preset_var.set("Custom")
        dialog.destroy()
        messagebox.showinfo(
            "Retry Selection Ready",
            f"Selected {len(selected)} failed or cancelled item(s). "
            "Source deletion and skip-existing are disabled. Review your settings and click Start Processing. "
            "Existing archives may trigger collision checks; use a new destination to preserve prior archive bytes.",
        )

    def _session_outcome(self):
        states = {row["state"] for row in self._queue_rows}
        if states & {"error", "failed"}:
            return "Session failed"
        if "cancelled" in states:
            return "Session cancelled"
        return "Session complete" if states == {"done"} else "Session needs review"

    def _show_completion_summary_dialog(self) -> None:
        if self._completion_win is not None and self._completion_win.winfo_exists():
            self._completion_win.lift()
            return
        dialog = tk.Toplevel(self)
        dialog.title("Session Summary")
        dialog.configure(bg=theme.BG2)
        dialog.transient(self)
        dialog.geometry("760x520")
        dialog.minsize(640, 420)
        self._completion_win = dialog

        tk.Label(dialog, text=self._session_outcome(), fg=theme.WHITE, bg=theme.BG2, font=FONT_HEAD).pack(anchor="w", padx=14, pady=(12, 8))
        if self._last_completion_summary:
            tk.Label(dialog, text=self._last_completion_summary, fg=theme.FG, bg=theme.BG2, font=FONT_MAIN, justify="left", wraplength=720).pack(anchor="w", padx=14, pady=(0, 8))
        text = tk.Text(dialog, bg=theme.BG, fg=theme.FG, font=FONT_MONO, wrap="word", relief="flat", highlightthickness=1, highlightbackground=theme.BORDER, height=16)
        text.pack(fill="both", expand=True, padx=14, pady=(0, 8))
        if self._last_issue_lines:
            text.insert("end", "Warnings / Issues\n" + "-" * 40 + "\n- " + "\n- ".join(self._last_issue_lines))
        else:
            text.insert("end", "No warnings or failure details were captured in the last run.")
        text.configure(state="disabled")
        actions = tk.Frame(dialog, bg=theme.BG2)
        actions.pack(fill="x", padx=14, pady=(0, 12))
        tk.Button(actions, text="Open Output", command=self._open_output_folder, bg=theme.BG3, fg=theme.ACCENT, relief="flat", cursor="hand2", padx=12).pack(side="left")
        tk.Button(actions, text="Open Report", command=self._open_last_report, bg=theme.BG3, fg=theme.ACCENT, relief="flat", cursor="hand2", padx=12).pack(side="left", padx=(8, 0))
        tk.Button(actions, text="Copy Snapshot", command=self._copy_diagnostic_snapshot, bg=theme.BG3, fg=theme.YELLOW, relief="flat", cursor="hand2", padx=12).pack(side="left", padx=(8, 0))
        if self._last_pack_paths is not None and retry_item_names(self._queue_rows):
            tk.Button(actions, text="Select Retries", command=lambda: self._stage_retry(dialog),
                      bg=theme.BG3, fg=theme.YELLOW, relief="flat", cursor="hand2", padx=10).pack(side="left", padx=(8, 0))
        tk.Button(actions, text="Close", command=dialog.destroy, bg=theme.ACCENT, fg=theme.BG, relief="flat", cursor="hand2", padx=14).pack(side="right")

    def _run_diagnostics(self):
        source_text = self._src_var.get().strip()
        output_text = self._dst_var.get().strip()
        source_path = Path(source_text) if source_text else None
        output_path = Path(output_text) if output_text else None
        tk_patch = str(self.tk.call("info", "patchlevel"))
        seven_zip = find_7zip() or "NOT FOUND"
        source_check = "N/A"
        if source_path is not None:
            if self._current_run_mode() == "verify":
                source_check = "OK" if source_path.exists() else "FAIL (missing input)"
            else:
                source_check = "OK" if source_path.exists() and source_path.is_dir() else "FAIL (missing or not a directory)"
        output_check = "N/A" if output_path is None else self._write_probe_status(output_path)
        lines = [
            "ForensicPack Diagnostics",
            "-" * 30,
            f"Python       : {sys.version.split()[0]}",
            f"Python Path  : {sys.executable}",
            f"Tk Version   : {tk_patch}",
            f"7-Zip Path   : {seven_zip}",
            f"Source Check : {source_check}",
            f"Output Check : {output_check}",
            f"Settings File: {settings_path()}",
        ]
        report = "\n".join(lines)
        self._ui_queue.put(("log", (f"[{self._time()}] [DIAG] Python={sys.version.split()[0]} Tk={tk_patch} 7z={seven_zip}", theme.FG2)))
        self._ui_queue.put(("log", (f"[{self._time()}] [DIAG] Source={source_check} Output={output_check}", theme.FG2)))
        messagebox.showinfo("Diagnostics", report)

    def _update_runtime_stats(self):
        total = len(self._queue_rows)
        completed = sum(1 for row in self._queue_rows if str(row["state"]) in {"done", "warning", "error", "skipped", "cancelled"})
        elapsed = self._last_elapsed_seconds
        if self._run_started_at is not None:
            elapsed = max(0.0, time.monotonic() - self._run_started_at)
            self._last_elapsed_seconds = elapsed
        # Item-count extrapolation is unreliable for heterogeneous evidence sizes.
        # Show an explicit rough estimate only after at least three successful items.
        successful = sum(1 for row in self._queue_rows if str(row["state"]) in {"done", "warning"})
        eta = estimate_eta_seconds(elapsed, completed, total) if successful >= 3 and successful == completed else None
        eta_finish_label = "--:--"
        if eta is not None:
            import datetime as dt

            finish_time = dt.datetime.now() + dt.timedelta(seconds=eta)
            eta_finish_label = finish_time.strftime("%b %d %H:%M")
        values = (f"{completed} / {total}", format_duration(elapsed), format_duration(eta), eta_finish_label)
        snapshot = (self._current_phase, values)
        if getattr(self, "_last_metrics", None) != snapshot:
            self._last_metrics = snapshot
            if total:
                self._session_stats.pack(fill="x", padx=14, pady=(0, 10), before=self._log_frame)
            else:
                self._session_stats.pack_forget()
            for cell in self._estimate_cells:
                if eta is not None and eta >= 1:
                    cell.pack(side="left", fill="x", expand=True)
                else:
                    cell.pack_forget()
            self._phase.configure(text=self._current_phase if self._current_phase != "idle" else "")
            for widget, value in zip(self._session_metrics, values):
                widget.configure(text=value)
            self._stats_var.set(
                f"Processed {completed}/{total} | Phase: {self._current_phase} | Elapsed: {values[1]} "
                f"| Rough session ETA: {values[2]} | Finish: {eta_finish_label}"
            )

    def _open_job_history(self):
        from gui_components.history_window import HistoryWindow
        text = self._verify_temp_var.get().strip()
        window = getattr(self, "_history_window", None)
        if window is not None and window.winfo_exists():
            window.lift()
            return
        self._history_window = HistoryWindow(self, Path(text) if text else None)

    def _open_verbose(self):
        if hasattr(self, "_verbose_win") and self._verbose_win.winfo_exists():
            self._verbose_win.lift()
            return
        self._verbose_win = tk.Toplevel(self)
        self._verbose_win.title("Verbose Console")
        self._verbose_win.geometry("800x600")
        self._verbose_win.configure(bg=theme.BG)
        self._verbose_text = tk.Text(self._verbose_win, bg=theme.BG, fg=theme.FG2, font=FONT_MONO, wrap="word", relief="flat", highlightthickness=0, state="disabled")
        scrollbar = ttk.Scrollbar(self._verbose_win, command=self._verbose_text.yview)
        self._verbose_text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self._verbose_text.pack(side="left", fill="both", expand=True, padx=10, pady=10)

    def _drain_ui_queue(self):
        while True:
            try:
                kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self._log_write(*payload)
            elif kind == "status":
                self._status_var.set(payload)
            elif kind == "overall":
                self._prog_overall.configure(value=payload * 100)
            elif kind == "queue":
                self._build_queue_rows(payload)
            elif kind == "item_status":
                self._update_item_status(*payload)
            elif kind == "item_progress":
                self._update_item_progress(*payload)
            elif kind == "item_failure":
                self._update_item_failure(*payload)
            elif kind == "verbose" and hasattr(self, "_verbose_text") and self._verbose_win.winfo_exists():
                self._verbose_text.configure(state="normal")
                self._verbose_text.insert("end", payload + "\n")
                self._verbose_text.configure(state="disabled")
                self._verbose_text.see("end")
            elif kind == "report_path":
                self._last_report_path = str(payload)
            elif kind == "done":
                self._done(payload)
        self._update_runtime_stats()
        self.after(50, self._drain_ui_queue)

    def _relaunch_as_admin(self) -> bool:
        if not sys.platform.startswith("win"):
            messagebox.showerror("Elevation Not Supported", "Administrator relaunch is only supported on Windows.")
            return False
        try:
            import ctypes

            executable, parameters = build_windows_elevation_command(__file__)
            rc = ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                executable,
                parameters,
                None,
                1,
            )
            if rc <= 32:
                raise OSError(f"ShellExecuteW failed with code {rc}")
            return True
        except Exception as exc:
            messagebox.showerror("Elevation Failed", f"Could not relaunch as Administrator:\n{exc}")
            return False

    def _prompt_uac_relaunch(self, detail: str) -> None:
        if self._is_elevated:
            messagebox.showwarning("Permission Denied", detail + "\n\nAlready elevated. Check Job History > Inspect File Lock.")
            return
        if self._thread is not None and self._thread.is_alive():
            messagebox.showwarning("Permission Denied", detail + "\n\nFinish or cancel this session before relaunching.")
            return
        if not sys.platform.startswith("win"):
            messagebox.showerror("Permission Error", detail)
            return
        message = (
            "A permission error occurred while accessing files.\n\n"
            f"{detail}\n\n"
            "Relaunch ForensicPack as Administrator?"
        )
        if not messagebox.askyesno("Permission Denied", message):
            return
        if self._relaunch_as_admin():
            self._status_var.set("Relaunching as Administrator ...")
            self.after(150, self.destroy)

    def _manual_uac_relaunch(self) -> None:
        if self._is_elevated:
            messagebox.showinfo("Administrator", "ForensicPack is already running elevated.")
            return
        if self._thread is not None and self._thread.is_alive():
            messagebox.showwarning("Session Running", "Finish or cancel the current session before relaunching.")
            return
        if self._relaunch_as_admin():
            self._status_var.set("Relaunching as Administrator ...")
            self.after(150, self.destroy)

    def _update_item_status(self, idx: int, state: str):
        if idx >= len(self._queue_rows):
            return
        row = self._queue_rows[idx]
        status_lbl = row["status_lbl"]
        phase_lbl = row["phase_lbl"]
        pb = row["progress"]
        row["state"] = state
        if state == "running":
            self._running_jobs.add(idx)
            status_lbl.config(text="RUNNING", fg=theme.ACCENT)
            phase_lbl.config(text="running", fg=theme.ACCENT)
            row["failure_reason"] = ""
            row["start_time"] = time.monotonic()
            row.pop("phase_sample", None)
        elif state == "done":
            self._running_jobs.discard(idx)
            status_lbl.config(text="DONE", fg=theme.GREEN)
            phase_lbl.config(text="done", fg=theme.GREEN)
            pb.config(style="Green.Horizontal.TProgressbar", value=100)
            row["failure_reason"] = ""
        elif state == "warning":
            self._running_jobs.discard(idx)
            status_lbl.config(text="WARN", fg=theme.YELLOW)
            phase_lbl.config(text="completed with warning", fg=theme.YELLOW)
            pb.config(style="Yellow.Horizontal.TProgressbar", value=100)
        elif state == "error":
            self._running_jobs.discard(idx)
            status_lbl.config(text="FAILED", fg=theme.RED)
            phase_lbl.config(text="failed", fg=theme.RED)
            pb.config(style="Red.Horizontal.TProgressbar")
        elif state == "skipped":
            self._running_jobs.discard(idx)
            status_lbl.config(text="SKIPPED", fg=theme.YELLOW)
            phase_lbl.config(text="skipped", fg=theme.YELLOW)
            pb.config(style="Yellow.Horizontal.TProgressbar", value=100)
            if not str(row.get("failure_reason", "")).strip():
                row["failure_reason"] = "Job skipped by operator or policy."
        elif state == "cancelled":
            self._running_jobs.discard(idx)
            status_lbl.config(text="CANCEL", fg=theme.YELLOW)
            phase_lbl.config(text="cancelled", fg=theme.YELLOW)
            pb.config(style="Yellow.Horizontal.TProgressbar")
            if not str(row.get("failure_reason", "")).strip():
                row["failure_reason"] = "Job cancelled by operator."
        phase_lbl.grid_remove()
        status_lbl.grid_configure(rowspan=2)
        if state in {"done", "warning", "error", "skipped", "cancelled"}:
            skip_btn = row.get("skip_btn")
            if isinstance(skip_btn, tk.Button):
                skip_btn.config(text="Skip")
        self._sync_why_button_state(row)
        self._sync_skip_button_state(row)
        self._refresh_queue_filter_counts()
        self._apply_queue_filter()

    def _update_item_failure(self, idx: int, reason: str):
        if idx >= len(self._queue_rows):
            return
        row = self._queue_rows[idx]
        row["failure_reason"] = reason
        phase_lbl = row.get("phase_lbl")
        if isinstance(phase_lbl, tk.Label):
            state = str(row.get("state", ""))
            if state == "warning":
                phase_lbl.config(text="warning (see Why)", fg=theme.YELLOW)
            elif state == "error":
                phase_lbl.config(text="failed (see Why)", fg=theme.RED)
        self._sync_why_button_state(row)

    def _update_item_progress(self, idx: int, fraction: float, phase: str):
        if idx >= len(self._queue_rows):
            return
        row = self._queue_rows[idx]
        status_lbl = row["status_lbl"]
        phase_lbl = row["phase_lbl"]
        pb = row["progress"]
        friendly_phase = friendly_phase_label(phase, self._current_run_mode())
        now = time.monotonic()
        sample = row.get("phase_sample")
        if sample is None or sample[0] != phase or fraction < sample[2]:
            sample = (phase, now, fraction)
            row["phase_sample"] = sample
        eta_secs = phase_eta_seconds(now - sample[1], sample[2], fraction)
        if eta_secs is not None and eta_secs >= 1.0:
            friendly_phase = f"{friendly_phase} (~{format_duration(eta_secs)} phase)"
        color = {"failed": theme.RED, "done": theme.GREEN}.get(phase, theme.FG2)
        phase_lbl.config(text=friendly_phase, fg=color)
        if phase not in {"queued", "running", "done"} and row["state"] in {"queued", "running"}:
            status_lbl.grid_configure(rowspan=1)
            phase_lbl.grid()
        pb.config(mode="determinate", value=fraction * 100)
        self._current_phase = friendly_phase_label(phase, self._current_run_mode())
        if fraction > 0 and status_lbl.cget("text") == "Queued":
            status_lbl.config(text="RUNNING", fg=theme.ACCENT)
            row["state"] = "running"
            if row.get("start_time") is None:
                row["start_time"] = time.monotonic()
            self._sync_skip_button_state(row)
            self._refresh_queue_filter_counts()

    def _callbacks(self) -> JobCallbacks:
        return JobCallbacks(
            log_cb=lambda message, colour=None: self._ui_queue.put(("log", (f"[{self._time()}] {message}", colour or theme.FG))),
            progress_overall_cb=lambda fraction: self._ui_queue.put(("overall", fraction)),
            progress_case_cb=lambda _fraction: None,
            status_cb=lambda text: self._ui_queue.put(("status", text)),
            queue_cb=lambda items: self._ui_queue.put(("queue", items)),
            item_status_cb=lambda idx, state: self._ui_queue.put(("item_status", (idx, state))),
            item_progress_cb=lambda idx, fraction, phase: self._ui_queue.put(("item_progress", (idx, fraction, phase))),
            item_failure_cb=lambda idx, reason: self._ui_queue.put(("item_failure", (idx, reason))),
            verbose_cb=lambda text: self._ui_queue.put(("verbose", text)),
            report_path_cb=lambda path: self._ui_queue.put(("report_path", path)),
        )

    def _time(self):
        import datetime as dt

        return dt.datetime.now().strftime("%H:%M:%S")

    def _build_config(
        self,
        algorithms: list[str],
        case_metadata: dict[str, str] | None,
        selected_item_names: list[str] | None,
    ) -> JobConfig:
        fields = self._pack_fields(algorithms)
        pack = self._current_run_mode() == "pack"
        source = Path(self._src_var.get())
        output = Path(self._dst_var.get())
        temp = self._verify_temp_var.get().strip() if fields.verification_temp else ""
        db = self._state_db_var.get().strip() if pack else ""
        return JobConfig(
            source_dir=source,
            output_dir=output,
            scan_error_mode="strict",
            exclude_generated_outputs=selected_item_names is None and source.resolve() == output.resolve(),
            archive_fmt=self._fmt_var.get(),
            compress_level_label=self._level_var.get(),
            split_enabled=fields.split_size,
            # Inactive volume sizes are part of existing packaging resume keys.
            split_size_str=self._split_size_var.get() if pack else "",
            hash_algorithms=algorithms,
            password=(self._pw_var.get().strip() or None) if fields.seven_zip else None,
            delete_source=fields.source_deletion and self._delete_src_var.get(),
            skip_existing=fields.skip_existing and self._skip_existing_var.get(),
            case_metadata=case_metadata if pack and self._use_metadata_var.get() else None,
            threads=self._threads_var.get() if pack else 1,
            scan_mode="fast" if self._fast_scan_var.get() else "deterministic",
            archive_hash_mode="skip" if (not algorithms or self._skip_archive_hash_var.get()) else "always",
            thread_strategy="auto" if self._auto_threads_var.get() else "fixed",
            progress_interval_ms=max(0, int(self._progress_interval_var.get())) if pack else 200,
            resume_enabled=pack and self._resume_var.get(),
            dry_run=pack and self._dry_run_var.get(),
            state_db_path=Path(db) if db else None,
            verify_temp_dir=Path(temp) if temp else None,
            report_json=self._report_json_var.get(),
            embed_manifest_in_archive=self._embed_manifest_in_archive_var.get(),
            selected_item_names=selected_item_names if pack else None,
            hash_threads=max(1, int(self._hash_threads_var.get())) if fields.hashing else 1,
        )

    def _confirm_session_summary(self, config: JobConfig) -> bool:
        summary = build_run_summary(config)
        return messagebox.askokcancel("Session Summary", summary)

    def _confirm_destructive_action(self, config: JobConfig) -> bool:
        if not requires_destructive_confirmation(config):
            return True
        value = simpledialog.askstring(
            "Confirm Destructive Action",
            "Delete source is enabled.\nType DELETE to continue.",
            parent=self,
        )
        if not validate_destructive_confirmation(value):
            messagebox.showwarning("Confirmation Required", "Run cancelled. DELETE confirmation did not match.")
            return False
        return True

    def _collect_settings_payload(self) -> dict[str, object]:
        def saved_number(variable: tk.IntVar, fallback: int) -> int:
            # A partially edited spinbox can become disabled before settings are saved.
            try:
                return variable.get()
            except (tk.TclError, ValueError):
                return fallback

        hashes = self._selected_hash_algorithms()
        recent_sources = push_recent_value(self._settings.get("recent_sources", []), self._src_var.get().strip())
        recent_outputs = push_recent_value(self._settings.get("recent_outputs", []), self._dst_var.get().strip())
        return {
            "source_dir": self._src_var.get().strip(),
            "output_dir": self._dst_var.get().strip(),
            "run_mode": self._current_run_mode(),
            "selected_preset": self._preset_var.get() if hasattr(self, "_preset_var") else "Custom",
            "archive_fmt": self._fmt_var.get(),
            "compress_level_label": self._level_var.get(),
            "hash_algorithms": hashes,
            "threads": saved_number(self._threads_var, 4),
            "auto_threads": bool(self._auto_threads_var.get()),
            "split_enabled": bool(self._split_enabled.get()),
            "split_size_str": self._split_size_var.get().strip(),
            "delete_source": bool(self._delete_src_var.get()),
            "skip_existing": bool(self._skip_existing_var.get()),
            "resume_enabled": bool(self._resume_var.get()),
            "dry_run": bool(self._dry_run_var.get()),
            "scan_mode": "fast" if self._fast_scan_var.get() else "deterministic",
            "archive_hash_mode": "skip" if (hashes and self._skip_archive_hash_var.get()) else "always",
            "thread_strategy": "auto" if self._auto_threads_var.get() else "fixed",
            "progress_interval_ms": saved_number(self._progress_interval_var, 200),
            "state_db_path": self._state_db_var.get().strip(),
            "verify_temp_dir": self._verify_temp_var.get().strip(),
            "report_json": bool(self._report_json_var.get()),
            "embed_manifest_in_archive": bool(self._embed_manifest_in_archive_var.get()),
            "hash_threads": max(1, saved_number(self._hash_threads_var, 4)),
            "use_metadata": bool(self._use_metadata_var.get()),
            "metadata_examiner": self._meta_vars["Examiner"].get(),
            "metadata_case_id": self._meta_vars["Case ID"].get(),
            "metadata_evidence_id": self._meta_vars["Evidence ID"].get(),
            "metadata_notes": self._meta_vars["Notes"].get(),
            "recent_sources": recent_sources,
            "recent_outputs": recent_outputs,
        }

    def _save_current_settings(self):
        self._settings = _settings = self._collect_settings_payload()
        save_gui_settings(_settings)
        self._refresh_recent_path_menu("source")
        self._refresh_recent_path_menu("output")

    def _update_last_report_path(self):
        output_text = self._dst_var.get().strip()
        if not output_text:
            return
        output_path = Path(output_text)
        if not output_path.exists():
            return
        candidates = sorted(output_path.glob("ForensicPack_Report_*.txt"), key=lambda item: item.stat().st_mtime)
        if candidates:
            self._last_report_path = str(candidates[-1])
            self._last_output_dir = str(output_path)

    def _update_completion_summary_state(self) -> None:
        counts = summarize_completion([str(row["state"]) for row in self._queue_rows])
        self._last_completion_summary = (
            f"{counts['total']} item(s) processed: "
            f"{counts['success']} success, "
            f"{counts['warning']} warning, "
            f"{counts['failed']} failed, "
            f"{counts['skipped']} skipped, "
            f"{counts['cancelled']} cancelled."
        )
        issue_lines: list[str] = []
        for row in self._queue_rows:
            state = str(row.get("state", ""))
            reason = str(row.get("failure_reason", "")).strip()
            if state in {"warning", "error", "skipped", "cancelled"} and reason:
                issue_lines.append(f"{row.get('name', 'Item')}: {reason}")
        self._last_issue_lines = issue_lines

    def _start(self):
        if not self._src_var.get().strip() or not self._dst_var.get().strip():
            messagebox.showerror("Missing Paths", "Please select both input and output/report folders.")
            return
        if any(path != path.strip() for path in (self._src_var.get(), self._dst_var.get())):
            messagebox.showerror("Ambiguous path", "Choose paths without leading or trailing spaces.", parent=self)
            return
        source_dir = Path(self._src_var.get())
        mode = self._current_run_mode()
        if mode == "pack" and not source_dir.is_dir():
            messagebox.showerror("Invalid Source", f"Source folder not found:\n{source_dir}")
            return
        if mode == "verify" and not source_dir.exists():
            messagebox.showerror("Invalid Input", f"Verify input not found:\n{source_dir}")
            return
        algorithms = self._selected_hash_algorithms()

        case_metadata = None
        if mode == "pack" and self._use_metadata_var.get():
            case_metadata = {key: value.get() for key, value in self._meta_vars.items()}

        try:
            selected_item_names = self._resolved_selected_items(source_dir) if mode == "pack" else None
        except (OSError, ValueError) as exc:
            messagebox.showerror("Selection changed", failure_detail("Selection", exc, source_dir), parent=self)
            return
        if selected_item_names is not None and not selected_item_names:
            messagebox.showerror("No Items Selected", "No selected items are currently available in source.")
            return
        try:
            config = self._build_config(algorithms, case_metadata, selected_item_names)
        except (OSError, ValueError, RuntimeError) as exc:
            messagebox.showerror("Invalid configuration", failure_detail("Preflight", exc, source_dir), parent=self)
            return
        if not self._confirm_preflight(config):
            return
        self._save_current_settings()
        self._last_pack_paths = (config.source_dir.resolve(), config.output_dir.resolve()) if mode == "pack" else None
        self._last_report_path = ""
        self._build_queue_rows([])
        self._queue_message.configure(text="Preparing the queue…", fg=theme.FG2)
        self._run_hint_lbl.configure(text="")

        performance = self._performance_panel.begin() if mode == "pack" else None
        self._token = CancellationToken(performance=performance)
        self._running_jobs.clear()
        self._run_started_at = time.monotonic()
        self._current_phase = "startup"
        self._set_mutable_controls_enabled(False)
        self._start_btn.config(state="disabled")
        self._cancel_btn.config(state="normal")
        self._cancel_btn.pack(side="right", after=self._start_btn, padx=8)
        self._prog_overall.config(value=0)
        self._last_elapsed_seconds = 0.0
        self._last_completion_summary = ""
        self._last_issue_lines = []
        self._status_var.set("Running")
        if self._completion_win is not None and self._completion_win.winfo_exists():
            self._completion_win.destroy()
            self._completion_win = None

        def _worker():
            stopped = None
            try:
                if mode == "verify":
                    run_verify_session(
                        verify_input=config.source_dir,
                        output_dir=config.output_dir,
                        callbacks=self._callbacks(),
                        hash_algorithms=algorithms,
                        report_json=config.report_json,
                        token=self._token,
                    )
                else:
                    run_session(config, self._callbacks(), self._token)
            except DriveHealthStop as exc:
                stopped = failure_detail("Drive health", exc, config.source_dir)
                self._ui_queue.put(("log", (f"[{self._time()}] [DRIVE STOP] {stopped}", theme.RED)))
            except Exception as exc:
                phase = "Verification" if mode == "verify" else "Packaging"
                stopped = _SessionFailure(failure_detail(phase, exc, config.source_dir), is_permission_error(exc))
                code = "PERMISSION" if stopped.permission else "FATAL"
                self._ui_queue.put(("log", (f"[{self._time()}] [{code}] {stopped.message}", theme.RED)))
            finally:
                self._ui_queue.put(("done", stopped))

        self._thread = threading.Thread(target=_worker, daemon=True)
        self._thread.start()

    def _done(self, stopped=None):
        self._performance_panel.finish()
        self._set_mutable_controls_enabled(True)
        self._start_btn.config(state="normal")
        self._cancel_btn.config(state="disabled")
        self._cancel_btn.pack_forget()
        self._disable_all_skip_buttons()
        self._current_phase = "complete"
        self._run_started_at = None
        if isinstance(stopped, _SessionFailure):
            self._current_phase = "failed"
            self._status_var.set("Failed • Review exceptions")
            self._queue_message.configure(text="Session failed.", fg=theme.RED)
            self._run_hint_lbl.configure(text="Open Exceptions for details.")
            self._last_pack_paths = None
            if stopped.permission:
                self._prompt_uac_relaunch(stopped.message)
            else:
                messagebox.showerror("Session failed", stopped.message, parent=self)
            return
        if stopped:
            self._current_phase = "stopped"
            self._status_var.set("Stopped • Drive health")
            self._queue_message.configure(text="Packaging stopped before processing.")
            self._run_hint_lbl.configure(text="Review the source and destination in Drive Health Center.")
            self._last_pack_paths = None
            messagebox.showwarning("Packaging stopped", stopped, parent=self)
            return
        if self._last_report_path:
            self._last_output_dir = self._dst_var.get().strip()
        self._update_completion_summary_state()
        outcome = self._session_outcome()
        self._current_phase = outcome.removeprefix("Session ")
        self._status_var.set("Ready" if outcome == "Session complete" else outcome)
        self._notify_completion()
        self._show_completion_summary_dialog()

    def _notify_completion(self):
        """Sends a Windows toast notification on completion."""
        if sys.platform != "win32":
            return
        try:
            counts = summarize_completion([str(row["state"]) for row in self._queue_rows])
            msg = (f"{counts['success']} passed, {counts['warning']} warnings, {counts['failed']} failed, "
                   f"{counts['skipped']} skipped, {counts['cancelled']} cancelled.")
            # Use powershell for 0-dependency toast notification
            ps_cmd = (
                f'[void][reflection.assembly]::LoadWithPartialName("System.Windows.Forms");'
                f'$t = New-Object System.Windows.Forms.NotifyIcon;'
                f'$t.Icon = [System.Drawing.SystemIcons]::Information;'
                f'$t.Visible = $true;'
                f'$t.ShowBalloonTip(5000, "ForensicPack · {self._session_outcome()}", "{msg}", [System.Windows.Forms.ToolTipIcon]::Info);'
                f'Sleep 5;$t.Dispose()'
            )
            subprocess.Popen(["powershell", "-Command", ps_cmd], creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception:
            pass

    def _toggle_theme(self):
        theme.toggle_theme()
        self._refresh_ui_colors()
        self._save_current_settings()

    def _refresh_ui_colors(self):
        design.defaults(self)
        self._apply_style()
        design.recolor(self)
        if hasattr(self, "workspace"):
            self.workspace.colors()
            self.workspace.draw()
        self._apply_queue_filter()
        self._route.draw()

    def _cancel(self):
        if self._token:
            self._token.request_cancel()
        self._cancel_btn.config(state="disabled")
        self._disable_all_skip_buttons()
        self._ui_queue.put(("log", (f"[{self._time()}] [CANCEL] Waiting for active workers to release their own temporary outputs.", theme.YELLOW)))
        self._status_var.set("Cancelling")

    def on_close(self):
        review = getattr(self, "_review_center", None)
        if review and review.winfo_exists() and review.worker:
            review.lift()
            messagebox.showinfo("Action in progress", "Finish the active action before closing.", parent=review)
            return
        if getattr(self, "transfer_session", None) and self.transfer_session.running:
            messagebox.showinfo("Transfer in progress", "Wait for the transfer and readback to finish before closing.", parent=self)
            return
        history = getattr(self, "_history_window", None)
        history_busy = history and history.winfo_exists() and history.worker and history.worker.is_alive()
        intake = getattr(self, "_intake_window", None)
        if intake and intake.winfo_exists() and intake.busy():
            messagebox.showinfo("Session Running", "Cancel or finish the active Evidence Intake task before closing.")
            return
        if (self._thread and self._thread.is_alive()) or history_busy:
            if not messagebox.askyesno("Exit", "Cancel active tasks and exit after cleanup?"):
                return
            if self._token:
                self._token.request_cancel()
            if history_busy:
                history.closing = True
                history.cancel()
            self._status_var.set("Cancelling before exit")
            self.after(100, self._finish_close)
            return
        self.destroy()

    def _finish_close(self):
        history = getattr(self, "_history_window", None)
        history_busy = history and history.worker and history.worker.is_alive()
        if (self._thread and self._thread.is_alive()) or history_busy:
            self.after(100, self._finish_close)
        else:
            self.destroy()

