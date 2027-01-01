"""Desktop preferences and offline project information."""
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

from app_metadata import APP_AUTHOR, APP_NAME, APP_VERSION, DEVELOPER_URL, REPOSITORY_URL
from gui_assets import resolve_gui_asset_path
from gui_components import design
from gui_components.icons import glyph
from gui_components.sidebar import hint
from gui_components.themes import theme


class ProjectLinks(ttk.Frame):
    """The two fixed GitHub destinations never include workspace or case data."""

    def __init__(self, parent, *, full=False):
        super().__init__(parent)
        self.credit = ttk.Label(self, text="Developed by", style="Muted.TLabel")
        self.credit.pack(side="left")
        self.developer = self._link(APP_AUTHOR, DEVELOPER_URL)
        self.developer.pack(side="left")
        self.repository = self._link(REPOSITORY_URL.removeprefix("https://") if full else "Repository",
                                     REPOSITORY_URL)
        self.repository.pack(side="right", padx=(12, 0))
        if full:
            self.bind("<Configure>", self._fit_repository)
        self._refresh_icon()
        self.bind("<<ThemeChanged>>", self._refresh_icon)

    def _fit_repository(self, event):
        width = sum(w.winfo_reqwidth() for w in (self.credit, self.developer, self.repository)) + 12
        if event.width < width:
            self.repository.pack_configure(side="bottom", before=self.credit, anchor="w", padx=0)
        else:
            self.repository.pack_configure(side="right", after=self.developer, padx=(12, 0))

    def _refresh_icon(self, _event=None):
        self.arrow = glyph(self, "external", theme.ACCENT, 14)
        self.repository.configure(image=self.arrow, compound="right")

    def _link(self, label, url):
        button = ttk.Button(self, text=label, style="Link.Quiet.TButton", cursor="hand2",
                            command=lambda: self._open(url))
        def activate(_event):
            button.invoke()
            return "break"

        button.bind("<Return>", activate)
        hint(button, url)
        return button

    def _open(self, url):
        try:
            if webbrowser.open_new_tab(url):
                return
        except (webbrowser.Error, OSError):
            pass
        parent = self.winfo_toplevel()
        if messagebox.askyesno("GitHub", f"Could not open a browser. Copy this link?\n\n{url}", parent=parent):
            try:
                self.clipboard_clear()
                self.clipboard_append(url)
            except tk.TclError:
                messagebox.showerror("GitHub", "Clipboard unavailable.", parent=parent)


class SettingsWindow(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app)
        self.title(f"{APP_NAME} — Settings")
        self.transient(app)
        self.geometry(f"760x{min(650, self.winfo_screenheight() - 90)}")
        self.minsize(540, 360)
        self.bind("<Escape>", lambda _: self.destroy())
        self._reset_timer = None

        pane = ttk.Frame(self, padding=(24, 20))
        pane.pack(fill="both", expand=True)
        heading = ttk.Frame(pane)
        heading.pack(fill="x")
        ttk.Label(heading, text="Settings", style="Title.TLabel").pack(side="left")
        ttk.Label(heading, text=f"{APP_NAME} v{APP_VERSION}", style="Muted.TLabel").pack(side="right")
        self.links = ProjectLinks(pane, full=True)
        self.links.pack(fill="x", pady=(4, 12))

        tk.Frame(pane, height=1, bg=theme.get_color("RULE")).pack(fill="x")
        row = ttk.Frame(pane)
        row.pack(fill="x", pady=12)
        ttk.Label(row, text="Appearance", style="Heading.TLabel").pack(side="left")
        self.appearance = tk.StringVar(self, theme.current_theme_name)
        self.modes = {}
        for name in ("light", "dark"):
            radio = ttk.Radiobutton(row, text=name.title(), variable=self.appearance, value=name,
                                    command=self._change_theme)
            radio.pack(side="right", padx=(10, 0))
            self.modes[name] = radio
        self.bind("<<ThemeChanged>>", self._sync_theme)
        tk.Frame(pane, height=1, bg=theme.get_color("RULE")).pack(fill="x")

        try:
            self.license_text = resolve_gui_asset_path("LICENSE.txt").read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            self.license_text = ""
        title, _, body = self.license_text.partition("\n\n")
        bar = ttk.Frame(pane)
        bar.pack(fill="x", pady=(10, 6))
        ttk.Label(bar, text=title or "MIT License", style="Heading.TLabel").pack(side="left")
        self.copy = ttk.Button(bar, text="Copy license", style="Quiet.TButton", command=self._copy_license)
        self.copy.pack(side="right")
        if not body:
            self.copy.state(["disabled"])
            body = "License unavailable. See LICENSE.txt in the repository."

        ttk.Button(pane, text="Close", command=self.destroy).pack(side="bottom", anchor="e", pady=(14, 0))
        panel = ttk.Frame(pane)
        panel.pack(fill="both", expand=True)
        panel.rowconfigure(0, weight=1)
        panel.columnconfigure(0, weight=1)
        self.license = tk.Text(panel, wrap="word", bg=theme.BG2, fg=theme.FG, font=design.BODY,
                               bd=0, relief="flat", padx=16, pady=14, highlightthickness=1,
                               highlightbackground=theme.get_color("RULE"), highlightcolor=theme.ACCENT)
        self.license.grid(row=0, column=0, sticky="nsew")
        design.scrollbars(self.license)
        # Let Tk wrap the paragraphs to the window. Copy preserves the original line endings.
        self.license.insert("1.0", "\n\n".join(p.replace("\n", " ") for p in body.strip().split("\n\n")))
        self.license.tag_configure("notice", font=design.STRONG, foreground=theme.WHITE)
        self.license.tag_add("notice", "1.0", "1.end")
        self.license.configure(state="disabled")

    def _change_theme(self):
        if self.appearance.get() != theme.current_theme_name:
            self.master._toggle_theme()

    def _sync_theme(self, event):
        if event.widget is self:
            self.appearance.set(theme.current_theme_name)

    def _copy_license(self):
        try:
            self.clipboard_clear()
            self.clipboard_append(self.license_text)
        except tk.TclError:
            self.copy.configure(text="Copy failed")
        else:
            self.copy.configure(text="Copied")
        if self._reset_timer:
            self.after_cancel(self._reset_timer)
        self._reset_timer = self.after(1600, self._reset_copy)

    def _reset_copy(self):
        self._reset_timer = None
        self.copy.configure(text="Copy license")

    def destroy(self):
        if self._reset_timer:
            self.after_cancel(self._reset_timer)
        super().destroy()


def open_settings(app):
    win = getattr(app, "_settings_window", None)
    if win is None or not win.winfo_exists():
        win = app._settings_window = SettingsWindow(app)
    win.deiconify()
    win.lift()
    win.focus_set()
