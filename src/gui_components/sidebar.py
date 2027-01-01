"""Persistent desktop navigation, with a narrow mode for laptop windows."""
import tkinter as tk

from gui_components.design import FACE, BODY, SMALL, STRONG
from gui_components.icons import glyph
from gui_components.themes import theme


def hint(widget, caption):
    """Name an icon on pointer hover or keyboard focus."""
    def hide(_event=None):
        if timer := getattr(widget, "_caption_timer", None):
            widget.after_cancel(timer)
            widget._caption_timer = None
        if popup := getattr(widget, "_caption_popup", None):
            popup.destroy()
            widget._caption_popup = None

    def show():
        widget._caption_timer = None
        text = caption() if callable(caption) else caption
        if not text or not widget.winfo_ismapped():
            return
        popup = widget._caption_popup = tk.Toplevel(widget)
        popup.overrideredirect(True)
        tk.Label(popup, text=text, bg=theme.WHITE, fg=theme.BG, font=SMALL, padx=8, pady=4).pack()
        popup.update_idletasks()
        x = min(widget.winfo_rootx(), widget.winfo_screenwidth() - popup.winfo_reqwidth() - 4)
        y = widget.winfo_rooty() + widget.winfo_height() + 3
        if y + popup.winfo_reqheight() > widget.winfo_screenheight():
            y = widget.winfo_rooty() - popup.winfo_reqheight() - 3
        popup.geometry(f"+{max(x, 0)}+{max(y, 0)}")

    def schedule(_event):
        hide()
        widget._caption_timer = widget.after(450, show)

    for event in ("<Enter>", "<FocusIn>"):
        widget.bind(event, schedule, add="+")
    for event in ("<Leave>", "<FocusOut>", "<ButtonPress>", "<Unmap>", "<Destroy>"):
        widget.bind(event, hide, add="+")


def set_icon(widget, name, color, size=17):
    key = (name, color, size)
    if getattr(widget, "_icon_key", None) != key:
        widget.glyph = glyph(widget, *key)
        widget.configure(image=widget.glyph, compound="left")
        widget._icon_key = key


class Sidebar(tk.Frame):
    def __init__(self, app, actions, *, settings_command):
        super().__init__(app, bg=theme.get_color("RAIL"))
        self.pack(side="left", fill="y")
        self.app = app
        self.active = ""
        self.compact = False
        self.user_choice = False
        self.buttons = {}
        self._last_size = None
        self.rail_width = max(182, app.tk.call("font", "measure", STRONG, "Operations center") + 49)
        bg = self.cget("bg")
        tk.Frame(self, width=1, bg=theme.get_color("RULE")).pack(side="right", fill="y")
        self.head = tk.Frame(self, bg=bg, height=70)
        self.head.pack(fill="x")
        self.head.pack_propagate(False)
        self.brand = tk.Label(self.head, bg=bg, fg=theme.WHITE, font=(FACE, 14, "bold"),
                              text=" ForensicPack", anchor="w", bd=0)
        set_icon(self.brand, "logo", theme.ACCENT, 29)
        self.brand.pack(side="left", padx=(16, 0))
        self.collapse = self._button(self.head, self.toggle)
        self.collapse.pack(side="right", padx=(0, 9))
        hint(self.collapse, lambda: "Expand sidebar" if self.compact else "Collapse sidebar")

        for title, action in actions:
            if title == "Drive health":
                tk.Frame(self, height=1, bg=theme.get_color("RULE")).pack(fill="x", padx=17, pady=12)
            button = self._button(self, action)
            button.pack(fill="x", padx=10, pady=1)
            hint(button, lambda name=title: name if self.compact else "")
            self.buttons[title] = button

        self.tools = tk.Frame(self, bg=bg)
        self.tools.pack(side="bottom", fill="x", pady=(3, 8))
        self.help = self._button(self.tools, app._open_help)
        self.settings = self._button(self.tools, settings_command)
        self.mode = app._theme_btn = self._button(self.tools, app._toggle_theme)
        hint(self.help, "Help   F1")
        hint(self.settings, "Settings")
        hint(self.mode, lambda: "Light mode" if theme.current_theme_name == "dark" else "Dark mode")
        self.meta = tk.Label(self, font=SMALL, bg=bg, fg=theme.YELLOW if app._is_elevated else theme.FG2)
        self.meta.pack(side="bottom", fill="x", padx=8)
        self.rule = tk.Frame(self, height=1, bg=theme.get_color("RULE"))
        self.rule.pack(side="bottom", fill="x", padx=16, pady=7)
        self.live = tk.Label(self, bg=bg, fg=theme.FG2, justify="left", wraplength=self.rail_width, font=SMALL)
        hint(self.live, lambda: self.notice if self.compact else "")
        self.notice = ""
        self._layout(max(800, app.winfo_screenheight()-90))
        app.bind("<Configure>", self._resize, add="+")

    def _button(self, parent, command):
        return tk.Button(parent, command=command, bg=self.cget("bg"), bd=0, relief="flat",
                         takefocus=True, cursor="hand2", padx=8, pady=7,
                         highlightthickness=1, highlightcolor=theme.ACCENT)

    def _resize(self, event):
        if event.widget != self.app or event.width < 300:
            return
        if not self.user_choice:
            self.compact = event.width < 1140
        self._layout(event.height)

    def toggle(self):
        self.user_choice = True
        self.compact = not self.compact
        self._layout(self.app.winfo_height())

    def _layout(self, height):
        # A manual choice is retained across page changes and window resizes.
        line = self.app.tk.call("font", "metrics", BODY, "-linespace")
        count = len(self.buttons)
        reserved = 268 if self.compact else 238
        padding = max(1, min(10, ((height - reserved) // count - max(line, 18) - 4) // 2))
        key = self.compact, padding, height >= 720
        if key == self._last_size:
            return
        self._last_size = key
        self.head.configure(height=70 if height >= 720 else 54)
        self.brand.pack_forget()
        self.collapse.pack_forget()
        if self.compact:
            self.collapse.pack(expand=True)
        else:
            self.brand.pack(side="left", padx=(16, 0))
            self.collapse.pack(side="right", padx=(0, 8))
        for title, button in self.buttons.items():
            button.configure(text="" if self.compact else "   " + title, anchor="center" if self.compact else "w",
                             width=36 if self.compact else self.rail_width, pady=padding,
                             height=18 + 2*padding if self.compact else 0)
        for widget, name in ((self.help, "Help"), (self.settings, "Settings"), (self.mode, "")):
            widget.pack_forget()
            icon_only = self.compact or not name
            widget.configure(text="" if icon_only else "  " + name, font=SMALL, pady=5,
                             width=32 if icon_only else 0, height=28 if icon_only else 0)
            widget.pack(side="top" if self.compact else "left", expand=True)
        version = self.app.title().partition(" v")[2]
        role = "Administrator" if self.app._is_elevated else "Standard user"
        self.meta.configure(text=("Admin" if self.app._is_elevated else "") if self.compact
                            else f"{role}     v{version}")
        self.status(self.notice, self.live.cget("fg"))
        self.colors(self.active)

    def status(self, text, color):
        self.notice = text
        if text:
            self.live.configure(text="●" if self.compact else text, fg=color)
            if not self.live.winfo_manager():
                self.live.pack(side="bottom", fill="x", padx=7)
        elif self.live.winfo_manager():
            self.live.pack_forget()

    def colors(self, active):
        self.active = active
        bg = theme.get_color("RAIL")
        for button, name in ((self.mode, "sun" if theme.current_theme_name == "dark" else "moon"),
                             (self.help, "help"), (self.settings, "settings"), (self.collapse, "sidebar")):
            set_icon(button, name, theme.FG2)
            button.configure(bg=bg, fg=theme.FG2, highlightbackground=bg, activebackground=theme.BG3,
                             activeforeground=theme.WHITE)
        for title, button in self.buttons.items():
            chosen = title == active
            fill = theme.get_color("TINT") if chosen else bg
            set_icon(button, title, theme.ACCENT if chosen else theme.FG2, 18)
            button.configure(font=STRONG if chosen else BODY, bg=fill, highlightbackground=fill,
                             fg=theme.WHITE if chosen else theme.FG, activebackground=theme.BG3,
                             activeforeground=theme.WHITE)
