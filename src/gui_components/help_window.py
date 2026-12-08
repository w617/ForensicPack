"""Searchable local help and reusable context buttons."""
import tkinter as tk
from tkinter import ttk

from help_content import TOPICS, search_topics, topic_text


class HelpWindow(tk.Toplevel):
    def __init__(self, parent, topic=None, selected=None):
        super().__init__(parent)
        self.title("ForensicPack — Help Center")
        self.geometry("810x500")
        self.minsize(580, 340)
        self.transient(parent)
        self.query = tk.StringVar()
        self.selected_value = selected
        self.context_topic = topic
        header = ttk.Frame(self, padding=10)
        header.pack(fill="x")
        ttk.Label(header, text="Search offline help:").pack(side="left")
        self.entry = ttk.Entry(header, textvariable=self.query)
        self.entry.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(header, text="Close", command=self.destroy).pack(side="right")
        panel = ttk.Panedwindow(self, orient="horizontal")
        panel.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        left = ttk.Frame(panel)
        right = ttk.Frame(panel)
        panel.add(left, weight=1)
        panel.add(right, weight=3)
        self.listbox = tk.Listbox(left, exportselection=False, width=27)
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.listbox.pack(fill="both", expand=True)
        self.text = tk.Text(right, wrap="word", padx=12, pady=12, state="disabled")
        scroll = ttk.Scrollbar(right, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.text.pack(fill="both", expand=True)
        self.listbox.bind("<<ListboxSelect>>", self.show_topic)
        self.query.trace_add("write", self.refresh)
        self.bind("<Escape>", lambda _event: self.destroy())
        self.refresh()
        self.open_topic(topic, selected)

    def open_topic(self, topic=None, selected=None):
        self.context_topic = topic
        self.selected_value = selected
        self.query.set("")
        if topic in self.titles:
            index = self.titles.index(topic)
            self.listbox.selection_clear(0, "end")
            self.listbox.selection_set(index)
            self.listbox.see(index)
            self.show_topic()
        self.entry.focus_set()

    def refresh(self, *_):
        self.titles = search_topics(self.query.get())
        self.listbox.delete(0, "end")
        for title in self.titles:
            self.listbox.insert("end", title)
        if self.titles:
            self.listbox.selection_set(0)
        self.show_topic()

    def show_topic(self, *_):
        choice = self.listbox.curselection()
        if choice:
            title = self.titles[choice[0]]
            selected = self.selected_value if title == self.context_topic else None
            content = f"{title}\n{TOPICS[title][0]}\n\n{topic_text(title, selected)}"
        else:
            content = "No matching topics. Try another search."
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.text.configure(state="disabled")


def open_help(parent, topic=None, selected=None):
    window = getattr(parent, "_help_window", None)
    if window is not None and window.winfo_exists():
        window.open_topic(topic, selected)
        window.lift()
    else:
        parent._help_window = HelpWindow(parent, topic, selected)
    return parent._help_window


def attach_tooltip(widget, title, get_selected=None):
    """Keyboard-focus and hover help; cancel pending callbacks on destruction."""
    state = {"timer": None, "tip": None}

    def hide(_event=None):
        if state["timer"] is not None:
            try:
                widget.after_cancel(state["timer"])
            except tk.TclError:
                pass
            state["timer"] = None
        if state["tip"] is not None:
            try:
                state["tip"].destroy()
            except tk.TclError:
                pass
            state["tip"] = None

    def show():
        state["timer"] = None
        if not widget.winfo_exists():
            return
        selected = get_selected() if get_selected else None
        content = topic_text(title, selected)
        brief = content.split(". ", 1)[0].rstrip(".") + "."
        tip = tk.Toplevel(widget)
        state["tip"] = tip
        tip.wm_overrideredirect(True)
        ttk.Label(tip, text=f"{title}: {brief}\nClick for details.", wraplength=300,
                  padding=8, relief="solid").pack()
        tip.update_idletasks()
        x = min(widget.winfo_rootx(), max(0, widget.winfo_screenwidth() - tip.winfo_reqwidth()))
        y = min(widget.winfo_rooty() + widget.winfo_height() + 4,
                max(0, widget.winfo_screenheight() - tip.winfo_reqheight()))
        tip.geometry(f"+{max(0, x)}+{max(0, y)}")

    def schedule(_event=None):
        hide()
        state["timer"] = widget.after(500, show)

    for event in ("<Enter>", "<FocusIn>"):
        widget.bind(event, schedule, add="+")
    for event in ("<Leave>", "<FocusOut>", "<ButtonPress>", "<Destroy>"):
        widget.bind(event, hide, add="+")
