"""One-time direct delivery. All network and receipt I/O stays off the Tk thread."""
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import direct_transfer as direct
from gui_components import design
from gui_components.themes import theme


def _size(n):
    for unit in ("bytes", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:,} bytes" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024


class _Exchange:
    """Per-attempt mailbox. An expired or abandoned request always fails closed."""

    def __init__(self):
        self.cancel = threading.Event()
        self.messages = queue.SimpleQueue()
        self.decision = queue.SimpleQueue()
        self.result = None

    def ready(self, invitation):
        self.messages.put(("ready", invitation, time.monotonic() + 300))

    def approve(self, peer, offer):
        deadline = time.monotonic() + direct.APPROVAL_SECONDS
        self.messages.put(("review", (peer, offer), deadline))
        while not self.cancel.is_set() and time.monotonic() < deadline:
            try:
                accepted = self.decision.get(timeout=.1)
            except queue.Empty:
                continue
            return accepted and not self.cancel.is_set() and time.monotonic() < deadline
        return False

    def run(self, method, args, progress):
        options = {"ready": self.ready, "approve": self.approve} if method is direct.receive else {}
        self.result = method(*args, progress=progress, cancel=self.cancel, **options)
        return self.result


def _load(fn, replies):
    try:
        replies.put(fn())
    except Exception:
        replies.put(None)


class DirectWindow(tk.Toplevel):
    def __init__(self, app, session, run=None, description=""):
        super().__init__(app)
        self.title("ForensicPack — Direct transfer")
        self.transient(app)
        self.minsize(590, 440)
        self.geometry("700x492")
        self.session, self.run, self.description = session, run, description
        self.exchange = self.invitation = self.deadline = None
        self.closing = False
        self.local, self.receipts = queue.SimpleQueue(), queue.SimpleQueue()
        self.records = []
        self.latest = None
        self.mode = ""
        pane = ttk.Frame(self, padding=(22, 18))
        pane.pack(fill="both", expand=True)
        top = ttk.Frame(pane)
        top.pack(fill="x")
        ttk.Label(top, text="Direct transfer", style="Title.TLabel").pack(side="left")
        ttk.Label(top, text="TLS 1.3   ·   SHA-256", style="Muted.TLabel").pack(side="right")
        nav = ttk.Frame(pane)
        nav.pack(fill="x", pady=(10, 0))
        self.tabs, self.pages = {}, {}
        ttk.Separator(pane).pack(fill="x")
        for title in ("Send", "Receive", "Receipts"):
            button = ttk.Button(nav, text=title, command=lambda t=title: self._select(t))
            button.pack(side="left", padx=(0, 12))
            self.tabs[title] = button
            self.pages[title] = ttk.Frame(pane)

        footer = ttk.Frame(pane)
        footer.pack(side="bottom", fill="x", pady=(12, 0))
        self.action = ttk.Button(footer, style="Accent.TButton", command=self._start)
        self.dismiss = ttk.Button(footer, text="Close", command=self.close)
        self.dismiss.pack(side="right")
        self.bar = ttk.Progressbar(pane, maximum=100, mode="determinate")
        self.status = ttk.Label(pane, wraplength=530)
        self.status.pack(side="bottom", fill="x")
        self._send_form()
        self._receive_form()
        self._history()
        self._select("Send" if run else "Receive")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda _: self.close())
        self.bind("<Destroy>", self._destroyed)
        self.grab_set()
        self._timer = self.after(80, self._poll)
        threading.Thread(target=_load, args=(direct.addresses, self.local), daemon=True).start()

    def _send_form(self):
        frame = self.pages["Send"]
        if not self.run:
            ttk.Label(frame, text="Select a verified package in Transfers, then reopen Direct transfer.",
                      wraplength=510).pack(anchor="w")
        else:
            ttk.Label(frame, text="Selected package", style="Muted.TLabel").pack(anchor="w")
            ttk.Label(frame, text=self.description, style="Heading.TLabel", wraplength=525).pack(anchor="w", pady=(3, 0))
            ttk.Label(frame, text=self.run, style="Muted.TLabel").pack(anchor="w")
            ttk.Label(frame, text="Invitation", style="Heading.TLabel").pack(anchor="w", pady=(18, 6))
        self.secret = tk.StringVar(self)
        self.code = ttk.Entry(frame, show="•", textvariable=self.secret, exportselection=False)
        if self.run:
            self.code.pack(fill="x", ipady=3)
            ttk.Label(frame, text="Paste the one-time invitation received privately from the other computer.",
                      style="Muted.TLabel", wraplength=510).pack(anchor="w", pady=(6, 0))
        self.secret.trace_add("write", self._enable)

    def _receive_form(self):
        frame = self.pages["Receive"]
        frame.columnconfigure(1, weight=1)
        self.address, self.folder = tk.StringVar(self), tk.StringVar(self)
        self.interface = ttk.Combobox(frame, textvariable=self.address)
        self.where = ttk.Entry(frame, textvariable=self.folder, state="readonly")
        for row, label in enumerate(("Local IPv4", "Save to")):
            ttk.Label(frame, text=label).grid(row=row, column=0, padx=(0, 14), sticky="w")
        self.interface.grid(row=0, column=1, columnspan=2, sticky="ew", ipady=3, pady=(0, 8))
        self.where.grid(row=1, column=1, sticky="ew", ipady=3)
        self.browse = ttk.Button(frame, text="Browse…", command=self._choose)
        self.browse.grid(row=1, column=2, padx=(8, 0))
        self.hint = ttk.Label(frame, style="Muted.TLabel", wraplength=510)
        self.hint.grid(row=2, columnspan=3, sticky="w", pady=(12, 6))
        self.invite_tools = ttk.Frame(frame)
        self.invite_tools.grid(row=3, columnspan=3, sticky="w")
        self.copy = ttk.Button(self.invite_tools, text="Copy invitation", command=self._copy)
        self.copy.pack(side="left")
        self.reveal = ttk.Button(self.invite_tools, text="Show", style="Quiet.TButton", command=self._reveal)
        self.reveal.pack(side="left", padx=6)
        self.invite_tools.grid_remove()
        self.visible = ttk.Label(frame, font=design.MONO, wraplength=520)
        self.visible.grid(row=4, columnspan=3, sticky="w", pady=(6, 0))
        self.visible.grid_remove()
        self.offer = ttk.Label(frame, style="Heading.TLabel", wraplength=520)
        self.offer.grid(row=5, columnspan=3, sticky="w")
        self.review_run = ttk.Label(frame, style="Muted.TLabel")
        self.review_run.grid(row=6, columnspan=3, sticky="w", pady=(3, 0))
        for var in (self.address, self.folder):
            var.trace_add("write", self._enable)

    def _history(self):
        frame = self.pages["Receipts"]
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        self.table = ttk.Treeview(frame, columns=("UTC", "Direction", "Computer", "Case", "Size"),
                                  height=3, show="headings", selectmode="browse")
        for title, width in zip(self.table["columns"], (152, 85, 118, 125, 85)):
            self.table.heading(title, text=title, anchor="w")
            self.table.column(title, width=width, minwidth=75)
        self.table.grid(row=0, column=0, sticky="nsew")
        design.scrollbars(self.table, horizontal=True)
        panel = ttk.Frame(frame)
        panel.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        panel.columnconfigure(0, weight=1)
        self.detail = tk.Text(panel, width=1, height=5, wrap="char", state="disabled", font=design.MONO,
                              bg=theme.BG2, fg=theme.FG, relief="flat", padx=10, pady=8)
        self.detail.grid(row=0, column=0, sticky="ew")
        design.scrollbars(self.detail)
        self.table.bind("<<TreeviewSelect>>", self._inspect)

    def _inspect(self, _event=None):
        selection = self.table.selection()
        lines = []
        if selection:
            row = self.records[int(selection[0])]
            lines = [f"Receipt   {row['id']}", f"Run       {row['run']}", f"Manifest  {row['manifest_sha256']}"]
            if row["path"]:
                lines.append(f"Folder    {row['path']}")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", "\n".join(lines))
        self.detail.configure(state="disabled")

    def _select(self, title):
        if self.exchange:
            return
        if self.mode:
            self.pages[self.mode].pack_forget()
        self.mode = title
        self.status.configure(text="")
        self.pages[title].pack(fill="both", expand=True, pady=(18, 0))
        for key, tab in self.tabs.items():
            tab.configure(style="Current.Filter.TButton" if key == title else "Filter.TButton")
        self.action.pack_forget()
        self.secret.set("")
        if title == "Receipts":
            self.status.configure(text="Loading receipts…", foreground=theme.FG2)
            self.receipts = queue.SimpleQueue()
            threading.Thread(target=_load, args=(direct.recent, self.receipts), daemon=True).start()
        elif title == "Receive" or self.run:
            self.action.pack(side="right", before=self.dismiss, padx=(10, 0))
            self.action.configure(text="Start receiver" if title == "Receive" else "Send package")
            if title == "Send":
                self.code.focus_set()
        self._enable()

    def _enable(self, *_):
        if self.exchange:
            return
        if self.mode == "Receive":
            local = self.address.get().strip()
            note = ("Loopback is for tests on this computer only." if local.startswith("127.") else
                    "Choose a private folder. You’ll review the sender before accepting any files.")
            if not local:
                note = "Select or enter the local address of the network shared with the sender."
            self.hint.configure(text=note)
            enabled = local and self.folder.get()
        else:
            enabled = self.run and self.secret.get().strip()
        self.action.configure(state="normal" if enabled else "disabled")

    def _choose(self):
        path = filedialog.askdirectory(parent=self, mustexist=True, title="Select a private receiving folder")
        if path:
            self.folder.set(path)
            self.where.xview_moveto(1)

    def _copy(self):
        if self.invitation and time.monotonic() < self.deadline:
            try:
                self.clipboard_clear()
                self.clipboard_append(self.invitation)
                self.copy.configure(text="Copied")
            except tk.TclError:
                self.status.configure(text="Clipboard unavailable.", foreground=theme.RED)

    def _hide(self):
        self.visible.configure(text="")
        self.visible.grid_remove()
        self.reveal.configure(text="Show")

    def _reveal(self):
        if self.visible.winfo_manager():
            self._hide()
        elif self.invitation and time.monotonic() < self.deadline:
            self.visible.configure(text=self.invitation)
            self.visible.grid()
            self.reveal.configure(text="Hide")

    def _start(self):
        if self.exchange or self.session.running:
            return
        if self.mode == "Send":
            token = self.secret.get().strip()
            try:
                ip, port = direct.endpoint(token)
            except ValueError:
                self.status.configure(text="Paste a valid invitation from the receiving computer.", foreground=theme.RED)
                return
            if not messagebox.askyesno("Send package", f"Send to {ip}:{port}?\n\n{self.description}\nRun {self.run}\n\n"
                                      "Confirm the invitation came privately from the intended recipient.",
                                      parent=self, default="no"):
                return
            method, args = direct.send, (self.run, token)
        else:
            method, args = direct.receive, (self.address.get().strip(), self.folder.get())
        attempt = self.exchange = _Exchange()
        self.secret.set("")
        self.status.configure(text="Starting…", foreground=theme.FG2)
        self.hint.configure(text="")
        self.action.pack_forget()
        self.dismiss.configure(text="Cancel", command=self._cancel)
        for widget in (*self.tabs.values(), self.code, self.browse, self.interface):
            widget.state(["disabled"])
        self.session.start("Direct transfer…", lambda progress: attempt.run(method, args, progress))

    def _stop_waiting(self):
        self.invitation = self.deadline = None
        self.invite_tools.grid_remove()
        self._hide()
        self.offer.configure(text="")
        self.review_run.configure(text="")
        self.hint.configure(text="")

    def _decide(self, accepted):
        if not self.exchange:
            return
        self.exchange.decision.put(accepted)
        self._stop_waiting()
        self.action.pack_forget()
        self.dismiss.configure(text="Cancel", command=self._cancel)
        self.status.configure(text="Receiving…" if accepted else "Declining…", foreground=theme.FG2)

    def _cancel(self):
        if self.exchange:
            self.exchange.cancel.set()
            self._stop_waiting()
            self.action.pack_forget()
            self.dismiss.state(["disabled"])
            self.status.configure(text="Stopping…", foreground=theme.FG2)

    def close(self):
        if self.exchange:
            self.closing = True
            self._cancel()
        else:
            self.destroy()

    def _destroyed(self, event):
        if event.widget is self:
            self.after_cancel(self._timer)
            if self.exchange:
                self.exchange.cancel.set()

    def _update_transfer(self):
        attempt = self.exchange
        if not self.session.running:
            if self.closing:
                self.destroy()
                return
            self._stop_waiting()
            self.exchange = None
            self.bar.pack_forget()
            for widget in (*self.tabs.values(), self.code, self.browse, self.interface, self.dismiss):
                widget.state(["!disabled"])
            self.dismiss.configure(text="Close", command=self.close)
            self.action.configure(command=self._start)
            self.latest = attempt.result
            self._select("Receipts" if attempt.result else self.mode)
            if not attempt.result:
                self.status.configure(text=self.session.status, foreground=theme.RED)
            return
        if attempt.cancel.is_set():
            return
        while not attempt.messages.empty():
            event, value, self.deadline = attempt.messages.get_nowait()
            self.bar.pack_forget()
            if event == "ready":
                self.invitation = value
                self.hint.configure(text="Share this invitation privately with the sender. It works once.")
                self.copy.configure(text="Copy invitation", state="normal")
                self.invite_tools.grid()
            else:
                self.invitation = None
                self.invite_tools.grid_remove()
                self._hide()
                peer, offer = value
                files = offer["files"]
                self.hint.configure(text=f"From {peer}    ·    {len(files)} files    ·    "
                                         f"{_size(sum(f['size'] for f in files))}")
                self.offer.configure(text=offer["case"])
                self.review_run.configure(text=f"Run {offer['run']}")
                self.action.configure(text="Accept package", command=lambda: self._decide(True), state="normal")
                self.action.pack(side="right", before=self.dismiss, padx=(10, 0))
                self.dismiss.configure(text="Decline", command=lambda: self._decide(False))
                self.dismiss.focus_set()
        phase, done, total = self.session.progress
        # Receiver progress starts once the invitation has been consumed.
        if self.invitation and phase:
            self._stop_waiting()
        if self.deadline:
            sec = max(0, int(self.deadline - time.monotonic() + .99))
            label = "Invitation expires" if self.invitation else "Review sender and case"
            self.status.configure(text=f"{label}    ·    {sec // 60}:{sec % 60:02d}", foreground=theme.ACCENT)
            if not sec:
                self.invite_tools.grid_remove()
                self._hide()
                self.action.state(["disabled"])
            return
        if phase:
            counts = f"    ·    {_size(done)} of {_size(total)}" if total else ""
            self.status.configure(text=phase + counts, foreground=theme.FG)
            if total:
                self.bar.pack(side="bottom", fill="x", pady=(4, 10))
                self.bar.configure(value=min(100, done * 100 / total))
            else:
                self.bar.pack_forget()

    def _poll(self):
        if not self.local.empty():
            values = self.local.get_nowait() or []
            self.interface.configure(values=values)
            if values and not self.address.get() and not self.exchange:
                self.address.set(values[0])
        if self.exchange:
            self._update_transfer()
            if not self.winfo_exists():
                return
        if self.mode == "Receipts" and not self.receipts.empty():
            records = self.receipts.get_nowait()
            fields = {"id", "run", "case", "utc", "direction", "peer", "path", "manifest_sha256"}
            if records and any(not isinstance(row, dict) or type(row.get("bytes")) is not int
                               or not all(isinstance(row.get(key), str) for key in fields) for row in records):
                records = None
            self.records = records or []
            if self.latest and self.latest not in self.records:
                self.records = [self.latest, *self.records]
            self.table.delete(*self.table.get_children())
            for i, row in enumerate(self.records):
                self.table.insert("", "end", iid=str(i), values=(row["utc"][:19].replace("T", " "),
                                  "Sent" if row["direction"] == "send" else "Received", row["peer"],
                                  row["case"], _size(row["bytes"])))
            if self.records:
                index = self.records.index(self.latest) if self.latest else 0
                self.table.selection_set(str(index))
                self.table.see(str(index))
            self._inspect()
            if records is None:
                self.status.configure(text="Receipt history unavailable.", foreground=theme.YELLOW)
            else:
                self.status.configure(text="SHA-256 verified" if self.records else "No direct transfers yet.",
                                      foreground=theme.GREEN if self.records else theme.FG2)
        self._timer = self.after(80, self._poll)
