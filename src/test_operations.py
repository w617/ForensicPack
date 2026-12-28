import time
import tkinter as tk
from tkinter import ttk

import pytest

from operations import arguments, forms, operations


def test_pairs():
    watch = next(a for a in forms()["schedule"]._actions if a.dest == "watch")
    assert arguments("schedule", [(watch, "a b|c d")]) == ["schedule", "--watch", "a b", "c d"]
    with pytest.raises(ValueError):
        arguments("schedule", [(watch, "--help|test")])


def test_operations(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    monkeypatch.setattr("operations.messagebox.askyesno", lambda *args, **kw: True)
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        win = operations(root)
        panel, = win.winfo_children()
        selector, _, _, bar, _ = panel.winfo_children()
        root.update()
        for name in forms():
            selector.set(name)
            selector.event_generate("<<ComboboxSelected>>")
            root.update()
        selector.set("lab-list")
        selector.event_generate("<<ComboboxSelected>>")
        root.update()
        button = next(w for w in bar.winfo_children() if isinstance(w, ttk.Button))
        button.invoke()
        end = time.monotonic() + 20
        while button.instate(["disabled"]) and time.monotonic() < end:
            root.update()
            time.sleep(.02)
        assert "Command completed" in bar.winfo_children()[0].cget("text")
    finally:
        root.destroy()
