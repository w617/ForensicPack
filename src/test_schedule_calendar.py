import datetime as dt
import tkinter as tk
from tkinter import ttk

import pytest

from cli import build_parser
from local_schedule import first_due, schedule
from operations import operations
from schedule_calendar import calendar_window


def test_utc_start(monkeypatch):
    monkeypatch.setattr("local_schedule.time.time", lambda: 1800000000)
    parse = build_parser().parse_args
    start = dt.datetime.fromtimestamp(1800003600, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
    args = ["schedule", "watch", "--at-utc", start]
    assert first_due(parse(args)) == 1800003600
    for invalid in (args + ["--delay", "1"], args[:-1] + ["2001-01-01 00:00"], args[:-1] + ["bad"]):
        with pytest.raises(ValueError):
            first_due(parse(invalid))


def test_calendar_controls(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    monkeypatch.setattr("schedule_calendar.messagebox.askyesno", lambda *args, **kwargs: True)
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires Tk display")
    errors = []
    root.report_callback_exception = lambda *error: errors.append(error)
    try:
        parse = build_parser().parse_args
        schedule(parse(["schedule", "watch", "--name", "intake", "--watch", "drop", "out"]))
        win = calendar_window(root)
        root.update()

        def widgets(w):
            for child in w.winfo_children():
                yield child
                yield from widgets(child)

        def button(name):
            return next(w for w in widgets(win) if isinstance(w, ttk.Button) and w.cget("text") == name)

        tree = next(w for w in widgets(win) if isinstance(w, ttk.Treeview))
        for label, result in [("Pause", "paused"), ("Resume", "enabled")]:
            item, = tree.get_children()
            tree.focus(item)
            tree.selection_set(item)
            root.update()
            button(label).invoke()
            root.update()
            assert schedule(parse(["schedule", "list"]))["schedules"][0]["state"] == result
        day = dt.datetime.now(dt.timezone.utc).day
        button(f"{day}   (1)").invoke()
        button("Next month").invoke()
        button("Previous month").invoke()
        form = operations(root, initial="schedule", first_run="2030-01-01 00:00")
        root.update()
        panel = form.winfo_children()[0]
        area = panel.winfo_children()[2]
        for action in ("replicate", "collect", "remote", "pause", "watch"):
            choice = next(w for w in area.winfo_children() if isinstance(w, ttk.Combobox))
            choice.set(action)
            choice.event_generate("<<ComboboxSelected>>")
            root.update()
        labels = [w.cget("text") for w in area.winfo_children() if isinstance(w, ttk.Label)]
        assert "Watch folder | output *" in labels and "Remote *" not in labels
        for preset in ("tiering", "check-in"):
            direct = operations(root, initial="schedule", preset={"action": preset})
            root.update()
            dropdown = next(w for w in direct.winfo_children()[0].winfo_children()[2].winfo_children()
                            if isinstance(w, ttk.Combobox))
            assert dropdown.get() == preset
            direct.destroy()
        assert not errors
    finally:
        root.destroy()
