"""Evidence intake selection rules and optional real Tk smoke test."""
import tkinter as tk
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from gui_components.evidence_browser import EvidenceBrowser
from gui_components.intake_window import IntakeWindow


@pytest.mark.parametrize("selection,expected", [
    ((), "."), (("dir",), "dir"), (("file",), None), (("excluded",), None),
    (("dir", "file"), None), (("stale",), None),
])
def test_browser_destination_requires_one_eligible_folder(tmp_path, selection, expected):
    browser = SimpleNamespace(current=tmp_path, tree=Mock(), rows={
        "dir": SimpleNamespace(path=tmp_path / "dir", kind="Folder", selectable=True),
        "file": SimpleNamespace(path=tmp_path / "file", kind="File", selectable=True),
        "excluded": SimpleNamespace(path=tmp_path / "link", kind="Folder", selectable=False),
    })
    browser.tree.selection.return_value = selection
    assert EvidenceBrowser.destination_paths(browser) == ([tmp_path / expected] if expected else [])


def test_intake_selection_locks_while_running(tmp_path):
    view = SimpleNamespace(selected=lambda: 0, items=[SimpleNamespace(path=tmp_path)], busy=lambda: True,
                           remove_button=Mock(), apply_button=Mock(), up=Mock(), down=Mock(),
                           review_button=Mock(), path_preview=Mock(), preview=Mock())
    IntakeWindow.update_selection(view)
    view.path_preview.set.assert_called_once_with(str(tmp_path))
    for button in (view.remove_button, view.apply_button, view.up, view.down, view.review_button):
        button.configure.assert_called_once_with(state="disabled")


def test_intake_queue_navigation(tmp_path):
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    try:
        app._has_tkdnd = False
        app._dst_var = tk.StringVar(app)
        app._src_var = tk.StringVar(app, str(tmp_path))
        intake = IntakeWindow(app, None)
        intake.geometry("980x560")
        app.update_idletasks()
        assert intake.review_button.instate(["disabled"])
        assert intake.browser.tree.winfo_ismapped()
        assert intake.entry.winfo_ismapped()
        a, b = tmp_path / "A", tmp_path / "B"
        a.touch()
        b.touch()
        intake.add_paths([a, b])
        assert intake.selected() == 1 and intake.up.instate(["!disabled"])
        intake.up.invoke()
        assert intake.items[0].path == b.resolve() and intake.selected() == 0
        assert intake.path_preview.get() == str(b.resolve())
        intake.toggle_performance()
        app.update_idletasks()
        assert intake.performance_panel.winfo_ismapped()
        intake.toggle_performance()
        assert not intake.performance_panel.winfo_manager()
        intake.close()
    finally:
        app.destroy()
