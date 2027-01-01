"""Evidence intake selection rules and optional real Tk smoke test."""
import tkinter as tk
import time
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


def test_intake_queue_navigation(tmp_path, monkeypatch):
    from gui import ForensicPackApp
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    try:
        app = ForensicPackApp()
    except tk.TclError as exc:
        if "display" not in str(exc).lower():
            raise
        pytest.skip("Tk display required")
    try:
        # Windows ties transient visibility to its owner. Open the dialog
        # through the mapped application and process real window events.
        app.update()
        assert app.winfo_viewable()
        app._src_var.set(str(tmp_path))
        app._open_intake()
        intake = app._intake_window
        intake.geometry("980x560")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            app.update()
            if not intake.browser.pending and intake.browser.tree.winfo_viewable():
                break
            time.sleep(.01)
        assert not intake.browser.pending
        assert intake.review_button.instate(["disabled"])
        for widget in (intake.browser.tree, intake.tree, intake.entry, intake.review_button):
            assert widget.winfo_viewable() and widget.winfo_width() > 1 and widget.winfo_height() > 1
        a, b = tmp_path / "A", tmp_path / "B"
        a.touch()
        b.touch()
        intake.add_paths([a, b])
        assert intake.selected() == 1 and intake.up.instate(["!disabled"])
        intake.up.invoke()
        assert intake.items[0].path == b.resolve() and intake.selected() == 0
        assert intake.path_preview.get() == str(b.resolve())
        assert intake.tree.set("0", "order") == "1"
        assert intake.tree.set("0", "path") == b.name
        assert intake.tree.set("0", "preset") == intake.items[0].preset
        intake.set_busy("review")
        app.update()
        assert intake.cancel_button.winfo_ismapped() and not intake.close_button.winfo_ismapped()
        assert intake.review_button.instate(["disabled"])
        intake.set_busy("")
        app.update()
        assert intake.close_button.winfo_ismapped() and not intake.cancel_button.winfo_ismapped()
        assert intake.review_button.instate(["!disabled"])
        intake.toggle_performance()
        app.update()
        assert intake.performance_panel.winfo_ismapped()
        intake.toggle_performance()
        assert not intake.performance_panel.winfo_manager()
        intake.close()
    finally:
        app.destroy()
