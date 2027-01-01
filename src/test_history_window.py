"""Native history controls preserve the difference between packaging and later checks."""
import tkinter as tk

import pytest

from gui_components import history_window
from history import HistoryStore


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    with HistoryStore().connect() as db:
        db.executemany("""INSERT INTO runs
            (run_id, started_utc, case_name, run_dir, status, verification, content_verification)
            VALUES (?, '2027-01-01T12:00:00Z', ?, ?, 'success', 'PASS', 'PASS')""",
            [("a1", "Laptop", str(tmp_path)), ("b2", "Phone", str(tmp_path))])
        db.execute("""INSERT INTO verification_events VALUES
                      ('event', 'a1', '2027-01-02T12:00:00Z', 'failed', 'report.json')""")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires a Tk display")
    root.withdraw()
    win = history_window.HistoryWindow(root)
    root.update()
    try:
        yield win
    finally:
        win.close()
        root.destroy()


def test_selection_refresh_and_filtered_inspector(window):
    window.tree.selection_set("a1")
    window.refresh()
    window.update()
    assert window.tree.selection() == ("a1",)
    assert window.tree.set("a1", "status") == "Success"
    assert window.tree.set("a1", "last") == "FAILED"
    assert window.details.tag_ranges("pass") and window.details.tag_ranges("fail")
    assert all(button.instate(["!disabled"]) for button in window.single)
    window.query.set("Phone")
    window.refresh()
    window.update()
    assert window.tree.get_children() == ("b2",)
    assert not window.tree.selection()
    assert "a1" not in window.details.get("1.0", "end")
    assert window.export_button.instate(["disabled"])
    window.query.set("Missing")
    window.refresh()
    window.update()
    assert window.empty.winfo_ismapped()


def test_bulk_export_and_field_help(window, monkeypatch):
    window.tree.selection_set(("a1", "b2"))
    window.update()
    assert all(button.instate(["disabled"]) for button in window.single)
    assert window.export_button.instate(["!disabled"])
    assert window.tools.entrycget(0, "state") == "disabled"
    with pytest.raises(ValueError, match="Select one run"):
        window.selected()
    opened = []
    monkeypatch.setattr(history_window, "open_help", lambda parent, topic: opened.append(topic))
    for index in range(window.help_menu.index("end") + 1):
        window.help_menu.invoke(index)
    assert set(opened) == {"Job History", "Reverify", "Verification Details", "Export Records",
                           "Replicate Archive", "Source Recovery", "Storage Benchmark", "File Locks"}


def test_compact_history_and_recheck_dialog(window):
    window.geometry("820x480")
    window.tree.selection_set("a1")
    window.update()
    assert "last" in window.tree["displaycolumns"]
    assert "Member hashes" in window.details.get("1.0", "end")
    window.verification_details()
    window.update()
    dialog = next(w for w in window.winfo_children() if isinstance(w, tk.Toplevel))
    text = next(t for box in dialog.winfo_children() for t in box.winfo_children() if isinstance(t, tk.Text))
    details = text.get("1.0", "end")
    assert details.index("PASS") < details.index("FAILED") < details.index("report.json")
    assert text.cget("state") == "disabled"
    dialog.destroy()
