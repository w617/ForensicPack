"""FTS5 global search tests across runs, IDs and archive paths."""
import pytest

from history import HistoryStore, fulltext_search


def seed(db, run_id, case_name, case_id, evidence_id, archive_path):
    with db.connect() as conn:
        conn.execute("""INSERT INTO runs (run_id, started_utc, case_name, case_id, evidence_id, archive_path,
            run_dir, status) VALUES (?,?,?,?,?,?,?,'success')""",
                     (run_id, "2026-01-01T00:00:00Z", case_name, case_id, evidence_id, archive_path, "dir"))


def test_fulltext_search_ranks_and_matches(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    seed(db, "run1", "Laptop seizure", "CASE-001", "EV-9", "D:/out/laptop.zip")
    seed(db, "run2", "Phone extraction", "CASE-002", "EV-10", "D:/out/phone.zip")
    seed(db, "run3", "Server image", "CASE-001", "EV-11", "D:/out/server.zip")
    rows, total = fulltext_search(db, "laptop")
    assert total == 1 and rows[0]["run_id"] == "run1"
    rows, total = fulltext_search(db, "case-001")
    assert total == 2 and {r["run_id"] for r in rows} == {"run1", "run3"}
    rows, total = fulltext_search(db, "ev-1")
    assert total == 2 and {r["run_id"] for r in rows} == {"run2", "run3"}
    rows, total = fulltext_search(db, "server.zip")
    assert total == 1 and rows[0]["archive_path"].endswith("server.zip")
    rows, total = fulltext_search(db, "run2")
    assert total == 1 and rows[0]["run_id"] == "run2"
    with pytest.raises(ValueError):
        fulltext_search(db, "   ")
    rows, total = fulltext_search(db, "laptop", limit=1, offset=0)
    assert total == 1 and len(rows) == 1


def test_fulltext_search_special_characters(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    seed(db, "r1", "Case OR AND NEAR", "C-1", "E-1", "/x/a.zip")
    rows, total = fulltext_search(db, '"Case"')
    assert total == 1
    rows, total = fulltext_search(db, "AND*")
    assert total == 1

def test_search_window_lists_matches(tmp_path, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    db = HistoryStore(tmp_path / "appdata" / "history.db")
    seed(db, "run1", "Laptop seizure", "CASE-001", "EV-9", "D:/out/laptop.zip")
    seed(db, "run2", "Phone extraction", "CASE-002", "EV-10", "D:/out/phone.zip")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        from gui_components.search_window import search_window
        win = search_window(root)
        root.update()
        frame = win.winfo_children()[0]
        bar = next(w for w in frame.winfo_children() if isinstance(w, ttk.Frame))
        entry = next(w for w in bar.winfo_children() if isinstance(w, ttk.Entry))
        button = next(w for w in bar.winfo_children() if isinstance(w, ttk.Button))
        tree = next(w for w in frame.winfo_children() if isinstance(w, ttk.Treeview))
        button.invoke()
        root.update()
        assert tree.get_children() == ()
        entry.insert(0, "laptop")
        button.invoke()
        root.update()
        assert tree.get_children() == ("run1",)
        note = [w.cget("text") for w in frame.winfo_children() if isinstance(w, ttk.Label)]
        assert any("1 match" in text for text in note)
    finally:
        root.destroy()

def test_ranked_results_page_and_open_in_history(tmp_path, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    from gui_components.history_window import HistoryWindow
    from gui_components.search_window import search_window
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    with HistoryStore().connect() as db:
        db.executemany("""INSERT INTO runs(run_id,started_utc,case_name,run_dir,status)
                       VALUES (?, '2027-01-01', 'Training', '', 'success')""",
                       [(f"run{i:03}",) for i in range(201)])
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    try:
        root.withdraw()
        root._history_window = history = HistoryWindow(root)
        root._open_job_history = history.lift
        history.filter.set("failed")
        win = search_window(root)
        root.update()
        panel, = win.winfo_children()
        bar, pages = [w for w in panel.winfo_children() if isinstance(w, ttk.Frame)]
        entry, search = bar.winfo_children()
        previous, following = pages.winfo_children()
        tree = next(w for w in panel.winfo_children() if isinstance(w, ttk.Treeview))
        button = next(w for w in panel.winfo_children() if isinstance(w, ttk.Button))
        entry.insert(0, "Training")
        search.invoke()
        root.update()
        assert len(tree.get_children()) == 200 and previous.instate(["disabled"])
        first_page = tree.get_children()
        following.invoke()
        root.update()
        last, = tree.get_children()
        assert last not in first_page and following.instate(["disabled"])
        tree.selection_set(last)
        root.update()
        button.invoke()
        root.update()
        assert history.filter.get() == "All" and history.tree.selection() == (last,)
        history.close()
    finally:
        root.destroy()
