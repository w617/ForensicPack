"""Local dashboard behavior and display-dependent navigation smoke test."""
import tkinter as tk

import pytest

from gui_components.workspace import disposition, rates, timeline, transfer
from history import HistoryStore
from test_hardening_core import config_for


@pytest.mark.parametrize("status,structure,member,latest,expected", [
    ("success", "PASS", "PASS", None, "Verified"),
    ("success", "PASS", "", None, "Unchecked"),
    ("success", "PASS", "PASS", "failed", "Failed"),
    ("success", "PASS", "PASS", "cancelled", "Review"),
    ("success", "PASS", "PASS", "warning", "Review"),
    ("warning", "PASS", "PASS", "pass", "Review"),
    ("failed", "FAILED", "PASS", "pass", "Failed"),
    ("running/incomplete", "", "", None, "Review"),
])
def test_dashboard_status(status, structure, member, latest, expected):
    assert disposition(dict(status=status, verification=structure, content_verification=member,
                            last_check=latest)) == expected


def test_disk_rates_ignore_reset_and_missing_samples():
    current = (3, 3 * 1048576, 5 * 1048576)
    assert rates(None, current) == (None, None)
    assert rates(current, current) == (None, None)
    assert rates((1, 1048576, 1048576), current) == (1, 2)
    assert rates((1, 4000000, 1048576), current) == (None, 2)


@pytest.fixture
def store(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    for rid in ("alpha", "beta"):
        db.begin(rid, tmp_path, tmp_path / "demo", tmp_path / "archive.zip",
                 config_for(tmp_path, tmp_path / "out"))
    with db.connect() as conn:
        conn.execute("UPDATE runs SET manifest_sha256=?,finished_utc=started_utc,status='success' WHERE run_id='alpha'",
                     ("a" * 64,))
    return db


def test_custody_retains_original_and_scopes_by_run(store):
    original = store.get("alpha")
    store.record_verification("alpha", "failed", {})
    transfer(store, "alpha", "First", "Second", "Intake")
    transfer(store, "alpha", "Second", "Third", "Storage")
    reopened = HistoryStore(store.path)
    assert reopened.get("alpha") == original
    entries = timeline(reopened, original)
    assert len(entries) == 5
    assert [e[0] for e in entries] == sorted(e[0] for e in entries)
    assert [e[2] for e in entries if e[1] == "Reverification"] == ["failed"]
    notes = [e[2] for e in entries if e[1] == "Manual transfer"]
    assert "Intake" in notes[0] and "Storage" in notes[1]
    assert all("a" * 64 in note for note in notes)
    assert len(timeline(reopened, reopened.get("beta"))) == 1


@pytest.mark.parametrize("rid,sender,recipient,purpose", [
    ("beta", "A", "B", "Intake"), ("unknown", "A", "B", "Intake"),
    ("alpha", "A", " a ", "Intake"), ("alpha", "A", "B", " "),
    ("alpha", "A", "B", "line\nbreak"), ("alpha", "A", "B", "x" * 251),
])
def test_transfer_rejects_incomplete_records(store, rid, sender, recipient, purpose):
    with pytest.raises(ValueError):
        transfer(store, rid, sender, recipient, purpose)
    assert len(timeline(store, store.get("alpha"))) == 2


def test_workspace_navigation(tmp_path, monkeypatch):
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    root.destroy()
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    from gui import ForensicPackApp
    app = ForensicPackApp()
    try:
        app.update()
        workspace = app.workspace
        assert workspace.active == "Dashboard"
        assert workspace.graph.winfo_ismapped()
        workspace.buttons["Packaging"].invoke()
        app._src_var.set("test-source")
        for page in ("Verification", "Chain of custody", "Dashboard", "Packaging"):
            workspace.buttons[page].invoke()
            app.update()
            assert workspace.active == page
        assert app._paned.winfo_ismapped()
        assert app._src_var.get() == "test-source"
    finally:
        app.destroy()


def test_workspace_shared_theme(tmp_path, monkeypatch):
    from gui import ForensicPackApp
    from gui_components.themes import theme
    from tkinter import ttk
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    initial = theme.current_theme_name
    try:
        style = ttk.Style(app)
        assert style.lookup("Treeview", "fieldbackground") == theme.BG2
        assert style.lookup("TButton", "foreground") == theme.WHITE
        app._clear_log()
        app._log_write("Synthetic verification failure", "#f85149")
        assert "error" in app._log.tag_names("1.0")
        assert app._log.tag_cget("error", "foreground") == theme.RED
        app._toggle_theme()
        assert theme.current_theme_name != initial
        assert app._log.tag_cget("error", "foreground") == theme.RED
        assert style.lookup("Treeview", "fieldbackground") == theme.BG2
        assert style.lookup("TCombobox", "fieldbackground", state=("readonly",)) == theme.BG2
        app.workspace.show("Packaging")
        app.update_idletasks()
    finally:
        theme.current_theme_name = initial
        app.destroy()


def test_storage_monitor(tmp_path, monkeypatch):
    from gui import ForensicPackApp
    from storage_activity import activity
    from tkinter import ttk
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    store = HistoryStore()
    assert activity(store) == []
    with store.connect() as db:
        db.execute("CREATE TABLE placements(run TEXT, checked TEXT, receipt TEXT)")
        db.execute("INSERT INTO placements VALUES(?,?,?)", ("a", "2026-01-01",
                   '{"run":"a","tier":"cold","status":"verified","media":"LAB1"}'))
    assert activity(store)[0][1] == "COLD"
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        app.workspace.buttons["Storage activity"].invoke()
        app.update()
        win = next(w for w in app.winfo_children() if isinstance(w, tk.Toplevel) and "Storage" in w.title())
        details = next(w for w in win.winfo_children() if isinstance(w, tk.Text))
        assert "LAB1" in details.get("1.0", "end")
        field = next(w for frame in win.winfo_children() for w in frame.winfo_children() if isinstance(w, ttk.Entry))
        field.insert(0, "missing")
        app.update()
        assert not details.get("1.0", "end").strip()
    finally:
        app.destroy()


def test_full_history_filters(store, tmp_path):
    from gui_components.workspace import dashboard_page
    store.record_verification("alpha", "failed", {})
    for i in range(55):
        store.begin(f"sample_{i:02}", tmp_path, tmp_path / "demo", tmp_path / "archive.zip",
                    config_for(tmp_path, tmp_path / "out"))
    with store.connect() as db:
        db.execute("UPDATE runs SET started_utc='2000' WHERE run_id='alpha'")
    page, totals = dashboard_page(store, "", "All", 0)
    assert len(page) == 50 and totals["All"] == 57 and totals["Failed"] == 1
    assert "alpha" not in {r["run_id"] for r in page}
    failed, _ = dashboard_page(store, "", "Failed", 0)
    assert [r["run_id"] for r in failed] == ["alpha"]
    pending, counts = dashboard_page(store, "sample_", "Incomplete", 50)
    assert len(pending) == 5 and counts["Incomplete"] == counts["Review"] == 55
    assert dashboard_page(store, "%", "All", 0)[0] == []


def test_filter_navigation(tmp_path, monkeypatch):
    from gui import ForensicPackApp
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "data"))
    store = HistoryStore()
    store.begin("demo", tmp_path, tmp_path / "item", tmp_path / "demo.zip", config_for(tmp_path, tmp_path / "out"))
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        app.update()
        ws = app.workspace
        import time

        def settle():
            deadline = time.monotonic() + 5
            while ws.loading and time.monotonic() < deadline:
                app.update()
                time.sleep(.01)
            assert not ws.loading

        ws.filters["Failed"].invoke()
        settle()
        assert not ws.tree.get_children() and ws.selected is None
        ws.filters["Incomplete"].invoke()
        settle()
        assert ws.tree.selection() == ("demo",)
        assert ws.filters["Incomplete"].instate(["disabled"])

        def unavailable(*args):
            raise OSError("History locked")

        monkeypatch.setattr("gui_components.workspace.dashboard_page", unavailable)
        ws.filters["Failed"].invoke()
        settle()
        assert ws.filters["Failed"].instate(["disabled"])
        assert ws.filters["Incomplete"].instate(["!disabled"])
        assert ws.filters["Incomplete"].cget("text") == "Incomplete"
        assert ws.filter_menu.entrycget(0, "label") == "All"
        assert "History locked" in ws.detail.get("1.0", "end")
    finally:
        app.destroy()


def test_dashboard_filter_parity(tmp_path):
    from itertools import product
    from gui_components.workspace import dashboard_page, FILTERS
    db = HistoryStore(tmp_path / "checks.db")
    expected = {key: set() for key in FILTERS}
    with db.connect() as conn:
        for i, (status, structure, member, check) in enumerate(product(
                ("success", "failed", "warning", "running/incomplete"),
                ("pass", "FAILED", ""), ("PASS", "FAIL (hash)", ""), (None, "Pass", "FAILED", "fail", "cancelled"))):
            run = f"r{i:04}"
            conn.execute("""INSERT INTO runs(run_id,started_utc,case_name,run_dir,status,verification,content_verification)
                            VALUES(?,'same','sample','',?,?,?)""", (run, status, structure, member))
            if check:
                for suffix, result in (("a", "warning"), ("b", check)):
                    conn.execute("INSERT INTO verification_events VALUES(?,?,'same',?,'')", (run + suffix, run, result))
            label = disposition(dict(status=status, verification=structure, content_verification=member, last_check=check))
            expected[label].add(run)
            expected["All"].add(run)
            if status == "running/incomplete":
                expected["Incomplete"].add(run)
    for key, runs in expected.items():
        ids = []
        for offset in range(0, len(runs) + 1, 50):
            page, totals = dashboard_page(db, "sample", key, offset)
            assert totals == {name: len(values) for name, values in expected.items()}
            ids.extend(row["run_id"] for row in page)
        assert ids == sorted(runs, reverse=True)


def test_slow_search_coalesces_navigation(tmp_path, monkeypatch):
    import threading
    import time
    from gui import ForensicPackApp
    from gui_components import workspace
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    store = HistoryStore()
    for name in ("old", "latest"):
        store.begin(name, tmp_path, tmp_path / name, tmp_path / "out.zip", config_for(tmp_path, tmp_path / "out"))
    original = workspace.dashboard_page
    entered, release = threading.Event(), threading.Event()
    queries = []

    def delayed(store, query, selected, offset):
        queries.append(query)
        if len(queries) == 1:
            entered.set()
            assert release.wait(5)
        return original(store, query, selected, offset)

    monkeypatch.setattr(workspace, "dashboard_page", delayed)
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        ws = app.workspace
        assert entered.wait(3)
        ws.query.set("old")
        ws.refresh()
        ws.show("Packaging")
        ws.query.set("latest")
        ws.show("Verification")
        app.update()
        assert not ws.tree.get_children()
        release.set()
        deadline = time.monotonic() + 5
        while ws.loading and time.monotonic() < deadline:
            app.update()
            time.sleep(.01)
        assert not ws.loading and queries == ["", "latest"]
        assert ws.tree.get_children() == ("latest",)
    finally:
        release.set()
        app.destroy()


def test_overview_and_checks():
    from gui_components.overview import draw_checks, draw_overview
    from collections import namedtuple
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        graph = tk.Canvas(root, width=960, height=120)
        graph.pack()
        root.update()
        usage = namedtuple("Usage", "total used free")(4 << 30, 1 << 30, 3 << 30)
        draw_overview(graph, {"All": 5, "Verified": 4, "Failed": 1}, usage, [(12, 20, None, None)])

        def labels():
            return [graph.itemcget(i, "text") for i in graph.find_all() if graph.type(i) == "text"]

        assert "4 / 5 verified" in labels() and "3.0 GiB free" in labels()
        draw_checks(graph, dict(verification="PASS", content_verification="PASS", last_check="failed"))
        assert labels().count("PASS") == 2 and "failed" in labels()
        draw_checks(graph, None)
        assert "failed" not in labels()
    finally:
        root.destroy()


def test_timeline_keeps_untrusted_signed_records_distinct(store):
    import json
    event = dict(recorded_utc="2026-01-01T00:00:00+00:00", sequence=1, run_id="alpha",
                 sender="Lab", recipient="Records", purpose="Review", manifest_sha256="a"*64)
    with store.connect() as db:
        db.execute("CREATE TABLE signed_custody(run_id TEXT, sequence INTEGER, envelope TEXT)")
        for seq, value in enumerate([json.dumps({"event": event}), "{", json.dumps(
                {"event": dict(event, sequence=3, run_id="beta")})], 1):
            db.execute("INSERT INTO signed_custody VALUES('alpha',?,?)", (seq, value))
    transfer(store, "alpha", "A", "B", "Intake")
    entries = timeline(store, store.get("alpha"))
    assert sum(kind == "Manual transfer" for _, kind, _ in entries) == 1
    assert sum(kind == "Invalid custody record" for _, kind, _ in entries) == 2
    assert [(title, line) for _, title, line in entries if title.startswith("Signed record")] == [
        ("Signed record 1 · signature unchecked", "Lab → Records   •   Review")]
    assert len(timeline(store, store.get("beta"))) == 1


def test_theme_text_contrast():
    from gui_components.themes import theme

    def luminance(color):
        channels = [int(color[n:n+2], 16)/255 for n in (1, 3, 5)]
        linear = [v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4 for v in channels]
        return sum(c*w for c, w in zip(linear, (.2126, .7152, .0722)))

    for palette in theme._themes.values():
        for text in ("WHITE", "FG", "FG2", "ACCENT", "GREEN", "RED", "YELLOW"):
            for bg in ("BG", "BG2", "BG3"):
                a, b = sorted(luminance(palette[k]) for k in (text, bg))
                assert (b+.05)/(a+.05) >= 4.5, (text, bg)


def test_dashboard_compact_checks_search_and_copy(tmp_path, monkeypatch):
    import time
    from gui import ForensicPackApp
    from gui_components.themes import theme
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    store = HistoryStore()
    store.begin("verified-on-creation", tmp_path, tmp_path / "item", tmp_path / "out.zip",
                config_for(tmp_path, tmp_path / "out"))
    with store.connect() as db:
        db.execute("UPDATE runs SET status='success',manifest_sha256=?,verification='PASS',"
                   "content_verification='PASS',finished_utc=started_utc", ("a" * 64,))
    store.record_verification("verified-on-creation", "failed", {})
    try:
        probe = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    probe.destroy()
    app = ForensicPackApp()
    initial = theme.current_theme_name
    ws = app.workspace
    errors, clipboard = [], []
    app.report_callback_exception = lambda *exc: errors.append(str(exc[1]))
    monkeypatch.setattr(app, "clipboard_clear", clipboard.clear)
    monkeypatch.setattr(app, "clipboard_append", clipboard.append)

    def settle():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            app.update()
            assert not errors
            if not ws.loading:
                return
            time.sleep(.01)
        pytest.fail("Dashboard did not settle")

    try:
        app.geometry("1440x900")
        settle()
        assert ws.totals["Failed"] == 1
        assert ws.results_by_check["last_check"].cget("text") == "FAILED"
        assert ws.results_by_check["verification"].cget("text") == "PASS"
        ws.copy.invoke()
        assert clipboard == ["a"*64]
        app._toggle_theme()
        settle()
        assert ws.results_by_check["last_check"].cget("foreground") == theme.RED
        app.geometry("1040x640")
        settle()
        assert not ws.checks.winfo_manager()
        assert "Latest check    failed" in ws.detail.get("1.0", "end")
        ws.toggle_stats()
        settle()
        assert ws.graph.winfo_height() >= 120
        assert ws.tree.winfo_ismapped() and ws.detail.winfo_ismapped()
        ws.toggle_stats()
        ws.query.set("missing")
        ws.refresh()
        settle()
        assert ws.copy.instate(["disabled"]) and ws.empty.winfo_ismapped()
        assert not ws.hint.winfo_ismapped() and ws.selected is None
        ws.empty_action.invoke()
        settle()
        assert ws.selected == "verified-on-creation" and not ws.query.get()
        monkeypatch.setattr("drive_health_dialog.DriveHealthCenter.refresh", lambda *args: None)
        ws.buttons["Drive health"].invoke()
        assert app._drive_center.winfo_exists()
    finally:
        theme.current_theme_name = initial
        app.destroy()


def test_integrity_chart_excludes_overlapping_incomplete_runs(monkeypatch):
    from gui_components import overview
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    calls = []

    def capture(widget, size, segments, thickness):
        calls.append(segments)
        return tk.PhotoImage(master=widget, width=size, height=size)

    monkeypatch.setattr(overview, "ring", capture)
    try:
        graph = tk.Canvas(root, width=920, height=110)
        graph.pack()
        root.update()
        totals = {"All": 1000, "Verified": 999, "Review": 1, "Incomplete": 1}
        for cpu in (11, 18):
            overview.draw_overview(graph, totals, None, [(cpu, 25, None, None)])
        assert len(calls) == 1 and sum(n for n, _ in calls[0]) == 1000
        labels = [graph.itemcget(i, "text") for i in graph.find_all() if graph.type(i) == "text"]
        assert "99%" in labels and "100%" not in labels
        overview.draw_overview(graph, {"All": 0}, None, [])
        assert not any(graph.itemcget(i, "text") == "All verified" for i in graph.find_all()
                       if graph.type(i) == "text")
    finally:
        root.destroy()


def test_compact_integrity_summary_stays_in_its_panel():
    from gui_components.overview import draw_overview
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        canvas = tk.Canvas(root, width=784, height=76, highlightthickness=0)
        canvas.pack()
        root.update()
        counts = dict(All=50000, Verified=25974, Review=14286, Failed=7143, Unchecked=2597, Incomplete=7143)
        draw_overview(canvas, counts, None, [])
        right = (canvas.winfo_width()+10)/3 - 11
        labels = [(canvas.itemcget(i, "text"), canvas.bbox(i)[2]) for i in canvas.find_all()
                  if canvas.type(i) == "text" and canvas.coords(i)[0] < right]
        assert any("failed" in label.lower() for label, _ in labels)
        assert all(x < right for _, x in labels), labels
    finally:
        root.destroy()


def test_sidebar_and_live_history_filter(tmp_path, monkeypatch):
    import time
    from gui import ForensicPackApp
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "profile"))
    store = HistoryStore()
    try:
        app = ForensicPackApp()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    ws = app.workspace
    errors = []
    app.report_callback_exception = lambda *exc: errors.append(str(exc[1]))

    def wait():
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            app.update()
            assert not errors
            if not ws.loading and not ws._typing:
                return
            time.sleep(.01)
        pytest.fail("Dashboard did not settle")

    try:
        app.geometry("1040x640")
        wait()
        assert ws.empty.winfo_ismapped() and not ws.inspector.winfo_manager()
        assert ws.empty_action.cget("text") == "Browse evidence"
        if app.winfo_width() < 1140:
            assert ws.rail.compact and not ws.buttons["Packaging"].cget("text")
        collapsed = ws.rail.compact
        ws.rail.collapse.invoke()
        ws.show("Verification")
        wait()
        assert ws.rail.compact != collapsed and ws.active == "Verification"
        with store.connect() as db:
            db.executemany("""INSERT INTO runs (run_id, started_utc, case_name, run_dir, status)
                          VALUES (?, '2027-01-01T00:00:00Z', ?, '', 'success')""",
                           [(f"id{i}", f"Item {i}",) for i in range(51)])
        ws.show("Dashboard")
        wait()
        assert ws.next.winfo_ismapped() and ws.next.instate(["!disabled"])
        ws.next.invoke()
        wait()
        assert ws.offset == 50 and len(ws.rows) == 1
        # Simulate keyboard focus without depending on the host's window manager.
        monkeypatch.setattr(app, "focus_get", lambda: ws.search)
        ws.search.insert(0, "Item 28")
        wait()
        assert ws.tree.selection() == ("id28",) and ws.offset == 0
        assert not ws.footer.winfo_manager() and ws.clear.winfo_ismapped()
        ws.clear.invoke()
        wait()
        assert len(ws.rows) == 50 and not ws.query.get()
        ws.search.insert(0, "no such item")
        ws.show("Packaging")
        wait()
        assert ws._typing is None and ws.active == "Packaging"
    finally:
        app.destroy()


def test_project_links_and_settings(tmp_path, monkeypatch):
    from gui import ForensicPackApp
    from gui_components import settings_window
    from gui_components.themes import theme

    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    opened = []
    monkeypatch.setattr(settings_window.webbrowser, "open_new_tab", lambda url: opened.append(url) or True)
    try:
        display = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    display.destroy()
    app = ForensicPackApp()
    initial = theme.current_theme_name
    try:
        ws = app.workspace
        app.geometry("1040x640")
        app.update()
        assert ws.links.credit.cget("text") == "Developed by"
        assert ws.links.developer.cget("text") == "github.com/w617"
        assert ws.links.repository.winfo_ismapped() and ws.rail.settings.winfo_ismapped()
        ws.links.repository.configure(width=22)
        ws.rail.toggle()
        app.update()
        assert ws.links.winfo_width() >= ws.links.winfo_reqwidth()
        assert ws.links.repository.winfo_width() >= ws.links.repository.winfo_reqwidth()
        ws.rail.settings.invoke()
        app.update()
        win = app._settings_window
        ws.rail.settings.invoke()
        assert win.winfo_ismapped() and app._settings_window is win
        assert win.links.developer.cget("text") == "github.com/w617"
        assert win.links.repository.cget("text") == "github.com/w617/ForensicPack"
        assert win.license.cget("state") == "disabled"
        assert win.license.get("1.0", "end").split() == win.license_text.split()[2:]
        assert win.license_text.startswith("MIT License\n\nCopyright (c) 2026 ForensicPack contributors")
        copied = []
        monkeypatch.setattr(win, "clipboard_clear", copied.clear)
        monkeypatch.setattr(win, "clipboard_append", copied.append)
        win.copy.invoke()
        assert copied == [win.license_text]
        timer = win._reset_timer
        win.copy.invoke()
        assert timer not in app.tk.call("after", "info")
        other = "dark" if initial == "light" else "light"
        win.modes[other].invoke()
        app.update()
        assert theme.current_theme_name == win.appearance.get() == other
        assert win.license.cget("bg") == theme.BG2
        ws.rail.mode.invoke()
        app.update()
        assert theme.current_theme_name == win.appearance.get() == initial
        assert opened == []
        for links in (ws.links, win.links):
            links.developer.invoke()
            links.repository.invoke()
        assert opened == ["https://github.com/w617", "https://github.com/w617/ForensicPack"] * 2
        timer = win._reset_timer
        win.destroy()
        assert timer not in app.tk.call("after", "info")
        monkeypatch.setattr(settings_window, "resolve_gui_asset_path", lambda _: tmp_path / "missing")
        ws.rail.settings.invoke()
        app.update()
        assert app._settings_window.copy.instate(["disabled"])
        assert "LICENSE.txt" in app._settings_window.license.get("1.0", "end")
    finally:
        theme.current_theme_name = initial
        app.destroy()


@pytest.mark.parametrize("unavailable,consent", [(False, True), (True, False)])
def test_github_link_without_browser(monkeypatch, unavailable, consent):
    from unittest.mock import Mock
    from gui_components import settings_window

    link = Mock()
    launch = Mock(return_value=False, side_effect=OSError if unavailable else None)
    monkeypatch.setattr(settings_window.webbrowser, "open_new_tab", launch)
    ask = Mock(return_value=consent)
    monkeypatch.setattr(settings_window.messagebox, "askyesno", ask)
    url = "https://github.com/w617"
    settings_window.ProjectLinks._open(link, url)
    assert url in ask.call_args.args[1]
    if consent:
        link.clipboard_append.assert_called_once_with(url)
    else:
        link.clipboard_clear.assert_not_called()
        link.clipboard_append.assert_not_called()
