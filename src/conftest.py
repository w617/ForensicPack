from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_forensicpack_appdata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "ForensicPackAppData"))


@pytest.fixture(autouse=True)
def collect_tk_cycles_on_main_thread(monkeypatch):
    """Release destroyed Tk interpreters before later tests start worker threads."""
    import gc
    import tkinter as tk
    import threading

    created = False
    original = tk.Tk.__init__

    def track_root(self, *args, **kwargs):
        nonlocal created
        created = True
        return original(self, *args, **kwargs)

    monkeypatch.setattr(tk.Tk, "__init__", track_root)
    yield
    if created and threading.current_thread() is threading.main_thread():
        gc.collect()
