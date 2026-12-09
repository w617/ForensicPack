from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from evidence_browser import available_locations, list_directory, drop_target
from gui_components.evidence_browser import EvidenceBrowser


def test_directory_listing(tmp_path):
    folder = tmp_path / "case folder"
    folder.mkdir()
    (folder / "inside.bin").write_bytes(b"not listed")
    source = tmp_path / "evidence ü.txt"
    source.write_bytes(b"data")
    rows, truncated = list_directory(tmp_path)
    assert not truncated
    assert [(r.path, r.kind, r.size) for r in rows] == [(folder, "Folder", None), (source, "File", 4)]
    assert source.read_bytes() == b"data"


def test_limit_and_invalid_path(tmp_path):
    for name in ("a", "b"):
        (tmp_path / name).write_bytes(b"test")
    rows, truncated = list_directory(tmp_path, limit=1)
    assert len(rows) == 1 and truncated
    with pytest.raises(ValueError, match="absolute"):
        list_directory(Path("relative"))
    with pytest.raises(OSError):
        list_directory(tmp_path / "missing")


def test_link_not_selectable(tmp_path):
    folder = tmp_path / "target"
    folder.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(folder, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation unavailable")
    rows, _ = list_directory(tmp_path)
    assert not next(r for r in rows if r.path == link).selectable
    with pytest.raises(ValueError, match="reparse"):
        list_directory(link)


def test_drop_targets():
    queue = (400, 0, 800, 400)
    dest = (0, 400, 800, 450)
    assert drop_target(500, 200, queue, dest) == "queue"
    assert drop_target(200, 420, queue, dest) == "destination"
    assert drop_target(200, 200, queue, dest) is None
    assert drop_target(800, 420, queue, dest) is None


def test_locations_are_absolute():
    assert all(path.is_absolute() for path in available_locations())


@pytest.mark.parametrize("target,busy,expected", [
    ("queue", False, "add_paths"),
    ("destination", False, "drop_destination"),
    (None, False, None),
    ("queue", True, None),
])
def test_release_dispatch(target, busy, expected, tmp_path):
    paths = (tmp_path / "case 1", tmp_path / "case 2")
    intake = Mock()
    intake.busy.return_value = busy
    browser = SimpleNamespace(drag=(1, 1, paths, True), enabled=True, pending=False,
                              intake=intake, target=lambda _event: target, cancel_drag=Mock())
    EvidenceBrowser.release(browser, SimpleNamespace())
    browser.cancel_drag.assert_called_once()
    if expected == "add_paths":
        intake.add_paths.assert_called_once_with(paths)
        intake.drop_destination.assert_not_called()
    elif expected == "drop_destination":
        intake.drop_destination.assert_called_once_with(paths)
        intake.add_paths.assert_not_called()
    else:
        intake.add_paths.assert_not_called()
        intake.drop_destination.assert_not_called()


def test_click_is_not_a_drop(tmp_path):
    intake = Mock()
    intake.busy.return_value = False
    browser = SimpleNamespace(drag=(1, 1, (tmp_path,), False), enabled=True, pending=False,
                              intake=intake, target=Mock(), cancel_drag=Mock(),
                              tree=Mock(), rows={})
    EvidenceBrowser.release(browser, SimpleNamespace(y=1))
    browser.target.assert_not_called()
    intake.add_paths.assert_not_called()
    intake.drop_destination.assert_not_called()
