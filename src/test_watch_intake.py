import os
import time

from watch_intake import watch_once


def test_ready_marker_packaging_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    root, output = tmp_path / "watch", tmp_path / "delivery"
    root.mkdir()
    output.mkdir()
    case = root / "case1"
    case.mkdir()
    evidence = case / "sample.txt"
    evidence.write_bytes(b"synthetic")
    assert watch_once(root, output, minimum_age=1)["results"] == []
    marker = root / "case1.ready.json"
    marker.write_text('{"case_id":"DEMO"}')
    assert watch_once(root, output, minimum_age=60)["results"][0]["status"] == "waiting_for_stability"
    for path in (case, evidence, marker):
        stamp = time.time() - 120
        os.utime(path, (stamp, stamp))
    first = watch_once(root, output)
    assert first["results"][0]["status"] == "ready_for_review", first
    assert watch_once(root, output)["results"][0]["status"] == "already_claimed"
    assert evidence.read_bytes() == b"synthetic"
    assert marker.read_text() == '{"case_id":"DEMO"}'
    assert len(list(output.glob("watch-*"))) == 1


def test_invalid_marker_and_overlapping_roots(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    root, output = tmp_path / "watch", tmp_path / "output"
    root.mkdir()
    output.mkdir()
    (root / "case").mkdir()
    (root / "case.ready.json").write_text('{"case_id":""}')
    assert watch_once(root, output)["status"] == "review"
    assert not list(output.iterdir())
    with pytest.raises(ValueError, match="separate"):
        watch_once(root, root)


def test_marker_cannot_select_parent_or_watch_root(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    root, output = tmp_path / "watch", tmp_path / "delivery"
    root.mkdir()
    output.mkdir()
    for name in (".ready.json", "..ready.json", "...ready.json"):
        (root / name).write_text('{"case_id":"DEMO"}')
    result = watch_once(root, output)
    assert result["status"] == "review"
    assert all(row["status"] == "review" for row in result["results"])
    assert not list(output.iterdir())
