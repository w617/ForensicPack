from pathlib import Path

import pytest

from intake import IntakeItem, validate_items, prepare_queue, run_queue, save_queue, load_queue
from models import CancellationToken
from test_hardening_core import config_for


def test_reject_overlap_duplicate_names(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    nested = root / "nested"
    nested.mkdir()
    with pytest.raises(ValueError, match="overlapping"):
        validate_items([IntakeItem(root), IntakeItem(nested)])
    other = tmp_path / "other" / "root"
    other.mkdir(parents=True)
    with pytest.raises(ValueError, match="basename"):
        validate_items([IntakeItem(root), IntakeItem(other)])


def test_queue_roundtrip_and_package(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "metadata"))
    a = tmp_path / "a" / "first.txt"
    b = tmp_path / "b" / "second.txt"
    for p in (a, b):
        p.parent.mkdir()
        p.write_bytes(b"evidence")
    dest = tmp_path / "output"
    dest.mkdir()
    items = [IntakeItem(a, "Large Evidence ZIP (Store)"), IntakeItem(b, "Smart Evidence ZIP")]
    saved = tmp_path / "queue.json"
    save_queue(saved, items, dest)
    loaded, target = load_queue(saved)
    assert loaded == items
    assert Path(target) == dest
    base = config_for(a.parent, dest, delete_source=True)
    plan = prepare_queue(items, base)
    assert plan["sizes"] == [8, 8]
    assert all(cfg.verify_member_hashes and not cfg.delete_source for cfg in plan["configs"])
    report = run_queue(items, base, CancellationToken(), lambda *_: None)
    assert Path(report).is_file()
    assert a.exists() and b.exists()
    assert sorted(p.name for p in dest.iterdir()) == ["first.txt.zip", "second.txt.zip"]
    with pytest.raises(ValueError, match="Existing archive"):
        prepare_queue(items, base)


def test_queue_does_not_silently_disable_encryption(tmp_path):
    from intake import item_config

    source = tmp_path / "source"
    source.mkdir()
    evidence = source / "file"
    evidence.write_bytes(b"data")
    output = tmp_path / "output"
    output.mkdir()
    base = config_for(source, output, password="test")
    with pytest.raises(ValueError, match="Password protection"):
        item_config(base, IntakeItem(evidence, "Smart Evidence ZIP"))
