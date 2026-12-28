import datetime as dt

from history import HistoryStore
from lifecycle import retirement_guard, set_policy, storage_targets, catalog, scrub


def test_policy_holds_and_retention(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    with retirement_guard("", store=db) as reason:
        assert reason is None
    set_policy("ABC", True, "", "litigation", store=db)
    with retirement_guard("abc", store=db) as reason:
        assert "hold" in reason
    with retirement_guard("", store=db) as reason:
        assert "case ID" in reason
    with retirement_guard("other", store=db) as reason:
        assert reason is None
    future = (dt.date.today() + dt.timedelta(days=10)).isoformat()
    set_policy("ABC", False, future, "retain", store=db)
    with retirement_guard("ABC", store=db) as reason:
        assert "retention" in reason
    set_policy("ABC", False, "", "authorized release", store=db)
    with retirement_guard("ABC", store=db) as reason:
        assert reason is None
    with db.connect() as conn:
        assert conn.execute("SELECT count(*) FROM case_policy_events").fetchone()[0] == 3


def test_catalog_unknown_and_storage_targets(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    assert catalog(store=db)["packages"] == []
    report = storage_targets([("hot", tmp_path), ("nas", tmp_path / "missing")])
    assert report[0]["free"] >= 0 and "error" in report[1]
    assert scrub(["missing"], store=db)["status"] == "review"


def test_hold_blocks_real_packaging_retirement_and_detects_tamper(tmp_path, monkeypatch):
    import engine
    from pathlib import Path
    from test_hardening_core import config_for, callbacks
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "source"
    source.mkdir()
    evidence = source / "one.txt"
    evidence.write_bytes(b"synthetic evidence")
    set_policy("DEMO", True, "", "hold")
    result = engine.run_session(config_for(source, tmp_path / "out", delete_source=True,
                                          case_metadata={"Case ID": "DEMO"}), callbacks())[0]
    assert result.content_verify == "PASS"
    assert result.retirement["status"] == "blocked" and "hold" in result.retirement["error"]
    assert evidence.read_bytes() == b"synthetic evidence"
    assert scrub([result.run_id])["status"] == "pass"
    archive = Path(result.archive_path)
    with archive.open("ab") as file:
        file.write(b"tamper")
    assert scrub([result.run_id])["status"] == "review"
    assert evidence.read_bytes() == b"synthetic evidence"


def test_independent_recipient_entrypoint(tmp_path, monkeypatch, capsys):
    import hashlib
    import json
    from pathlib import Path
    import engine
    from recipient_verify import main
    from test_hardening_core import config_for, callbacks
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "sender"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "one.txt").write_bytes(b"recipient test")
    result = engine.run_session(config_for(source, tmp_path / "out"), callbacks())[0]
    source.rename(tmp_path / "removed-source")
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "new-recipient"))
    manifest = Path(result.external_manifest_json)
    args = ["--manifest", str(manifest), "--archive-dir", str(tmp_path / "out"),
            "--manifest-sha256", hashlib.sha256(manifest.read_bytes()).hexdigest()]
    capsys.readouterr()
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["content_status"] == "verified"
    assert not (tmp_path / "new-recipient").exists()
