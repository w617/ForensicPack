"""Report-only retention review and dry-run tier forecasting tests."""
import datetime as dt
import json
import types

import pytest

from history import HistoryStore, utc_now
from lifecycle import retention_report, set_policy


def seed(db, run_id, case_id, size):
    with db.connect() as conn:
        conn.execute("""INSERT INTO runs (run_id, started_utc, case_name, case_id, run_dir, status,
            content_verification, result_json) VALUES (?,?,?,?,?,'success','PASS',?)""",
                     (run_id, utc_now(), case_id or "UNNAMED", case_id, "run-" + run_id,
                      json.dumps({"Archive Size": size})))


def test_retention_report_states(tmp_path):
    db = HistoryStore(tmp_path / "history.db")
    today = dt.datetime.now(dt.timezone.utc).date()
    seed(db, "r1", "EXPIRED", 100)
    seed(db, "r2", "SOON", 200)
    seed(db, "r3", "HELD", 300)
    seed(db, "r4", "RETAINED", 400)
    seed(db, "r5", "NOPOLICY", 500)
    seed(db, "r6", "", 600)
    set_policy("EXPIRED", False, (today - dt.timedelta(days=3)).isoformat(), "old", store=db)
    set_policy("SOON", False, (today + dt.timedelta(days=5)).isoformat(), "soon", store=db)
    set_policy("HELD", True, "", "litigation", store=db)
    set_policy("RETAINED", False, (today + dt.timedelta(days=90)).isoformat(), "keep", store=db)
    report = retention_report(store=db, within_days=30)
    cases = {item["case"]: item for item in report["cases"]}
    assert cases["EXPIRED"]["status"] == "expired" and cases["EXPIRED"]["recommendation"] == "review"
    assert cases["SOON"]["status"] == "expiring" and cases["SOON"]["days_left"] == 5
    assert cases["HELD"]["status"] == "held" and cases["HELD"]["recommendation"] == "retain"
    assert cases["RETAINED"]["status"] == "retained"
    assert cases["NOPOLICY"]["status"] == "no-policy" and cases["NOPOLICY"]["hold"] is None
    assert report["cases"][0]["case"] == "EXPIRED" and report["review_cases"] == 4
    assert cases["UNNAMED"]["status"] == "no-policy"
    assert cases["EXPIRED"]["archive_bytes"] == 100 and cases["EXPIRED"]["packages"] == 1
    assert "not deletion authorization" in report["scope"]
    with pytest.raises(ValueError):
        retention_report(store=db, within_days=-1)
    with pytest.raises(ValueError):
        retention_report(store=db, within_days=4000)


def test_retention_report_cli(tmp_path, monkeypatch, capsys):
    from cli import run_cli
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    db = HistoryStore(tmp_path / "appdata" / "history.db")
    seed(db, "r1", "CASE1", 42)
    assert run_cli(["retention-report"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cases"][0]["case"] == "CASE1" and payload["cases"][0]["status"] == "no-policy"


def tier_config(tmp_path, case="DEMO"):
    args = types.SimpleNamespace(case_id=case, run=None, watch=None, warm_after=0, cold_after=1)
    for tier in ("hot", "warm", "cold"):
        root = tmp_path / tier
        root.mkdir()
        (root / ".forensicpack-media").write_text(tier)
        setattr(args, tier, (str(root), tier))
    from tier_storage import tier_plan
    return tier_plan(args)


def test_tier_forecast_and_dry_run(tmp_path, monkeypatch):
    import engine
    from test_hardening_core import config_for, callbacks
    from tier_storage import advance, forecast
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "one.txt").write_bytes(bytes(range(256)) * 1024)
    result = engine.run_session(config_for(source, tmp_path / "out",
                                case_metadata={"Case ID": "DEMO"}), callbacks())[0]
    assert result.content_verify == "PASS"
    store = HistoryStore()
    config = tier_config(tmp_path)
    plan = forecast(config, store)
    assert plan["status"] == "pass" and plan["dry_run"] if "dry_run" in plan else True
    assert {row["tier"] for row in plan["tiers"]} == {"hot", "warm"}
    assert all(row["planned_bytes"] > 0 and row["sufficient"] for row in plan["tiers"])
    assert not list((tmp_path / "hot").glob("fp-*"))
    dry = advance(config, store, dry_run=True)
    assert dry["dry_run"] and all(item["status"] == "planned" for item in dry["results"])
    assert not list((tmp_path / "warm").glob("fp-*"))
    real = advance(config, store)
    assert [item["status"] for item in real["results"]] == ["verified", "verified"]
    again = forecast(config, store)
    assert all(row["planned_bytes"] == 0 for row in again["tiers"])