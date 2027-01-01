"""Report-only retention review and dry-run tier forecasting tests."""
import datetime as dt
import json
from pathlib import Path

import pytest

from cli import build_parser, run_cli
from history import HistoryStore, utc_now
from lifecycle import retirement_guard, retention_report, set_policy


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


def test_hold_variants_and_undated_release(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path))
    db = HistoryStore()
    seed(db, "r1", "Case-A", 42)
    seed(db, "r2", "Case-B", 43)
    seed(db, "r3", "Case-C", 44)
    for case, hold, date in (("CASE-A", "on", ""), ("case-a", "off", "2000-01-01"),
                             ("case-b", "off", "2099-01-01"), ("CASE-B", "off", "2000-01-01"),
                             ("Case-C", "on", ""), ("Case-C", "off", "")):
        args = ["set-case-policy", "--case-id", case, "--hold", hold, "--reason", "test"]
        assert run_cli(args + (["--retain-until", date] if date else [])) == 0
    capsys.readouterr()
    assert run_cli(["retention-report"]) == 0
    cases = {item["case"]: item for item in json.loads(capsys.readouterr().out)["cases"]}
    assert cases["Case-A"]["hold"] and cases["Case-A"]["status"] == "held"
    assert cases["Case-B"]["status"] == "retained" and cases["Case-B"]["retain_until"] == "2099-01-01"
    assert cases["Case-C"]["status"] == "released" and cases["Case-C"]["recommendation"] == "review"
    for case, entry in cases.items():
        with retirement_guard(case, store=db) as block:
            assert bool(block) == (entry["recommendation"] == "retain")


def tier_args(tmp_path, case="DEMO", **roots):
    args = ["--case-id", case, "--warm-after", "0", "--cold-after", "1"]
    for tier in ("hot", "warm", "cold"):
        root = roots.get(tier, tmp_path / tier)
        root.mkdir(parents=True, exist_ok=True)
        (root / ".forensicpack-media").write_text(tier)
        args.extend(["--" + tier, str(root), tier])
    return args


def test_tier_forecast_and_dry_run(tmp_path, monkeypatch):
    import engine
    from test_hardening_core import config_for, callbacks
    from tier_storage import advance, forecast, tier_plan
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "appdata"))
    source = tmp_path / "source"
    source.mkdir()
    (source / "one.txt").write_bytes(bytes(range(256)) * 1024)
    result = engine.run_session(config_for(source, tmp_path / "out",
                                case_metadata={"Case ID": "DEMO"}), callbacks())[0]
    assert result.content_verify == "PASS"
    store = HistoryStore()
    config = tier_plan(build_parser().parse_args(["tier-forecast", *tier_args(tmp_path)]))
    plan = forecast(config, store)
    assert plan["status"] == "pass" and plan["dry_run"]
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


def pack(tmp_path, name, case="DEMO"):
    import engine
    from test_hardening_core import config_for, callbacks
    source = tmp_path / name
    item = source / "evidence"
    item.mkdir(parents=True, exist_ok=True)
    (item / "original").write_text(name)
    config = config_for(source, tmp_path / ("out-" + name), case_metadata={"Case ID": case})
    result, = engine.run_session(config, callbacks())
    assert result.content_verify == "PASS"
    return result


@pytest.mark.parametrize("case", ["DEMO", "OTHER"])
def test_preflight_protects_every_source_before_any_placement(tmp_path, monkeypatch, capsys, case):
    from tier_storage import place, replicate
    from vault import vault
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    db = HistoryStore()
    set_policy(case, True, "", "hold")
    item = tmp_path / "A/evidence"
    medium = item / "warm"
    args = tier_args(tmp_path, warm=medium)
    a = pack(tmp_path, "A", case)
    b = pack(tmp_path, "B")
    before = {p: p.read_bytes() for p in item.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert run_cli(["tier-forecast", *args]) == 1
    assert "overlaps" in capsys.readouterr().out
    assert run_cli(["schedule", "tiering", "--name", "protect", *args]) == 0
    assert run_cli(["schedule", "tick"]) == 1
    with db.connect() as conn:
        assert conn.execute("SELECT state FROM local_schedule WHERE name='protect'").fetchone()[0] == "paused"
    with pytest.raises(ValueError, match="overlaps"):
        place(b.run_id, "warm", medium, "warm", 0)
    with pytest.raises(ValueError, match="overlaps"):
        vault(b.run_id, medium)
    result = replicate(dict(run=[b.run_id, a.run_id], tier="warm", root=medium, media="warm", days=0))
    assert result["status"] == "review" and all(r["status"] == "review" for r in result["results"])
    assert not list((tmp_path / "hot").glob("fp-*"))
    assert not list(medium.glob("fp-*"))
    assert before == {p: p.read_bytes() for p in item.rglob("*") if p.is_file()}


def test_preexisting_target_cannot_contain_evidence(tmp_path, monkeypatch):
    from tier_storage import place
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    db = HistoryStore()
    result = pack(tmp_path, "B")
    root = tmp_path / "store"
    target = root / ("fp-" + db.get(result.run_id)["manifest_sha256"].lower())
    target.mkdir(parents=True)
    (root / ".forensicpack-media").write_text("media")
    with db.connect() as conn:
        conn.execute("""INSERT INTO runs(run_id, started_utc, case_name, run_dir, source_path, status)
                        VALUES ('other', ?, 'other', ?, ?, 'running/incomplete')""",
                     (utc_now(), str(tmp_path / "state/run"), str(target)))
    with pytest.raises(ValueError, match="overlaps"):
        place(result.run_id, "cold", root, "media", 0)
    assert not list(target.iterdir())


def test_cli_forecast_and_copy_refuse_cumulative_shortage(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    import shutil
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    sizes = [Path(pack(tmp_path, name).archive_path).stat().st_size for name in ("A", "B")]
    args = tier_args(tmp_path)
    capsys.readouterr()
    assert run_cli(["tier-forecast", *args]) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True
    monkeypatch.setattr(shutil, "disk_usage", lambda root: SimpleNamespace(free=max(sizes)))
    assert run_cli(["tier-forecast", *args]) == 1
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "review" and len(plan["tiers"]) == 2
    assert all(not row["sufficient"] and row["remaining"] == -min(sizes) for row in plan["tiers"])
    assert run_cli(["schedule", "tiering", "--name", "capacity", *args]) == 0
    assert run_cli(["schedule", "tick"]) == 1
    assert not list(tmp_path.glob("*/fp-*"))


def test_newest_failure_at_same_timestamp_blocks_placement(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    result = pack(tmp_path, "A")
    with HistoryStore().connect() as conn:
        now = utc_now()
        conn.executemany("INSERT INTO verification_events VALUES (?,?,?,?,?)",
                         [(name, result.run_id, now, name, "") for name in ("pass", "failed")])
    assert run_cli(["schedule", "tiering", "--name", "tie", *tier_args(tmp_path)]) == 0
    assert run_cli(["schedule", "tick"]) == 1
    assert not list(tmp_path.glob("*/fp-*"))


def test_source_enrolled_during_planning_blocks_all_copies(tmp_path, monkeypatch):
    import tier_storage
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    pack(tmp_path, "A")
    args = tier_args(tmp_path)
    assert run_cli(["schedule", "tiering", "--name", "concurrent", *args]) == 0
    digest = tier_storage.digest

    def record_run(path):
        monkeypatch.setattr(tier_storage, "digest", digest)
        with HistoryStore().connect() as conn:
            conn.execute("""INSERT INTO runs(run_id,started_utc,case_name,run_dir,source_path,status)
                            VALUES ('new', ?, 'different', ?, ?, 'running/incomplete')""",
                         (utc_now(), str(tmp_path / "state/new"), str(tmp_path / "warm")))
        return digest(path)

    monkeypatch.setattr(tier_storage, "digest", record_run)
    assert run_cli(["schedule", "tick"]) == 1
    assert not list(tmp_path.glob("*/fp-*"))
