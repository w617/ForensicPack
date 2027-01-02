"""Synthetic drive telemetry through the real CLI, packaging, reports and audit path."""
import csv
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import drive_health
import drive_mapping
import drive_review as review
import engine
from audit import verify_audit_log
from cli import run_cli
from history import HistoryStore
from test_hardening_core import callbacks, config_for
from utils import application_data_dir, metadata_output_dir


@pytest.mark.parametrize("signals, state", [
    ({}, "unknown"),
    ({"temperature_c": 31, "health": "Healthy"}, "unknown"),
    ({"predict_failure": 0, "media_errors": True}, "unknown"),
    ({"predict_failure": False, "temperature_c": 59, "wear_percent": 89}, "healthy"),
    ({"health": "Warning", "predict_failure": False}, "warning"),
    ({"operational": "OK, Degraded"}, "warning"),
    ({"temperature_c": 60}, "warning"),
    ({"wear_percent": 90}, "warning"),
    ({"available_spare_percent": 0, "spare_threshold_percent": 10}, "warning"),
    ({"health": "Unhealthy", "predict_failure": False}, "critical"),
    ({"predict_failure": True, "health": "Healthy"}, "critical"),
    ({"ata_threshold_failed": True}, "critical"),
    ({"operational": "Predictive Failure"}, "critical"),
    ({"critical_warning": 2, "media_errors": 4, "predict_failure": False}, "critical"),
])
def test_worst_signal_wins(signals, state):
    status, reasons = review.assess(signals)
    assert status == state and reasons
    if "critical_warning" in signals:
        assert "0x02" in reasons[0] and "Media errors 4" in reasons[1]


@pytest.mark.parametrize("counter", review.ERROR_COUNTERS)
def test_counter_warning_does_not_claim_failure(counter):
    assert review.assess({counter: 0, "predict_failure": False})[0] == "healthy"
    assert review.assess({counter: 1, "predict_failure": False})[0] == "warning"


@pytest.fixture
def disks(tmp_path, monkeypatch):
    src, dst = tmp_path / "source", tmp_path / "new" / "dest"
    src.mkdir()
    data = src / "sample.bin"
    data.write_bytes(b"synthetic evidence")
    rows = [
        dict(id="linux:sda", name="/dev/sda", product="Demo SSD", serial="SOURCE-123",
             size=2**30, predict_failure=False, wear_percent=40, temperature_c=38),
        dict(id="linux:sdb", name="/dev/sdb", product="Target", serial="TARGET-987",
             size=2**40, predict_failure=False, media_errors=0),
    ]
    calls = []

    def probe(ids=None):
        calls.append(ids)
        return [dict(row) for row in rows if ids is None or row["id"] in ids]

    monkeypatch.setattr(drive_mapping, "drive_id", lambda p, **kw: "linux:sdb" if p == dst else "linux:sda")
    monkeypatch.setattr(drive_health, "drives", probe)
    return src, dst, rows, calls


def test_source_representatives_include_selected_mounts(tmp_path):
    def item(device):
        return SimpleNamespace(lstat=lambda: SimpleNamespace(st_dev=device, st_mode=0))

    a, b, c = item(1), item(1), item(2)
    assert review.source_volumes([a, b, c], tmp_path, True) == [a, c]
    assert review.source_volumes([tmp_path / "gone"], tmp_path, True) == [None]


def test_targeted_review_never_creates_files_or_touches_contents(disks, monkeypatch, capsys):
    src, dst, rows, calls = disks
    rows[0]["pending_sectors"] = 2
    original = Path.open

    def forbid_reads(path, *args, **kwargs):
        assert not path.is_relative_to(src)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", forbid_reads)
    assert run_cli(["drive-health", "--source", str(src), "--output", str(dst), "--strict"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert calls == [{"linux:sda", "linux:sdb"}]
    assert report["status"] == "warning"
    assert [d["roles"] for d in report["drives"]] == [["source"], ["destination"]]
    assert report["summary"]["healthy"] == 1 and "Write blockers" in report["scope"]
    assert "SOURCE-123" not in json.dumps(report) and "_identity" not in json.dumps(report)
    assert not dst.parent.exists() and not application_data_dir().exists()
    assert list(src.iterdir()) == [src / "sample.bin"]
    with pytest.raises(SystemExit):
        run_cli(["drive-health", "--source", str(src)])
    assert len(calls) == 1


def test_shared_disk_is_read_once_and_both_roles_reported(disks):
    src, _, _, calls = disks
    report = review.preflight([src, src], src)
    assert calls == [{"linux:sda"}]
    assert report["drives"][0]["roles"] == ["source", "destination"]
    assert "same OS disk" in report["warnings"][0]


def test_no_mapping_never_falls_back_to_machine_inventory(tmp_path, monkeypatch):
    monkeypatch.setattr(drive_health, "drives", lambda **kw: pytest.fail("unrelated disk"))
    report = review.preflight(tmp_path, tmp_path / "out")
    assert report["summary"]["unknown"] == 2 and report["status"] == "unknown"
    assert not (tmp_path / "out").exists()
    review.enforce(report, "stop-on-critical")
    with pytest.raises(review.DriveHealthStop):
        review.enforce(report, "require-healthy")


def test_partial_results_and_failed_collection(disks, monkeypatch):
    src, dst, rows, _ = disks
    rows.pop()
    result = review.preflight(src, dst)
    assert result["status"] == "unknown"
    assert result["drives"][1]["roles"] == ["destination"]
    assert "unavailable" in result["drives"][1]["smart_note"]

    def error(ids):
        raise PermissionError("private device")

    monkeypatch.setattr(drive_health, "drives", error)
    result = review.preflight(src, dst)
    assert result["summary"]["unknown"] == 2
    assert "private device" not in json.dumps(result)


@pytest.mark.parametrize("index", [0, 1])
def test_default_stop_precedes_any_output_space_walk_resume_or_hashing(disks, index, monkeypatch):
    src, dst, rows, calls = disks
    rows[index]["predict_failure"] = True
    cfg = config_for(src, dst, resume_enabled=True, preflight_space_check=True)
    monkeypatch.setattr("core_v2.preflight_session", lambda *a, **kw: pytest.fail("space walk"))
    monkeypatch.setattr("engine.build_inventory", lambda *a, **kw: pytest.fail("inventory"))
    with pytest.raises(review.DriveHealthStop, match="CRITICAL"):
        engine.run_session(cfg, callbacks())
    assert len(calls) == 1 and cfg.drive_condition["status"] == "critical"
    assert not dst.parent.exists()
    # Packaging stops before creating any job, state database or case folder.
    # Only the local exception record is retained for review.
    from exception_log import search
    assert {p.name for p in application_data_dir().iterdir()} == {"history.db"}
    events, count = search("DRIVE_STOP")
    assert count == 1 and events[0]["severity"] == "critical"
    assert (src / "sample.bin").read_bytes() == b"synthetic evidence"


def test_no_preflight_only_skips_space_and_explicit_warn_retains_source(disks, capsys):
    src, dst, rows, calls = disks
    rows[0]["critical_warning"] = 8
    args = ["pack", "--source", str(src), "--output", str(dst), "--format", "ZIP", "--no-preflight"]
    assert run_cli(args) == 1
    assert not dst.exists() and "CRITICAL" in capsys.readouterr().out
    assert run_cli(args + ["--drive-health-policy", "warn", "--delete-source"]) == 1
    assert not dst.exists()
    assert run_cli(args + ["--drive-health-policy", "warn"]) == 0
    assert (src / "sample.bin").is_file() and (dst / "sample.bin.zip").is_file()
    assert len(calls) == 3


def test_job_reports_audit_and_history_without_serials(disks, monkeypatch, capsys):
    src, dst, rows, _ = disks
    rows[0]["pending_sectors"] = 1
    cfg = config_for(src, dst, report_json=True, report_pdf=True)
    messages = []
    cb = callbacks()
    cb.log_cb = lambda text, *args: messages.append(text)
    result, = engine.run_session(cfg, cb)
    assert result.status == "success" and result.content_verify == "PASS"
    assert [p.name for p in dst.iterdir()] == ["sample.bin.zip"]
    assert any("Pending sectors 1" in line for line in messages)
    assert all("SOURCE-123" not in line for line in messages)
    folder = metadata_output_dir(dst)
    report = json.loads(
        next(folder.glob("ForensicPack_Report_*.json")).read_text("utf-8"))
    assert report["session"]["drive_condition"] == cfg.drive_condition
    assert "Pending sectors 1" in next(folder.glob("ForensicPack_Report_*.txt")).read_text("utf-8")
    assert next(folder.glob("ForensicPack_Report_*.pdf")).read_bytes().startswith(b"%PDF")
    with next(folder.glob("ForensicPack_Report_*.csv")).open(encoding="utf-8") as stream:
        assert next(csv.DictReader(stream))["Drive Health"] == "warning"
    audit = Path(result.audit_log_path)
    assert verify_audit_log(audit)[0]
    events = [json.loads(line) for line in audit.read_text("utf-8").splitlines()]
    assert events[1]["event"] == "drive_condition" and events[1]["details"] == cfg.drive_condition
    assert all("history" not in row for row in cfg.drive_condition["drives"])
    for path in application_data_dir().rglob("*"):
        if path.is_file():
            assert b"SOURCE-123" not in path.read_bytes() and b"TARGET-987" not in path.read_bytes()
    rows[0]["pending_sectors"] = 3
    before = {p: p.stat().st_mtime_ns for p in application_data_dir().rglob("*")}
    sample = review.snapshot()["drives"][0]
    assert sample["history"][0]["pending_sectors"] == 1
    assert any("Pending sectors" in change and "+2" in change for change in sample["changes"])
    assert run_cli(["drive-health", "--current-only"]) == 0
    now = json.loads(capsys.readouterr().out)
    assert "history" not in now["drives"][0] and "changes" not in now["drives"][0]
    assert before == {p: p.stat().st_mtime_ns for p in application_data_dir().rglob("*")}
    rows[0]["serial"] = "REPLACEMENT-123"
    assert not review.snapshot()["drives"][0]["history"]


def test_previous_drive_history_never_inferred_from_slot_or_bridge(disks):
    src, dst, rows, _ = disks
    rows[0]["bus"] = "usb"
    rows[1]["serial"] = "00000000"
    assert all("_identity" not in row for row in review.snapshot()["drives"])
    rows[0]["smart_serial"] = True
    assert "_identity" in review.snapshot()["drives"][0]
    rows[1] = {**rows[0], "id": "linux:sdb"}
    assert all("_identity" not in row for row in review.preflight(src, dst)["drives"])


def test_history_is_bounded_deduplicated_and_optional(disks):
    _, _, rows, _ = disks
    store = HistoryStore()
    report = review.snapshot()
    with store.connect() as db:
        for n in range(review.HISTORY_LIMIT + 5):
            report["checked_at"] = f"2001-01-01T00:00:{n:02d}.000+00:00"
            report["drives"][0]["power_on_hours"] = n
            review.retain_samples(db, report)
            review.retain_samples(db, report)
    data = review.snapshot()["drives"][0]["history"]
    assert len(data) == review.HISTORY_LIMIT and data[0]["power_on_hours"] == 5
    with store.connect() as db:
        db.execute("UPDATE drive_samples SET metrics='bad'")
    rows[0]["predict_failure"] = True
    result = review.snapshot()
    assert result["status"] == "critical" and "history is unavailable" in result["warnings"][0]


def test_dry_run_and_stopped_session_never_add_history(disks):
    src, dst, rows, _ = disks
    cfg = config_for(src, dst, dry_run=True)
    engine.run_session(cfg, callbacks())
    assert not review.snapshot()["drives"][0]["history"]
    rows[0]["wear_percent"] = 97
    cfg.drive_health_policy = "require-healthy"
    with pytest.raises(review.DriveHealthStop):
        engine.run_session(cfg, callbacks())
    assert not review.snapshot()["drives"][0]["history"]


@pytest.mark.parametrize("exit_flag", [32, 64, 128])
def test_prior_errors_are_warnings_even_when_current_self_assessment_passes(exit_flag):
    signals = drive_health._smart_fields({"smart_status": {"passed": True}}, exit_flag)
    assert review.assess(signals)[0] == "warning"


def test_intake_stops_before_opening_inputs(disks, monkeypatch):
    from intake import IntakeItem, prepare_queue
    src, dst, rows, calls = disks
    dst.mkdir(parents=True)
    rows[1]["health"] = "Unhealthy"
    monkeypatch.setattr("intake.estimate_size", lambda *a: pytest.fail("Input scan started"))
    with pytest.raises(review.DriveHealthStop, match="Destination"):
        prepare_queue([IntakeItem(src / "sample.bin")], config_for(src, dst))
    assert calls == [{"linux:sda", "linux:sdb"}] and not list(dst.iterdir())


def test_unattended_watch_does_not_write_a_package_on_critical_drive(disks, tmp_path):
    import os
    from watch_intake import watch_once
    src, dst, rows, _ = disks
    watch = tmp_path / "watch"
    watch.mkdir()
    dst.mkdir(parents=True)
    rows[0]["predict_failure"] = True
    case = watch / "example"
    src.rename(case)
    marker = watch / "example.ready.json"
    marker.write_text('{"case_id":"Synthetic"}')
    for path in [marker, case, case / "sample.bin"]:
        os.utime(path, (1000000000, 1000000000))
    outcome = watch_once(watch, dst)
    assert outcome["status"] == "review" and "CRITICAL" in outcome["results"][0]["detail"]
    assert not list(dst.iterdir()) and (case / "sample.bin").read_bytes() == b"synthetic evidence"


@pytest.mark.parametrize("policy", ["stop-on-critical", "require-healthy", "warn"])
def test_restart_rechecks_media_and_never_inherits_warning_override(disks, tmp_path, policy):
    from recovery import restart
    src, dst, rows, _ = disks
    cfg = config_for(src, dst, drive_health_policy=policy)
    HistoryStore().begin("interrupted", tmp_path, src / "sample.bin", dst / "sample.bin.zip", cfg)
    if policy == "require-healthy":
        rows[0]["predict_failure"] = None
    else:
        rows[0]["critical_warning"] = 4
    fresh = tmp_path / "fresh"
    with pytest.raises(review.DriveHealthStop):
        restart("interrupted", fresh, callbacks(), accept_unbound=True)
    assert not fresh.exists() and (src / "sample.bin").is_file()


def test_case_closeout_record_separates_drive_warning_from_verification(disks):
    from case_workflow import complete_case
    src, dst, rows, _ = disks
    dst.mkdir(parents=True)
    rows[0]["media_errors"] = 2
    case = src / "case"
    case.mkdir()
    (src / "sample.bin").rename(case / "sample.bin")
    receipt = complete_case(case, dst, "Synthetic")
    assert receipt["verification"]["status"] == "content_verified"
    assert receipt["drive_condition"]["status"] == "warning"
    assert "SOURCE-123" not in Path(receipt["receipt"]).read_text("utf-8")
