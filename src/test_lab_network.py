import datetime as dt
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from history import HistoryStore
from lab_network import enqueue, fleet, listener, sync, tls
from lab_policy import change
from lab_registry import export_report, ingest, register
from lab_snapshot import export_snapshot, verify_snapshot
from test_integrity_safeguards import run


def keypair(folder, name):
    key = ec.generate_private_key(ec.SECP256R1())
    secret, public = folder / (name + ".key"), folder / (name + ".pem")
    secret.write_bytes(key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
    return key, secret, public


def certificates(folder):
    now = dt.datetime.now(dt.timezone.utc)
    root = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local test CA")])
    ca, _, _ = keypair(folder, "root")
    for name, usage in (("CA", None), ("localhost", ExtendedKeyUsageOID.SERVER_AUTH),
                        ("EXAM1", ExtendedKeyUsageOID.CLIENT_AUTH)):
        key = keypair(folder, name + "-tls")[0] if usage else ca
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]) if usage else root
        builder = (x509.CertificateBuilder().serial_number(x509.random_serial_number())
                   .subject_name(subject).issuer_name(root).public_key(key.public_key())
                   .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=not usage, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False))
        if usage:
            builder = (builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                       .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False))
        else:
            builder = builder.add_extension(x509.KeyUsage(True, False, False, False, False, True,
                                                         True, None, None), critical=True)
        (folder / (name + ".crt")).write_bytes(builder.sign(ca, hashes.SHA256()).public_bytes(pem.Encoding.PEM))


def test_lab_tls(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    store = HistoryStore(tmp_path / "central.db")
    keys = tmp_path / "keys"
    keys.mkdir()
    certificates(keys)
    _, private, public = keypair(keys, "EXAM1")
    _, admin, trusted = keypair(keys, "admin")
    source = tmp_path / "case"
    source.mkdir()
    (source / "test").write_bytes(b"synthetic")
    result = run(source, tmp_path / "output")
    report = tmp_path / "report.json"
    export_report("EXAM1", [result.run_id], private, public, report)
    change("initialize", admin, trusted, "local test", store=store)
    change("enroll", admin, trusted, "test", "EXAM1", public, store=store)
    server = tls(keys / "CA.crt", keys / "localhost.crt", keys / "localhost-tls.key", True)
    client = tls(keys / "CA.crt", keys / "EXAM1.crt", keys / "EXAM1-tls.key")
    with listener("127.0.0.1", 0, server, keys, store=store) as lab:
        thread = threading.Thread(target=lab.serve_forever, daemon=True)
        thread.start()
        try:
            port = lab.server_address[1]
            args = ("localhost", port, client, "EXAM1")
            with pytest.raises(ssl.SSLError):
                sync("127.0.0.1", *args[1:])
            with pytest.raises(ValueError):
                sync(*args[:3], "OTHER")
            from cli import run_cli
            import json
            profile = tmp_path / "contact.json"
            profile.write_text(json.dumps(dict(host="localhost", port=port, station="EXAM1", ca=str(keys / "CA.crt"),
                                                cert=str(keys / "EXAM1.crt"), tls_key=str(keys / "EXAM1-tls.key"))))
            schedule = ["schedule", "check-in", "--name", "lab", "--config", str(profile)]
            assert run_cli(schedule + ["--allow-scrub"]) == 1
            assert run_cli(schedule) == 0
            assert run_cli(["schedule", "tick"]) == 0
            profile.write_text(profile.read_text() + " ")
            with HistoryStore().connect() as db:
                db.execute("UPDATE local_schedule SET due=0")
            assert run_cli(["schedule", "tick"]) == 1
            with HistoryStore().connect() as db:
                assert db.execute("SELECT state FROM local_schedule").fetchone()[0] == "paused"
            assert sync(*args, report=report)["status"] == "accepted"
            with pytest.raises(ValueError):
                sync(*args, report=report)
            req = enqueue("EXAM1", result.run_id, admin, trusted, store=store)
            assert sync(*args)["status"] == "accepted"
            assert fleet(store)["jobs"][0]["status"] == "pending"
            assert fleet(store)["stations"][0]["reported_admin_pin"] == "unknown"
            with pytest.raises(ValueError, match="pin differs"):
                sync(*args, admin=public, private=private, public=public)
            assert fleet(store)["stations"][0]["reported_admin_pin"] == "differs"
            response = sync(*args, admin=trusted, private=private, public=public)
            assert response["job"] == req["job"] and response["status"] == "pass"
            assert fleet(store)["jobs"][0]["status"] == "pass"
            assert fleet(store)["stations"][0]["last_contact"]
            assert fleet(store)["stations"][0]["reported_admin_pin"] == "matches"
            assert len(HistoryStore().events(result.run_id)) == 1
            head = fleet(store)["policy_head"]
            audit = tmp_path / "audit.json"
            exported = export_snapshot(audit, admin, trusted, head, True, store=store)
            verified = verify_snapshot(audit, trusted, trusted, head)
            assert exported["sha256"] == verified["sha256"]
            assert verified["administrator_attested_counts"] == {
                "lab_contacts": 1, "lab_reports": 1, "lab_dispatch": 1}
            from lab_policy import succession
            _, new, new_public = keypair(keys, "next")
            succession("rotate-admin", admin, new_public, head, "rotation", new, store=store)
            station = fleet(store)["stations"][0]
            assert station["reported_admin_pin"] == "differs" and station["server_policy_changed_since_contact"]
            assert sync(*args)["status"] == "accepted"
            station = fleet(store)["stations"][0]
            assert not station["server_policy_changed_since_contact"]
            assert station["reported_admin_pin"] == "unknown"
            with pytest.raises(ValueError, match="pin differs"):
                sync(*args, admin=trusted, private=private, public=public)
            assert fleet(store)["stations"][0]["reported_admin_pin"] == "differs"
            change("revoke", new, new_public, "suspended", "EXAM1", store=store)
            with pytest.raises(ValueError):
                sync(*args)
        finally:
            lab.shutdown()
            thread.join(5)


def test_fleet_screen(tmp_path):
    import tkinter as tk
    from tkinter import ttk
    from lab_dialog import fleet_window
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        store = HistoryStore(tmp_path / "lab.db")
        _, admin, pin = keypair(tmp_path, "admin")
        _, _, station = keypair(tmp_path, "station")
        change("initialize", admin, pin, "test", store=store)
        change("enroll", admin, pin, "test", "A", station, store=store)
        win = fleet_window(root, store)
        root.update()
        panel = win.winfo_children()[0]
        tabs = next(w for w in panel.winfo_children() if isinstance(w, ttk.Notebook))
        assert tabs.winfo_children()[0].get_children() == ("A",)
        assert len(tabs.tabs()) == 3
    finally:
        root.destroy()


def test_snapshot_station_keys(tmp_path, monkeypatch):
    import base64
    import hashlib
    from lab_network import RESULT, enqueue, fleet
    from lab_registry import ingest
    from lab_snapshot import export_snapshot, verify_snapshot
    from provenance import sign_bytes
    from signed_custody import canonical
    from history import utc_now
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    store = HistoryStore(tmp_path / "central.db")
    keys = tmp_path / "keys"
    keys.mkdir()
    _, private, public = keypair(keys, "EXAM1")
    _, admin, trusted = keypair(keys, "admin")
    source = tmp_path / "case"
    source.mkdir()
    (source / "test").write_bytes(b"synthetic")
    result = run(source, tmp_path / "output")
    report = tmp_path / "report.json"
    export_report("EXAM1", [result.run_id], private, public, report)
    change("initialize", admin, trusted, "local test", store=store)
    change("enroll", admin, trusted, "test", "EXAM1", public, store=store)
    assert ingest("EXAM1", report, public, store=store)["accepted"] == 1
    request = enqueue("EXAM1", result.run_id, admin, trusted, store=store)
    with store.connect() as db:
        raw = db.execute("SELECT envelope FROM lab_dispatch WHERE job=?", (request["job"],)).fetchone()[0]
        receipt = dict(schema=RESULT, station="EXAM1", job=request["job"], status="pass",
                       request_sha256=hashlib.sha256(raw).hexdigest())
        signature = sign_bytes(canonical(receipt), private)
        db.execute("UPDATE lab_dispatch SET outcome='pass',completed=?,receipt=? WHERE job=?",
                   (utc_now(), canonical(dict(result=receipt, signature=base64.b64encode(signature).decode())),
                    request["job"]))
    head = fleet(store)["policy_head"]
    audit = tmp_path / "audit.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    station_keys = tmp_path / "station-keys"
    station_keys.mkdir()
    (station_keys / "EXAM1.pem").write_bytes(public.read_bytes())
    verified = verify_snapshot(audit, trusted, trusted, head, [station_keys])
    counts = verified["workstation_verification"]
    assert counts["reports_verified"] == 1 and counts["receipts_verified"] == 1
    assert counts["assignments_verified"] == 1 and counts["assignments_without_administrator_key"] == 0
    assert counts["stations"]["EXAM1"]["supplied_keys"] == 1
    assert counts["stations"]["EXAM1"]["reports"] == 1
    assert "reverified" in verified["scope"]

def _snapshot_fixture(tmp_path, monkeypatch):
    """Build one signed report and one receipt for workstation EXAM1."""
    import base64
    import hashlib
    from lab_network import RESULT, enqueue, fleet
    from lab_registry import ingest
    from provenance import sign_bytes
    from signed_custody import canonical
    from history import utc_now
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    store = HistoryStore(tmp_path / "central.db")
    keys = tmp_path / "keys"
    keys.mkdir()
    _, private, public = keypair(keys, "EXAM1")
    _, admin, trusted = keypair(keys, "admin")
    source = tmp_path / "case"
    source.mkdir()
    (source / "test").write_bytes(b"synthetic")
    result = run(source, tmp_path / "output")
    report = tmp_path / "report.json"
    export_report("EXAM1", [result.run_id], private, public, report)
    change("initialize", admin, trusted, "local test", store=store)
    change("enroll", admin, trusted, "test", "EXAM1", public, store=store)
    assert ingest("EXAM1", report, public, store=store)["accepted"] == 1
    request = enqueue("EXAM1", result.run_id, admin, trusted, store=store)
    with store.connect() as db:
        raw = db.execute("SELECT envelope FROM lab_dispatch WHERE job=?", (request["job"],)).fetchone()[0]
        receipt = dict(schema=RESULT, station="EXAM1", job=request["job"], status="pass",
                       request_sha256=hashlib.sha256(raw).hexdigest())
        signature = sign_bytes(canonical(receipt), private)
        db.execute("UPDATE lab_dispatch SET outcome='pass',completed=?,receipt=? WHERE job=?",
                   (utc_now(), canonical(dict(result=receipt, signature=base64.b64encode(signature).decode())),
                    request["job"]))
    return store, keys, admin, trusted, public, private, fleet(store)["policy_head"]

def test_snapshot_station_key_rotation(tmp_path, monkeypatch):
    from lab_snapshot import export_snapshot, verify_snapshot
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    second = tmp_path / "second"
    second.mkdir()
    _, second_private, second_public = keypair(keys, "EXAM1-new")
    change("rotate", admin, trusted, "rotated key", "EXAM1", second_public, store=store)
    runs = [r["run"] for r in register(store=store)]
    rotated = tmp_path / "rotated.json"
    export_report("EXAM1", runs[:1], second_private, second_public, rotated)
    ingest("EXAM1", rotated, second_public, store=store)
    head = fleet(store)["policy_head"]
    audit = tmp_path / "audit.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    first = tmp_path / "first"
    first.mkdir()
    (first / "EXAM1.pem").write_bytes(public.read_bytes())
    with pytest.raises(ValueError, match="recorded public key"):
        verify_snapshot(audit, trusted, trusted, head, [first])
    (second / "EXAM1.pem").write_bytes(second_public.read_bytes())
    result = verify_snapshot(audit, trusted, trusted, head, [first, second])
    assert result["workstation_verification"]["reports_verified"] == 2
    assert result["workstation_verification"]["stations"]["EXAM1"]["recorded_keys"] == 2
    assert result["workstation_verification"]["stations"]["EXAM1"]["supplied_keys"] == 2


def test_snapshot_dispatch_replays_intermediate_administrator(tmp_path, monkeypatch):
    import base64
    import hashlib
    from lab_network import RESULT, enqueue, fleet
    from lab_policy import succession
    from lab_snapshot import export_snapshot, verify_snapshot
    from provenance import sign_bytes
    from signed_custody import canonical
    from history import utc_now
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    store = HistoryStore(tmp_path / "central.db")
    keys = tmp_path / "keys"
    keys.mkdir()
    _, private, public = keypair(keys, "EXAM1")
    _, admin, trusted = keypair(keys, "admin")
    source = tmp_path / "case"
    source.mkdir()
    (source / "test").write_bytes(b"synthetic")
    result = run(source, tmp_path / "output")
    report = tmp_path / "report.json"
    export_report("EXAM1", [result.run_id], private, public, report)
    head = change("initialize", admin, trusted, "local test", store=store)["head"]
    head = change("enroll", admin, trusted, "test", "EXAM1", public, store=store, expected_head=head)["head"]
    assert ingest("EXAM1", report, public, store=store)["accepted"] == 1
    middle = tmp_path / "middle"
    middle.mkdir()
    _, middle_private, middle_public = keypair(middle, "admin2")
    head = succession("rotate-admin", admin, middle_public, head, "first", middle_private, store=store)["head"]
    request = enqueue("EXAM1", result.run_id, middle_private, middle_public, store=store)
    with store.connect() as db:
        raw = db.execute("SELECT envelope FROM lab_dispatch WHERE job=?", (request["job"],)).fetchone()[0]
        receipt = dict(schema=RESULT, station="EXAM1", job=request["job"], status="pass",
                       request_sha256=hashlib.sha256(raw).hexdigest())
        signature = sign_bytes(canonical(receipt), private)
        db.execute("UPDATE lab_dispatch SET outcome='pass',completed=?,receipt=? WHERE job=?",
                   (utc_now(), canonical(dict(result=receipt, signature=base64.b64encode(signature).decode())),
                    request["job"]))
    final = tmp_path / "final"
    final.mkdir()
    _, final_private, final_public = keypair(final, "admin3")
    head = succession("rotate-admin", middle_private, final_public, head, "second", final_private,
                      store=store)["head"]
    audit = tmp_path / "audit.json"
    export_snapshot(audit, final_private, final_public, head, True, store=store)
    station = tmp_path / "station-key"
    station.mkdir()
    (station / "EXAM1.pem").write_bytes(public.read_bytes())
    result = verify_snapshot(audit, trusted, final_public, head, [station])
    counts = result["workstation_verification"]
    assert counts["assignments_verified"] == 1
    assert counts["assignments_without_administrator_key"] == 0
    assert counts["receipts_verified"] == 1


def test_snapshot_station_key_checks(tmp_path, monkeypatch):
    import json
    from lab_snapshot import export_snapshot, verify_snapshot
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    audit = tmp_path / "audit.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    good = tmp_path / "good"
    good.mkdir()
    (good / "EXAM1.pem").write_bytes(public.read_bytes())
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="workstation"):
        verify_snapshot(audit, trusted, trusted, head, [empty])
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _, _, other = keypair(elsewhere, "EXAM1")
    wrong = tmp_path / "wrong"
    wrong.mkdir()
    (wrong / "EXAM1.pem").write_bytes(other.read_bytes())
    with pytest.raises(ValueError, match="recorded public key"):
        verify_snapshot(audit, trusted, trusted, head, [wrong])
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "EXAM1.pem").write_bytes(public.read_bytes())
    (mixed / "notes.txt").write_text("synthetic")
    with pytest.raises(ValueError, match="key folder"):
        verify_snapshot(audit, trusted, trusted, head, [mixed])

def test_snapshot_station_signature_tamper(tmp_path, monkeypatch):
    import base64
    import json
    from lab_snapshot import export_snapshot, verify_snapshot
    from provenance import sign_bytes
    from signed_custody import canonical
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    audit = tmp_path / "audit.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    good = tmp_path / "good"
    good.mkdir()
    (good / "EXAM1.pem").write_bytes(public.read_bytes())
    assert verify_snapshot(audit, trusted, trusted, head, [good])["status"] == "verified"

    def resign(body, name):
        data = canonical(dict(body=body, signature=base64.b64encode(sign_bytes(canonical(body), admin)).decode("ascii")))
        target = tmp_path / name
        target.write_bytes(data)
        return target

    original = json.loads(audit.read_bytes())["body"]

    body = json.loads(canonical(original))
    body["audit"]["lab_reports"][0]["envelope"]["report"]["runs"][0]["status"] = "altered"
    with pytest.raises(ValueError, match="report signature"):
        verify_snapshot(resign(body, "report-tamper.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    body["audit"]["lab_dispatch"][0]["receipt"]["result"]["status"] = "review"
    with pytest.raises(ValueError, match="receipt"):
        verify_snapshot(resign(body, "receipt-tamper.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    body["audit"]["lab_dispatch"][0]["envelope"]["request"]["expires"] += 1
    with pytest.raises(ValueError, match="registry row"):
        verify_snapshot(resign(body, "request-tamper.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    body["audit"]["lab_dispatch"][0]["receipt"] = None
    incomplete = resign(body, "incomplete-job.json")
    for supplied in (None, [good]):
        with pytest.raises(ValueError, match="receipt"):
            verify_snapshot(incomplete, trusted, trusted, head, supplied)

    body = json.loads(canonical(original))
    body["audit"]["lab_dispatch"][0]["admin"] = "e"*64
    with pytest.raises(ValueError, match="administrator absent"):
        verify_snapshot(resign(body, "unknown-admin.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    body["audit"]["lab_dispatch"].append(body["audit"]["lab_dispatch"][0])
    with pytest.raises(ValueError, match="registry row"):
        verify_snapshot(resign(body, "duplicate-job.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    body["audit"]["lab_reports"] = []
    with pytest.raises(ValueError, match="no signed workstation reports"):
        verify_snapshot(resign(body, "missing-reports.json"), trusted, trusted, head, [good])

    body = json.loads(canonical(original))
    del body["audit"]["lab_dispatch"]
    with pytest.raises(ValueError, match="audit sections"):
        verify_snapshot(resign(body, "missing-dispatch.json"), trusted, trusted, head, [good])


def test_snapshot_explicit_verification_scope(tmp_path, monkeypatch):
    from recipient_verify import main
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    policy = tmp_path / "policy.json"
    exported = export_snapshot(policy, admin, trusted, head, store=store)
    args = ["lab-verify-snapshot", "--input", str(policy), "--initial-public", str(trusted),
            "--admin-public", str(trusted), "--expected-head", head]
    assert main(args + ["--snapshot-sha256", exported["sha256"]]) == 0
    assert main(args + ["--snapshot-sha256", "0" * 64]) == 1
    assert main(args + ["--station-keys", str(public)]) == 1
    assert main(args + ["--station-keys", str(tmp_path / "missing.pem")]) == 1

    # Corruption of a completed job cannot turn a missing receipt into a pass.
    with store.connect() as db:
        db.execute("UPDATE lab_dispatch SET receipt=NULL")
    assert fleet(store)["jobs"][0]["status"] == "incomplete"
    with store.connect() as db:
        db.execute("UPDATE lab_dispatch SET completed=NULL,outcome=NULL")
    audit = tmp_path / "pending.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    data = verify_snapshot(audit, trusted, trusted, head, [public])
    assert data["workstation_verification"]["assignments_without_completion"] == 1
    assert data["workstation_verification"]["receipts_verified"] == 0


def test_snapshot_requires_signed_enrollment_history(tmp_path, monkeypatch):
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    other = HistoryStore(tmp_path / "unmanaged.db")
    # Legacy unmanaged reports remain accessible under the administrator attestation.
    ingest("EXAM1", tmp_path / "report.json", public, store=other)
    head = change("initialize", admin, trusted, "new lab", store=other)["head"]
    audit = tmp_path / "legacy.json"
    export_snapshot(audit, admin, trusted, head, True, store=other)
    assert verify_snapshot(audit, trusted, trusted, head)["administrator_attested_counts"]["lab_reports"] == 1
    with pytest.raises(ValueError, match="never enrolled"):
        verify_snapshot(audit, trusted, trusted, head, [public])


def test_interrupted_claim_yields_signed_review_and_unblocks_next_job(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import lab_assignment
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    run_id = register(store=store)[0]["run"]
    certificates(keys)
    first, second = [enqueue("EXAM1", run_id, admin, trusted, store=store) for _ in range(2)]
    server = tls(keys / "CA.crt", keys / "localhost.crt", keys / "localhost-tls.key", True)
    client = tls(keys / "CA.crt", keys / "EXAM1.crt", keys / "EXAM1-tls.key")
    started, unblock = threading.Event(), threading.Event()

    def interrupt(*args, **kwargs):
        started.set()
        assert unblock.wait(10)
        raise OSError("Synthetic interruption")

    with listener("127.0.0.1", 0, server, keys, store=store) as lab:
        thread = threading.Thread(target=lab.serve_forever, daemon=True)
        thread.start()

        def contact():
            return sync("localhost", lab.server_address[1], client, "EXAM1",
                        admin=trusted, private=private, public=public)

        try:
            with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
                patch.setattr(lab_assignment, "scrub", interrupt)
                running = pool.submit(contact)
                try:
                    assert started.wait(10)
                    with pytest.raises(OSError):
                        contact()
                    assert fleet(store)["jobs"][1]["status"] == "pending"
                finally:
                    unblock.set()
                with pytest.raises(OSError, match="Synthetic interruption"):
                    running.result(timeout=10)
            recovered = contact()
            assert recovered["status"] == "review" and recovered["job"] == first["job"]
            assert not HistoryStore().events(run_id)
            with HistoryStore().connect() as db:
                row = db.execute("SELECT * FROM lab_interrupted_claims").fetchone()
                assert row["job"] == first["job"] and row["reason"]
            following = contact()
            assert following["status"] == "pass" and following["job"] == second["job"]
            assert len(HistoryStore().events(run_id)) == 1
            audit = tmp_path / "recovery.json"
            export_snapshot(audit, admin, trusted, head, True, store=store)
            counts = verify_snapshot(audit, trusted, trusted, head, [public])["workstation_verification"]
            assert counts["assignments_verified"] == counts["receipts_verified"] == 3
        finally:
            lab.shutdown()
            thread.join(5)

def test_fleet_live_state_and_policy_drift(tmp_path):
    import datetime as dt
    from lab_network import _tables
    store = HistoryStore(tmp_path / "lab.db")
    _, admin, pin = keypair(tmp_path, "admin")
    _, _, station = keypair(tmp_path, "station")
    head = change("initialize", admin, pin, "test", store=store)["head"]
    head = change("enroll", admin, pin, "test", "A", station, store=store)["head"]
    data = fleet(store)
    assert data["stations"][0]["live"] == "never" and data["stations"][0]["policy_drift"] is None
    assert data["live_window_seconds"] == 300 and "not proof of availability" in data["scope"]
    fingerprint = data["stations"][0]["key"]
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")
    with store.connect() as db:
        _tables(db)
        db.execute("INSERT OR REPLACE INTO lab_contacts VALUES(?,?,?,?)", ("A", fingerprint, now, head))
    data = fleet(store)
    assert data["stations"][0]["live"] == "live" and data["stations"][0]["policy_drift"] is False
    with store.connect() as db:
        db.execute("UPDATE lab_contacts SET seen='2020-01-01T00:00:00+00:00' WHERE station='A'")
    assert fleet(store)["stations"][0]["live"] == "stale"
    with store.connect() as db:
        db.execute("UPDATE lab_contacts SET policy='older-head' WHERE station='A'")
    assert fleet(store)["stations"][0]["policy_drift"] is True
    with pytest.raises(ValueError):
        fleet(store, live_seconds=10)
    with store.connect() as db:
        db.execute("UPDATE lab_contacts SET fingerprint='other' WHERE station='A'")
    data = fleet(store)
    assert data["stations"][0]["live"] == "never" and data["stations"][0]["last_contact"] is None
