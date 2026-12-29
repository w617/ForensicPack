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
from lab_registry import export_report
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
            with pytest.raises(ValueError):
                sync(*args, admin=public, private=private, public=public)
            response = sync(*args, admin=trusted, private=private, public=public)
            assert response["job"] == req["job"] and response["status"] == "pass"
            assert fleet(store)["jobs"][0]["status"] == "pass"
            assert fleet(store)["stations"][0]["last_contact"]
            assert len(HistoryStore().events(result.run_id)) == 1
            head = fleet(store)["policy_head"]
            audit = tmp_path / "audit.json"
            exported = export_snapshot(audit, admin, trusted, head, True, store=store)
            verified = verify_snapshot(audit, trusted, trusted, head)
            assert exported["sha256"] == verified["sha256"]
            assert verified["administrator_attested_counts"] == {
                "lab_contacts": 1, "lab_reports": 1, "lab_dispatch": 1}
            change("revoke", admin, trusted, "suspended", "EXAM1", store=store)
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
