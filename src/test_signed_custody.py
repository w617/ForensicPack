import hashlib
import json

import pytest

from history import HistoryStore
from signed_custody import record_signed, export_signed, verify_export, verify_chain
from test_hardening_core import config_for


@pytest.fixture
def setup(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    keys = []
    for i in range(2):
        private = ec.generate_private_key(ec.SECP256R1())
        k, pub = tmp_path / f"key{i}.pem", tmp_path / f"pub{i}.pem"
        k.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
        pub.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo))
        keys.append((k, pub))
    store = HistoryStore(tmp_path / "history.db")
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(b'{"synthetic":true}')
    store.begin("demo", tmp_path, tmp_path / "source", tmp_path / "archive.zip",
                config_for(tmp_path, tmp_path / "out"))
    with store.connect() as db:
        db.execute("UPDATE runs SET finished_utc=started_utc,manifest_path=?,manifest_sha256=? WHERE run_id='demo'",
                   (str(manifest), hashlib.sha256(manifest.read_bytes()).hexdigest()))
    return store, manifest, keys


def test_chain_export_and_checkpoint(setup, tmp_path):
    store, manifest, keys = setup
    original = store.get("demo")
    first = record_signed("demo", "A", "B", "Intake", *keys[0], store=store)
    second = record_signed("demo", "B", "C", "Storage", *keys[0], store=store)
    output = tmp_path / "custody.json"
    assert export_signed("demo", output, keys[0][1], store=store)["events"] == 2
    assert verify_export(output, keys[0][1], second["head_sha256"])["completeness"] == "checkpoint_matched"
    chain = json.loads(output.read_bytes())
    assert verify_chain(chain[:1], keys[0][1], expected_head=first["head_sha256"])["events"] == 1
    with pytest.raises(ValueError, match="checkpoint"):
        verify_chain(chain[:1], keys[0][1], expected_head=second["head_sha256"])
    with pytest.raises(ValueError):
        verify_chain(chain[::-1], keys[0][1])
    with pytest.raises(ValueError, match="signature"):
        verify_export(output, keys[1][1])
    chain[0]["event"]["purpose"] = "tampered"
    with pytest.raises(ValueError, match="signature"):
        verify_chain(chain, keys[0][1])
    with pytest.raises(FileExistsError):
        export_signed("demo", output, keys[0][1], store=store)
    assert store.get("demo") == original
    assert manifest.read_bytes() == b'{"synthetic":true}'


def test_append_refuses_wrong_key_and_changed_manifest(setup):
    store, manifest, keys = setup
    record_signed("demo", "A", "B", "Intake", *keys[0], store=store)
    with pytest.raises(ValueError, match="signature"):
        record_signed("demo", "B", "C", "Storage", *keys[1], store=store)
    manifest.write_bytes(b"changed")
    with pytest.raises(ValueError, match="manifest"):
        record_signed("demo", "B", "C", "Storage", *keys[0], store=store)
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM signed_custody").fetchone()[0] == 1


def test_offline_lab_registry(setup, tmp_path, monkeypatch):
    from lab_registry import export_report, ingest, register
    from test_integrity_safeguards import run
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    central, _, keys = setup
    source = tmp_path / "input"
    source.mkdir()
    (source / "secret.txt").write_bytes(b"private synthetic sample")
    result = run(source, tmp_path / "out")
    one, two = tmp_path / "first", tmp_path / "second"
    export_report("desk1", [result.run_id], *keys[0], one)
    export_report("desk1", [result.run_id], *keys[0], two)
    assert b"secret.txt" not in one.read_bytes() and b"private synthetic" not in one.read_bytes()
    with pytest.raises(ValueError):
        ingest("desk2", one, keys[0][1], store=central)
    with pytest.raises(ValueError):
        ingest("desk1", one, keys[1][1], store=central)
    assert register(store=central) == []
    ingest("desk1", two, keys[0][1], store=central)
    for path in (one, two):
        with pytest.raises(ValueError):
            ingest("desk1", path, keys[0][1], store=central)
    third = tmp_path / "third"
    export_report("desk1", [result.run_id], *keys[1], third)
    with pytest.raises(ValueError):
        ingest("desk1", third, keys[1][1], store=central)
    two.write_bytes(two.read_bytes().replace(b"DESK1", b"DESK2"))
    with pytest.raises(ValueError):
        ingest("desk2", two, keys[0][1], store=central)
    rows = register(store=central)
    from storage_activity import activity
    assert activity(central)[0][1:4] == ("Lab report", "DESK1", "accepted")
    assert len(rows) == 1 and rows[0]["sequence"] == 2 and rows[0]["run"] == result.run_id


def test_checkpoint_before_append_and_export(setup, tmp_path):
    from signed_custody import check_local
    store, manifest, keys = setup
    first = record_signed("demo", "A", "B", "transfer", *keys[0], store=store)
    with pytest.raises(ValueError):
        record_signed("demo", "B", "C", "return", *keys[0], store=store, expected_head="0" * 64)
    result, _ = check_local("demo", keys[0][1], store=store, expected_head=first["head_sha256"])
    assert result["events"] == 1
    manifest.write_bytes(b"changed")
    with pytest.raises(ValueError):
        export_signed("demo", tmp_path / "invalid", keys[0][1], store=store)
    assert not (tmp_path / "invalid").exists()


def test_custody_window(setup, monkeypatch, tmp_path):
    import tkinter as tk
    from tkinter import ttk
    import custody_dialog
    store, _, keys = setup
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        win = custody_dialog.custody_dialog(root, store, store.get("demo"))
        frame = win.winfo_children()[0]
        controls = frame.winfo_children()
        entries = [w for w in controls if isinstance(w, ttk.Entry)]
        result = next(w for w in controls if isinstance(w, tk.Text))
        buttons = {w.cget("text"): w for c in controls for w in c.winfo_children() if isinstance(w, ttk.Button)}
        for field, value in zip(entries, (str(keys[0][1]), "", "Alpha", "Beta", "Examination")):
            field.insert(0, value)
        monkeypatch.setattr(custody_dialog.filedialog, "askopenfilename", lambda **_: str(keys[0][0]))
        monkeypatch.setattr(custody_dialog.messagebox, "askyesno", lambda *a, **kw: True)
        buttons["Sign transfer"].invoke()
        assert "Event appended" in result.get("1.0", "end")
        buttons["Verify chain"].invoke()
        assert "Alpha → Beta" in result.get("1.0", "end")
        path = tmp_path / "signed.json"
        monkeypatch.setattr(custody_dialog.filedialog, "asksaveasfilename", lambda **_: str(path))
        buttons["Export signed chain"].invoke()
        assert verify_export(path, keys[0][1])["events"] == 1
    finally:
        root.destroy()


def test_lab_authority(setup, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization as pem
    from cryptography.hazmat.primitives.asymmetric import ec
    from lab_policy import change, status
    from lab_registry import export_report, ingest, register
    from test_integrity_safeguards import run
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "station"))
    central, _, keys = setup
    private = ec.generate_private_key(ec.SECP256R1())
    secret, public = tmp_path / "admin.pem", tmp_path / "admin-public.pem"
    secret.write_bytes(private.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
    public.write_bytes(private.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
    source = tmp_path / "source"
    source.mkdir()
    (source / "item").write_bytes(b"synthetic")
    result = run(source, tmp_path / "output")
    first, second = tmp_path / "one", tmp_path / "two"
    export_report("A", [result.run_id], *keys[0], first)
    export_report("A", [result.run_id], *keys[1], second)
    assert not status(central)["managed"]
    with pytest.raises(ValueError):
        change("initialize", keys[0][0], public, "wrong", store=central)
    assert not status(central)["managed"]
    initial = change("initialize", secret, public, "provision", store=central)
    with pytest.raises(ValueError):
        ingest("A", first, keys[0][1], store=central)
    with pytest.raises(ValueError):
        change("enroll", *keys[0], "wrong authority", "A", keys[1][1], store=central)
    with pytest.raises(ValueError):
        change("enroll", secret, public, "reuse", "A", public, store=central)
    change("enroll", secret, public, "approved", "a", keys[0][1], store=central)
    from lab_registry import collect
    inbox, trust = tmp_path / "inbox", tmp_path / "trust"
    inbox.mkdir()
    trust.mkdir()
    (trust / "A.pem").write_bytes(keys[0][1].read_bytes())
    incoming = inbox / "A.1.json"
    incoming.write_bytes(first.read_bytes())
    assert collect(inbox, trust, store=central)["reports"][0]["status"] == "accepted"
    assert collect(inbox, trust, store=central)["reports"] == []
    from lab_assignment import issue, execute
    request = tmp_path / "assignment"
    issue("A", result.run_id, secret, public, request, store=central)
    with pytest.raises(ValueError):
        execute("B", request, public, *keys[0])
    with pytest.raises(ValueError):
        execute("A", request, public, *keys[1])
    with pytest.raises(ValueError):
        execute("A", request, keys[1][1], *keys[0])
    assert execute("A", request, public, *keys[0])["status"] == "pass"
    with pytest.raises(ValueError, match="already claimed"):
        execute("A", request, public, *keys[0])
    incoming.write_bytes(second.read_bytes())
    assert collect(inbox, trust, store=central)["status"] == "review"
    assert incoming.read_bytes() == second.read_bytes()
    with pytest.raises(ValueError):
        ingest("A", second, keys[1][1], store=central)
    change("rotate", secret, public, "renew", "A", keys[1][1], store=central)
    ingest("A", second, keys[1][1], store=central)
    third = tmp_path / "three"
    export_report("A", [result.run_id], *keys[1], third)
    final = change("revoke", secret, public, "retire", "A", store=central)
    assert not final["stations"] and len(final["events"]) == 4
    with pytest.raises(ValueError):
        ingest("A", third, keys[1][1], store=central)
    assert register(store=central)[0]["sequence"] == 2
    with pytest.raises(ValueError):
        change("enroll", secret, public, "retired", "B", keys[0][1], store=central)
    with pytest.raises(ValueError):
        status(central, initial["head"])
    with central.connect() as db:
        db.execute("DELETE FROM lab_changes WHERE seq=4")
    with pytest.raises(ValueError, match="Incomplete"):
        ingest("A", third, keys[1][1], store=central)


def test_lab_window(setup, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    import lab_dialog
    from lab_policy import status, change
    central, _, keys = setup
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display unavailable")
    try:
        win = lab_dialog.lab_dialog(root, central)
        root.update()
        frame = win.winfo_children()[0]
        controls = [w for child in frame.winfo_children() for w in child.winfo_children()]
        buttons = {w.cget("text"): w for w in controls if isinstance(w, ttk.Button)}
        tree = next(w for w in controls if isinstance(w, ttk.Treeview))
        query = next(w for w in controls if isinstance(w, ttk.Entry))
        files = iter([keys[0][1], keys[0][1], keys[0][0], keys[1][1], keys[0][1], keys[0][0]])
        responses = iter(["cancel", "initialize", "DESK1", "enroll"])
        confirmations = iter([False, True, True])
        errors = []
        monkeypatch.setattr(lab_dialog.filedialog, "askopenfilename", lambda **kw: str(next(files)))
        monkeypatch.setattr(lab_dialog.simpledialog, "askstring", lambda *a, **kw: next(responses))
        monkeypatch.setattr(lab_dialog.messagebox, "askyesno", lambda *a, **kw: next(confirmations))
        monkeypatch.setattr(lab_dialog.messagebox, "showerror", lambda *a, **kw: errors.append(a))
        assert buttons["Enroll"].instate(["disabled"])
        buttons["Initialize"].invoke()
        assert not status(central)["managed"]
        buttons["Initialize"].invoke()
        initial = status(central)
        assert initial["managed"] and buttons["Initialize"].instate(["disabled"])
        buttons["Enroll"].invoke()
        root.update()
        assert not errors and len(tree.get_children()) == 2
        assert "DESK1" in status(central)["stations"]
        query.insert(0, "desk1")
        assert len(tree.get_children()) == 1
        with pytest.raises(ValueError, match="Policy changed"):
            change("revoke", *keys[0], "stale", "DESK1", store=central, expected_head=initial["head"])
        with central.connect() as db:
            db.execute("UPDATE lab_changes SET signature=? WHERE seq=1", (b"bad",))
        buttons["Refresh"].invoke()
        root.update()
        assert not tree.get_children() and buttons["Import report"].instate(["disabled"])
    finally:
        root.destroy()


@pytest.mark.parametrize("recover", [False, True])
def test_administrator_succession(setup, tmp_path, recover):
    from cryptography.hazmat.primitives import serialization as pem
    from cryptography.hazmat.primitives.asymmetric import ec
    from lab_policy import change, status, succession, public_id
    store, _, (old, reserve) = setup
    new = ec.generate_private_key(ec.SECP256R1())
    secret, public = tmp_path / "next.key", tmp_path / "next.pem"
    secret.write_bytes(new.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
    public.write_bytes(new.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
    init = change("initialize", *old, "initial", store=store)
    state = succession("reserve", old[0], reserve[1], init["head"], "escrow", store=store)
    action = "recover-admin" if recover else "rotate-admin"
    signer, other = (reserve, old) if recover else (old, reserve)
    for key, proof, head in ((other[0], secret, state["head"]), (signer[0], old[0], state["head"]),
                             (signer[0], secret, init["head"])):
        with pytest.raises(ValueError):
            succession(action, key, public, head, "invalid", proof, store=store)
        assert status(store) == state
    result = succession(action, signer[0], public, state["head"], "replacement", secret, store=store)
    assert "recovery" not in result and result["administrator"] == public_id(public.read_bytes())
    with pytest.raises(ValueError):
        change("enroll", *old, "retired key", "station", reserve[1], store=store)
    with pytest.raises(ValueError):
        succession("reserve", secret, old[1], result["head"], "reuse", store=store)
    assert status(store) == result


def test_release_pair(setup, tmp_path):
    from release_integrity import checksum
    from cli import run_cli
    from recipient_verify import main
    _, _, (signer, other) = setup
    bundle = tmp_path / "ForensicPack-dev-Linux-x86_64.tar.gz"
    bundle.write_bytes(b"synthetic")
    checksum(bundle).write_bytes(f"{hashlib.sha256(bundle.read_bytes()).hexdigest()}  {bundle.name}\r\n".encode())
    args = ["--archive", str(bundle), "--trusted-public-key", str(signer[1])]
    sign = ["sign-release", *args, "--signing-key", str(signer[0])]
    assert run_cli(sign) == 0
    assert run_cli(sign) == 1
    assert main(["check-release", *args]) == 0
    assert main(["check-release", *args[:-1], str(other[1])]) == 1
    bundle.write_bytes(b"other")
    assert main(["check-release", *args]) == 1
    checksum(bundle).write_text(f"{hashlib.sha256(bundle.read_bytes()).hexdigest()}  {bundle.name}\n")
    assert main(["check-release", *args]) == 1


def test_signed_audit_snapshot(setup, tmp_path):
    from lab_policy import change, succession, status
    from lab_snapshot import export_snapshot, verify_snapshot
    from recipient_verify import main
    store, _, (old, new) = setup
    head = change("initialize", *old, "first", store=store)["head"]
    next_head = succession("rotate-admin", old[0], new[1], head, "approved", new[0], store=store)["head"]
    path = tmp_path / "audit.json"
    with pytest.raises(ValueError):
        export_snapshot(path, *old, next_head, store=store)
    assert not path.exists()
    exported = export_snapshot(path, *new, next_head, True, store=store)
    result = verify_snapshot(path, old[1], new[1], next_head)
    assert result["events"] == 2 and result["sha256"] == exported["sha256"]
    assert result["administrator_attested_counts"]["lab_dispatch"] == 0
    for initial, current, checkpoint in ((new[1], new[1], next_head), (old[1], old[1], next_head),
                                         (old[1], new[1], head)):
        with pytest.raises(ValueError):
            verify_snapshot(path, initial, current, checkpoint)
    args = ["lab-verify-snapshot", "--input", str(path), "--initial-public", str(old[1]),
            "--admin-public", str(new[1]), "--expected-head", next_head]
    assert main(args) == 0
    path.write_bytes(path.read_bytes().replace(b"approved", b"altered"))
    assert main(args) == 1 and status(store)["head"] == next_head


def test_station_key_cli(tmp_path, monkeypatch):
    from lab_snapshot import export_snapshot
    from recipient_verify import main
    from test_lab_network import _snapshot_fixture
    store, keys, admin, trusted, public, private, head = _snapshot_fixture(tmp_path, monkeypatch)
    audit = tmp_path / "audit.json"
    export_snapshot(audit, admin, trusted, head, True, store=store)
    station = tmp_path / "station-key"
    station.mkdir()
    (station / "EXAM1.pem").write_bytes(public.read_bytes())
    args = ["lab-verify-snapshot", "--input", str(audit), "--initial-public", str(trusted),
            "--admin-public", str(trusted), "--expected-head", head]
    assert main(args) == 0
    assert main(args + ["--station-keys", str(station)]) == 0
    assert main(args + ["--station-keys", str(station), "--station-keys", str(keys / "admin.pem")]) == 0
    assert main(args + ["--station-keys", str(keys / "admin.pem")]) == 1

def test_release_checksum_case_and_binary_marker(setup, tmp_path):
    from release_integrity import checksum
    from cli import run_cli
    from recipient_verify import main
    _, _, (signer, _) = setup
    bundle = tmp_path / "ForensicPack-dev-Linux-x86_64.tar.gz"
    bundle.write_bytes(b"synthetic")
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    checksum(bundle).write_bytes(f"{digest.upper()} *{bundle.name}\r\n".encode())
    args = ["--archive", str(bundle), "--trusted-public-key", str(signer[1])]
    assert run_cli(["sign-release", *args, "--signing-key", str(signer[0])]) == 0
    assert main(["check-release", *args]) == 0
    for bad in (f"{digest}  {bundle.name}\n{digest}  other.zip\n", f"{digest}  other.zip\n",
                f"{digest[:63]}  {bundle.name}\n", "not a checksum\n"):
        checksum(bundle).write_bytes(bad.encode())
        assert main(["check-release", *args]) == 1