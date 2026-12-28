"""Local lab authority. Protect the registry and provision its initial administrator offline."""
import hashlib
import json
from pathlib import Path

import lab_roles
from history import HistoryStore, utc_now
from lab_registry import station_name
from provenance import sign_bytes, verify_pem
from signed_custody import canonical

SCHEMA = "org.forensicpack.lab-policy/v1"


def public_id(pem):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    key = serialization.load_pem_public_key(pem)
    if not ((isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048)
            or (isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= 256)):
        raise ValueError("Require RSA 2048+ or ECDSA 256+")
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _apply(state, event):
    station, action, key = event["station"], event["action"], event["key"]
    if action == "initialize" and not state["events"] and key == state["administrator"]:
        return
    if not state["events"] or station_name(station) != station:
        raise ValueError("Invalid enrollment history")
    active = state["stations"]
    if action == "revoke":
        if not key or active.get(station) != key:
            raise ValueError("No matching active enrollment")
        del active[station]
        return
    if action not in ("enroll", "rotate") or (station in active) != (action == "rotate"):
        raise ValueError("Use rotate for an enrolled workstation and enroll for a new one")
    if not key or key == state["administrator"] or any(e["key"] == key for e in state["events"]):
        raise ValueError("Require a fresh, distinct workstation public key")
    active[station] = key


def read_state(db):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not tables.intersection({"lab_authority", "lab_changes"}):
        return {"managed": False}
    authority, = db.execute("SELECT pem,head FROM lab_authority").fetchall()
    state = {"managed": True, "administrator": public_id(authority[0]), "head": None, "stations": {}, "events": []}
    for seq, raw, signature in db.execute("SELECT seq,event,signature FROM lab_changes ORDER BY seq"):
        verify_pem(raw, signature, authority[0])
        event = json.loads(raw)
        if (event["schema"] != SCHEMA or event["previous"] != state["head"]
                or seq != len(state["events"]) + 1 or seq != event["sequence"]):
            raise ValueError("Lab policy sequence or link mismatch")
        _apply(state, event)
        state["events"].append(event)
        state["head"] = hashlib.sha256(raw).hexdigest()
    if not state["events"] or state["head"] != authority[1]:
        raise ValueError("Incomplete lab policy history")
    return state


def authorize(db, station, fingerprint):
    state = read_state(db)
    if state["managed"] and state["stations"].get(station) != fingerprint:
        raise ValueError("Report signer is not authorized for this workstation")
    return state["managed"]


def status(store=None, expected_head=None):
    lab_roles.require("View")
    with (store or HistoryStore()).connect() as db:
        db.execute("BEGIN")
        state = read_state(db)
        if expected_head and state.get("head") != expected_head:
            raise ValueError("Lab policy checkpoint mismatch")
        return state


def change(action, private, public, reason, station=None, workstation=None, *, store=None, expected_head=None, expected_key=None):
    lab_roles.require("Administer")
    reason = reason.strip()
    if not reason or len(reason) > 250 or not reason.isprintable():
        raise ValueError("Enter a printable reason of 1–250 characters")
    pem = Path(public).read_bytes()
    admin = public_id(pem)
    with (store or HistoryStore()).connect() as db:
        db.execute("BEGIN IMMEDIATE")
        state = read_state(db)
        if expected_head is not None and state.get("head") != expected_head:
            raise ValueError("Policy changed. Refresh before signing.")
        if action == "initialize":
            if state["managed"] or station or workstation:
                raise ValueError("Policy already enabled or unexpected workstation")
            db.execute("CREATE TABLE lab_authority(pem BLOB NOT NULL, head TEXT)")
            db.execute("CREATE TABLE lab_changes(seq INTEGER PRIMARY KEY,event BLOB,signature BLOB)")
            db.execute("INSERT INTO lab_authority VALUES(?,NULL)", (pem,))
            state.update(administrator=admin, head=None, events=[], stations={})
            key = admin
        else:
            if state.get("administrator") != admin:
                raise ValueError("Administrator key mismatch or policy not initialized")
            station = station_name(station)
            if action == "revoke" and not workstation:
                key = state["stations"].get(station)
            elif action in ("enroll", "rotate") and workstation:
                key = public_id(Path(workstation).read_bytes())
            else:
                raise ValueError("Check action and workstation key")
        if expected_key is not None and key != expected_key:
            raise ValueError("Selected key changed. Review the fingerprint again.")
        event = dict(schema=SCHEMA, sequence=len(state["events"]) + 1, previous=state["head"],
                     utc=utc_now(), action=action, station=station, key=key, reason=reason)
        _apply(state, event)
        raw = canonical(event)
        signature = sign_bytes(raw, private)
        verify_pem(raw, signature, pem)
        db.execute("INSERT INTO lab_changes VALUES(?,?,?)", (event["sequence"], raw, signature))
        db.execute("UPDATE lab_authority SET head=?", (hashlib.sha256(raw).hexdigest(),))
        return read_state(db)
