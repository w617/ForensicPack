"""Air-gapped, administrator-signed requests for one retained run's integrity check."""
import base64
import json
import tempfile
import time
import uuid
from pathlib import Path

import lab_roles
from history import HistoryStore, utc_now
from lab_policy import read_state
from lab_registry import register, station_name
from lifecycle import scrub
from provenance import sign_bytes, verify_bytes
from resumable import _lock
from signed_custody import canonical
from transfer import publish_new

SCHEMA = "org.forensicpack.scrub-request/v1"


def issue(station, run, private, public, output, *, store=None):
    lab_roles.require("Assign")
    store = store or HistoryStore()
    station = station_name(station)
    item = next((r for r in register(store=store) if r["station"] == station and r["run"] == run), None)
    if not item:
        raise ValueError("Require an accepted workstation report for this run")
    now = int(time.time())
    request = dict(schema=SCHEMA, station=station, key=item["key"], run=run, manifest=item["manifest"],
                   issued=now, expires=now + 86400, job=uuid.uuid4().hex)
    raw = canonical(request)
    signature = sign_bytes(raw, private)
    admin = verify_bytes(raw, signature, public)
    data = canonical(dict(request=request, signature=base64.b64encode(signature).decode()))
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "job"
        stage.write_bytes(data)
        with store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            state = read_state(db)
            if state.get("administrator") != admin or state["stations"].get(station) != item["key"]:
                raise ValueError("Current administrator and active reporting key required")
            publish_new(stage, output)
    return request


def execute(station, source, admin_public, station_private, station_public, *, store=None):
    lab_roles.require("Execute")
    store = store or HistoryStore()
    with source.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("Oversized assignment")
    envelope = json.loads(data)
    if canonical(envelope) != data or set(envelope) != {"request", "signature"}:
        raise ValueError("Invalid assignment envelope")
    req = envelope["request"]
    raw = canonical(req)
    admin = verify_bytes(raw, base64.b64decode(envelope["signature"], validate=True), admin_public)
    now = int(time.time())
    if (set(req) != {"schema", "station", "key", "run", "manifest", "issued", "expires", "job"}
            or req["schema"] != SCHEMA or req["station"] != station_name(station)
            or type(req["issued"]) is not int or type(req["expires"]) is not int
            or not req["issued"] <= now < req["expires"] <= req["issued"] + 86400
            or not isinstance(req["job"], str) or uuid.UUID(req["job"]).hex != req["job"]
            or not isinstance(req["run"], str)):
        raise ValueError("Wrong station, invalid or expired assignment")
    challenge = b"ForensicPack station acceptance\0" + raw
    proof = sign_bytes(challenge, station_private)
    if verify_bytes(challenge, proof, station_public) != req["key"]:
        raise ValueError("Workstation key mismatch")
    run = req["run"]
    if store.get(run)["manifest_sha256"].lower() != req["manifest"]:
        raise ValueError("Assignment manifest mismatch")
    # Keep the OS lock across the committed claim, readback and final status. A
    # concurrent check-in must never mark a live reader as interrupted.
    with _lock(store.path.with_suffix(".lab-claims.lock")):
        with store.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS lab_claims(
                job TEXT PRIMARY KEY, admin TEXT, request BLOB, proof BLOB, updated TEXT, status TEXT)""")
            if not db.execute("INSERT OR IGNORE INTO lab_claims VALUES(?,?,?,?,?,?)",
                              (req["job"], admin, data, proof, utc_now(), "claimed")).rowcount:
                raise ValueError("Assignment already claimed")
        outcome = scrub([run], store=store)
        if store.get(run)["manifest_sha256"].lower() != req["manifest"]:
            raise ValueError("History changed during integrity check")
        with store.connect() as db:
            if not db.execute("UPDATE lab_claims SET updated=?,status=? WHERE job=? AND status='claimed'",
                              (utc_now(), outcome["status"], req["job"])).rowcount:
                raise ValueError("Claim changed during integrity check")
    return {"job": req["job"], "station": req["station"], **outcome}


def previous_outcome(store, station, assignment, admin_public, station_public):
    """Recover an authenticated claim without repeating a scrub or inferring a pass."""
    lab_roles.require("Execute")
    req = assignment["request"]
    with _lock(store.path.with_suffix(".lab-claims.lock")), store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='lab_claims'").fetchone():
            return None
        prior = db.execute("SELECT * FROM lab_claims WHERE job=?", (req["job"],)).fetchone()
        if not prior:
            return None
        raw = canonical(req)
        if (prior["request"] != canonical(assignment) or req["station"] != station or req["schema"] != SCHEMA
                or verify_bytes(raw, base64.b64decode(assignment["signature"], validate=True),
                                admin_public) != prior["admin"]
                or verify_bytes(b"ForensicPack station acceptance\0" + raw, prior["proof"], station_public) != req["key"]):
            raise ValueError("Inconsistent previous claim needs review")
        if prior["status"] in ("pass", "review"):
            return prior["status"]
        if prior["status"] != "claimed":
            raise ValueError("Unexpected claim status needs review")
        stamp = utc_now()
        db.execute("""CREATE TABLE IF NOT EXISTS lab_interrupted_claims(
            job TEXT PRIMARY KEY, claimed TEXT, reviewed TEXT, reason TEXT)""")
        db.execute("INSERT INTO lab_interrupted_claims VALUES(?,?,?,?)",
                   (req["job"], prior["updated"], stamp, "No final scrub result. Signed review required."))
        db.execute("UPDATE lab_claims SET updated=?,status='review' WHERE job=?", (stamp, req["job"]))
        return "review"
