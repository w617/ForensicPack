"""Optional mutually authenticated lab transport. Only signed reports and scrub jobs cross the wire."""
import base64
import hashlib
import json
import socket
import socketserver
import sqlite3
import ssl
import tempfile
import threading
import time
from pathlib import Path

import lab_roles
from history import HistoryStore, utc_now
from lab_assignment import execute, issue, previous_outcome
from lab_policy import public_id, read_state
from lab_registry import LIMIT, _accept, station_name
from provenance import sign_bytes, verify_bytes
from signed_custody import canonical
from transfer import _identity

MAX_FRAME = LIMIT + 65536
RESULT = "org.forensicpack.lab-result/v1"


def _tables(db):
    db.execute("""CREATE TABLE IF NOT EXISTS lab_contacts(
        station TEXT PRIMARY KEY, fingerprint TEXT, seen TEXT, policy TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS lab_contact_pins(
        station TEXT PRIMARY KEY, fingerprint TEXT, admin TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS lab_dispatch(
        job TEXT PRIMARY KEY, station TEXT, fingerprint TEXT, admin TEXT, expires INTEGER,
        envelope BLOB, outcome TEXT, completed TEXT, receipt BLOB)""")


def completion_state(outcome, completed, receipt):
    """Missing receipts are permissible only for assignments with no recorded result."""
    if outcome is None and completed is None and receipt is None:
        return "pending"
    if outcome not in ("pass", "review") or not isinstance(completed, str) or not completed or not receipt:
        return "incomplete"
    return outcome


def enqueue(station, run, private, public, *, store=None):
    store = store or HistoryStore()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "assignment"
        request = issue(station, run, private, public, path, store=store)
        data = path.read_bytes()
    admin = verify_bytes(canonical(request), base64.b64decode(json.loads(data)["signature"]), public)
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _tables(db)
        state = read_state(db)
        if state.get("administrator") != admin or state["stations"].get(request["station"]) != request["key"]:
            raise ValueError("Registry changed before queueing")
        db.execute("INSERT INTO lab_dispatch VALUES(?,?,?,?,?,?,NULL,NULL,NULL)",
                   (request["job"], request["station"], request["key"], admin, request["expires"], data))
    return request


def fleet(store=None, live_seconds=300):
    """Recorded contacts and jobs plus a derived live-window and policy-drift hint."""
    lab_roles.require("View")
    if type(live_seconds) is not int or not 60 <= live_seconds <= 86400:
        raise ValueError("Live window must be 60-86400 seconds")
    import datetime as dt
    now = dt.datetime.now(dt.timezone.utc)
    with (store or HistoryStore()).connect() as db:
        _tables(db)
        db.execute("BEGIN")
        state = read_state(db)
        contacts = {r["station"]: dict(r) for r in db.execute("""SELECT c.*, p.admin FROM lab_contacts c
            LEFT JOIN lab_contact_pins p ON c.station=p.station AND c.fingerprint=p.fingerprint""")}
        stations = []
        for station, key in state.get("stations", {}).items():
            row = contacts.get(station, {})
            seen = row.get("seen") if row.get("fingerprint") == key else None
            live, drift = "never", None
            if seen:
                try:
                    age = (now - dt.datetime.fromisoformat(seen)).total_seconds()
                except (TypeError, ValueError):
                    age = None
                if age is not None and age < 0:
                    age = None
                live = "live" if age is not None and age <= live_seconds else "stale"
                drift = row.get("policy") != state.get("head") if row.get("policy") else None
            admin_pin = "unknown"
            if seen and row.get("admin"):
                admin_pin = "matches" if row["admin"] == state["administrator"] else "differs"
            stations.append(dict(station=station, key=key, last_contact=seen, live=live, reported_admin_pin=admin_pin,
                                 policy_head_at_contact=row.get("policy") if seen else None,
                                 server_policy_changed_since_contact=drift, policy_drift=drift))
        jobs = []
        for row in db.execute("SELECT * FROM lab_dispatch ORDER BY rowid DESC LIMIT 500"):
            status = completion_state(row["outcome"], row["completed"], row["receipt"])
            if status == "pending":
                if state["stations"].get(row["station"]) != row["fingerprint"] or state["administrator"] != row["admin"]:
                    status = "superseded"
                else:
                    status = "expired" if time.time() >= row["expires"] else "pending"
            req = json.loads(row["envelope"])["request"]
            jobs.append(dict(station=row["station"], run=req["run"], job=row["job"],
                             status=status, completed=row["completed"], expires=row["expires"]))
    return {"stations": stations, "jobs": jobs, "policy_head": state.get("head"),
            "live_window_seconds": live_seconds,
            "scope": ("Live means recent contact, not proof of availability. Policy drift tracks server changes "
                      "since contact. The administrator pin comparison uses the workstation's last declaration. "
                      "Neither establishes applied policy. Use snapshot verification for signed results.")}


def exchange(store, keys, peer, message):
    lab_roles.require("Import")
    station = station_name(message["station"])
    cert = keys / (station + ".crt")
    public = keys / (station + ".pem")
    for path in (cert, public):
        _identity(path)
    if ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii").strip()) != peer:
        raise ValueError("Unrecognized workstation certificate")
    fingerprint = public_id(public.read_bytes())
    pin = message.get("admin_pin")
    if pin is not None and (not isinstance(pin, str) or len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin)):
        raise ValueError("Invalid administrator pin fingerprint")
    action = message["action"]
    if action == "report":
        report = message["report"]
        if verify_bytes(canonical(report["report"]), base64.b64decode(report["signature"], validate=True),
                        public) != fingerprint:
            raise ValueError("Report signer mismatch")
        # The registry rechecks enrollment and sequence inside its own write transaction.
        _accept(station, canonical(report), public, store, expected_seq=report["report"]["sequence"])
    elif action not in ("poll", "result", "contact"):
        raise ValueError("Unknown lab operation")
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        state = read_state(db)
        if not state["managed"] or state["stations"].get(station) != fingerprint:
            raise ValueError("Active enrollment required")
        _tables(db)
        db.execute("INSERT OR REPLACE INTO lab_contacts VALUES(?,?,?,?)", (station, fingerprint, utc_now(), state["head"]))
        db.execute("INSERT OR REPLACE INTO lab_contact_pins VALUES(?,?,?)", (station, fingerprint, pin))
        response = {"station": station, "head": state["head"], "status": "accepted"}
        if action == "poll" and pin is not None and pin != state["administrator"]:
            return {"station": station, "status": "pin_mismatch"}
        if action == "poll":
            row = db.execute("""SELECT envelope FROM lab_dispatch WHERE station=? AND fingerprint=?
                AND admin=? AND outcome IS NULL AND completed IS NULL AND receipt IS NULL
                AND expires>? ORDER BY rowid LIMIT 1""",
                (station, fingerprint, state["administrator"], int(time.time()))).fetchone()
            if row:
                response["assignment"] = json.loads(row[0])
        if action == "result":
            receipt = message["receipt"]
            result = receipt["result"]
            if verify_bytes(canonical(result), base64.b64decode(receipt["signature"], validate=True), public) != fingerprint:
                raise ValueError("Receipt signer mismatch")
            row = db.execute("SELECT * FROM lab_dispatch WHERE station=? AND job=?", (station, result["job"])).fetchone()
            if (not row or row["fingerprint"] != fingerprint or row["admin"] != state["administrator"]
                    or completion_state(row["outcome"], row["completed"], row["receipt"]) == "incomplete"
                    or result["schema"] != RESULT or result["station"] != station
                    or result["request_sha256"] != hashlib.sha256(row["envelope"]).hexdigest()
                    or result["status"] not in ("pass", "review")):
                raise ValueError("Receipt does not match assignment")
            if row["outcome"] and json.loads(row["receipt"])["result"] != result:
                raise ValueError("Conflicting completion")
            db.execute("UPDATE lab_dispatch SET outcome=?,completed=?,receipt=? WHERE job=? AND outcome IS NULL",
                       (result["status"], utc_now(), canonical(receipt), result["job"]))
        return response


def _send(sock, payload):
    raw = canonical(payload)
    if len(raw) > MAX_FRAME:
        raise ValueError("Message too large")
    sock.sendall(len(raw).to_bytes(4, "big") + raw)


def _read(sock):
    def take(n):
        data = bytearray()
        while len(data) < n:
            block = sock.recv(min(65536, n - len(data)))
            if not block:
                raise ValueError("Truncated lab message")
            data.extend(block)
        return data

    length = int.from_bytes(take(4), "big")
    if not 0 < length <= MAX_FRAME:
        raise ValueError("Invalid lab frame")
    data = take(length)
    message = json.loads(data)
    if not isinstance(message, dict) or canonical(message) != data:
        raise ValueError("Expected canonical lab message")
    return message


def tls(ca, cert, key, server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(str(cert), str(key), password=lambda: b"")
    return ctx


def listener(host, port, context, keys, *, store=None):
    lab_roles.require("Import")
    store = store or HistoryStore()
    with store.connect() as db:
        if not read_state(db)["managed"]:
            raise ValueError("Initialize managed lab policy first")
    _identity(keys)
    if not keys.is_dir() or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("Require client authentication and a protected enrollment directory")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(15)
            try:
                with context.wrap_socket(self.request, server_side=True) as sock:
                    try:
                        reply = exchange(store, keys, sock.getpeercert(binary_form=True), _read(sock))
                    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError, OSError, sqlite3.Error):
                        reply = {"status": "refused"}
                    _send(sock, reply)
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        slots = threading.BoundedSemaphore(8)

        def process_request(self, request, address):
            if not self.slots.acquire(blocking=False):
                return self.shutdown_request(request)
            try:
                super().process_request(request, address)
            except Exception:
                self.slots.release()
                raise

        def process_request_thread(self, request, address):
            try:
                super().process_request_thread(request, address)
            finally:
                self.slots.release()

    return Server((host, port), Handler)


def sync(host, port, context, station, *, report=None, admin=None, private=None, public=None, store=None):
    station = station_name(station)
    store = store or HistoryStore()
    if any((admin, private, public)):
        lab_roles.require("Execute")
        if not all((admin, private, public)):
            raise ValueError("Explicit approval requires administrator pin and station signing pair")
    pin = public_id(admin.read_bytes()) if admin else None

    def request(action, **values):
        with socket.create_connection((host, port), timeout=20) as client:
            with context.wrap_socket(client, server_hostname=host) as sock:
                _send(sock, dict(station=station, action=action, admin_pin=pin, **values))
                response = _read(sock)
        if response.get("status") == "pin_mismatch":
            raise ValueError("Administrator pin differs. Check the current key independently.")
        if response.get("status") != "accepted" or response.get("station") != station:
            raise ValueError("Lab rejected request. Check enrollment, keys and report sequence.")
        return response

    if report:
        lab_roles.require("Export")
        with report.open("rb") as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT or canonical(json.loads(data)) != data:
            raise ValueError("Invalid report")
        envelope = json.loads(data)
        if (set(envelope) != {"report", "signature"} or envelope["report"]["station"] != station
                or envelope["report"]["schema"] != "org.forensicpack.lab-report/v1"):
            raise ValueError("Select a signed report for this station")
        response = request("report", report=envelope)
    else:
        response = request("contact")
    if not admin:
        return response
    assignment = request("poll").get("assignment")
    if not assignment:
        return response
    raw = canonical(assignment)
    job = assignment["request"]["job"]
    # If the reply was lost, re-send a prior completion without executing a second scrub.
    status = previous_outcome(store, station, assignment, admin, public)
    if status is None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "request"
            path.write_bytes(raw)
            status = execute(station, path, admin, private, public, store=store)["status"]
    result = dict(schema=RESULT, station=station, job=job, status=status, request_sha256=hashlib.sha256(raw).hexdigest())
    signature = sign_bytes(canonical(result), private)
    if verify_bytes(canonical(result), signature, public) != assignment["request"]["key"]:
        raise ValueError("Incorrect signing key")
    request("result", receipt=dict(result=result, signature=base64.b64encode(signature).decode()))
    return result


def profile(path):
    """Read an operator-supplied check-in profile. Store only paths and file pins locally."""
    from vault import digest
    _identity(path)
    with path.open("rb") as handle:
        raw = handle.read(16385)
    if len(raw) > 16384:
        raise ValueError("Lab profile too large")
    config = json.loads(raw)
    required = {"host", "port", "station", "cert", "tls_key", "ca"}
    approval = {"admin", "private", "public"}
    if (not isinstance(config, dict) or set(config) not in (required, required | approval)
            or not isinstance(config["host"], str) or not config["host"]
            or type(config["port"]) is not int or not 1 <= config["port"] <= 65535):
        raise ValueError("Use a contact profile or supply the complete managed integrity-check profile")
    station_name(config["station"])
    pins = {"config": hashlib.sha256(raw).hexdigest()}
    for name in set(config) - {"host", "port", "station"}:
        value = Path(config[name])
        if not value.is_absolute():
            raise ValueError("Lab key paths must be absolute")
        pins[name] = digest(value)
        config[name] = value
    return config, pins


def scheduled(config, store):
    values, pins = profile(Path(config["lab_profile"]))
    if pins != config["pins"] or ("admin" in values) != config["allow_scrub"]:
        raise ValueError("Lab configuration or key changed. Review and register a new job.")
    context = tls(values.pop("ca"), values.pop("cert"), values.pop("tls_key"))
    return sync(context=context, store=store, **values)
