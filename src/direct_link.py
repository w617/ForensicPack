"""One-shot private IPv4 listener. The invitation is a confidential bearer credential.

TLS authenticates the receiver by an out-of-band SHA-256 certificate pin before
the sender transmits the random token. One authenticated connection consumes it.
"""
import base64
import datetime as dt
import errno
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import ssl
import struct
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

LIFETIME = 300
IDLE = 90
MAX_FRAME = 512 * 1024
_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"))


def _local(address):
    try:
        ip = ipaddress.IPv4Address(address)
        return str(ip) == address and any(ip in net for net in _NETWORKS)
    except ValueError:
        return False


def addresses():
    import psutil
    try:
        local = {entry.address for interface in psutil.net_if_addrs().values() for entry in interface
                 if entry.family == socket.AF_INET and _local(entry.address)}
    except (OSError, psutil.Error):
        local = set()
    local.add("127.0.0.1")
    return sorted(local, key=lambda ip: (ip.startswith("127."), ip.startswith("169.254."), ip))


def _parse(invitation):
    error = "Use a complete ForensicPack invitation from a private IPv4 network."
    if not isinstance(invitation, str) or len(invitation) > 160:
        raise ValueError(error)
    parts = re.fullmatch(r"FP1:([0-9.]{7,15}):([1-9][0-9]{3,4}):([A-Za-z0-9_-]{86})", invitation.strip())
    if not parts:
        raise ValueError(error)
    address, port, text = parts.groups()
    raw = base64.urlsafe_b64decode(text + "==")
    if (not _local(address) or not 1024 <= int(port) <= 65535
            or base64.urlsafe_b64encode(raw).decode().rstrip("=") != text):
        raise ValueError(error)
    return (address, int(port)), raw[:32], raw[32:]


def endpoint(invitation):
    return _parse(invitation)[0]


def _server_context():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ForensicPack temporary receiver")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(seconds=LIFETIME + 60)).sign(key, hashes.SHA256()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    # load_cert_chain accepts file paths. Only encrypted private material touches disk.
    password = secrets.token_hex(32).encode()
    with tempfile.TemporaryDirectory(prefix="fp-listen-") as folder:
        chain = Path(folder) / "session.pem"
        with chain.open("xb") as out:
            out.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.BestAvailableEncryption(password)))
            out.write(cert.public_bytes(serialization.Encoding.PEM))
        context.load_cert_chain(str(chain), password=password)
    return context, cert.fingerprint(hashes.SHA256())


def check(cancel):
    if cancel.is_set():
        raise InterruptedError("Direct transfer cancelled.")


def _wait(sock, write, deadline, cancel):
    while True:
        check(cancel)
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("Direct connection timed out.")
        readable, writable, errors = select.select([] if write else [sock], [sock] if write else [],
                                                   [sock], min(left, 0.25))
        if readable or writable or errors:
            return


class Link:
    """Cancellable TLS I/O with a deadline for each bounded read or write."""
    def __init__(self, sock, cancel):
        self.sock = sock
        self.cancel = cancel

    def _io(self, operation, deadline, *args):
        while True:
            check(self.cancel)
            if time.monotonic() >= deadline:
                raise TimeoutError("Direct connection timed out.")
            try:
                return operation(*args)
            except ssl.SSLWantReadError:
                _wait(self.sock, False, deadline, self.cancel)
            except ssl.SSLWantWriteError:
                _wait(self.sock, True, deadline, self.cancel)

    def write(self, data):
        view = memoryview(data)
        deadline = time.monotonic() + IDLE
        while view:
            sent = self._io(self.sock.send, deadline, view)
            if not sent:
                raise ConnectionError("Direct connection closed while sending.")
            view = view[sent:]

    def read(self, size, deadline=None):
        deadline = deadline if deadline is not None else time.monotonic() + IDLE
        out = bytearray(size)
        view = memoryview(out)
        while view:
            count = self._io(self.sock.recv_into, deadline, view)
            if not count:
                raise ConnectionError("The other computer closed the connection.")
            view = view[count:]
        return out

    def put(self, message):
        payload = encode(message)
        if len(payload) > MAX_FRAME:
            raise ValueError("Direct transfer metadata exceeds the size limit.")
        self.write(struct.pack("!I", len(payload)) + payload)

    def get(self, timeout=IDLE):
        deadline = time.monotonic() + timeout
        size, = struct.unpack("!I", self.read(4, deadline))
        if not 0 < size <= MAX_FRAME:
            raise ValueError("Invalid direct transfer message size.")
        try:
            msg = json.loads(self.read(size, deadline).decode("utf-8"), object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            raise ValueError("Invalid direct transfer message.") from None
        if type(msg) is not dict:
            raise ValueError("Expected a direct transfer message.")
        return msg


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field.")
    return result


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


@contextmanager
def connect(invitation, cancel):
    target, pin, token = _parse(invitation)
    check(cancel)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # This ephemeral endpoint has no DNS identity or public CA. Require the
    # exact invited leaf DER fingerprint below before any application bytes.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    deadline = time.monotonic() + 12
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.setblocking(False)
        result = raw.connect_ex(target)
        if result:
            if result not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035):
                raise OSError(result, os.strerror(result))
            _wait(raw, True, deadline, cancel)
            error = raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if error:
                raise ConnectionError("Receiver unavailable. Check the invitation, route and firewall.")
        with context.wrap_socket(raw, do_handshake_on_connect=False) as sock:
            link = Link(sock, cancel)
            link._io(sock.do_handshake, deadline)
            leaf = sock.getpeercert(binary_form=True)
            if not leaf or not secrets.compare_digest(hashlib.sha256(leaf).digest(), pin):
                raise ValueError("Receiver certificate does not match the invitation.")
            link.write(token)
            if link.get(10) != {"state": "paired"}:
                raise ValueError("Receiver did not accept the invitation.")
            yield link, target[0]


@contextmanager
def listen(address, ready, cancel):
    if not _local(address):
        raise ValueError("Select one private IPv4 interface.")
    check(cancel)
    context, pin = _server_context()
    token = secrets.token_bytes(32)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if os.name == "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((address, 0))
        listener.listen(2)
        listener.setblocking(False)
        port = listener.getsockname()[1]
        deadline = time.monotonic() + LIFETIME
        ready(f"FP1:{address}:{port}:" + base64.urlsafe_b64encode(pin + token).decode().rstrip("="))
        for _ in range(12):
            try:
                _wait(listener, False, deadline, cancel)
            except TimeoutError:
                raise TimeoutError("Invitation expired. Start a new receiver.") from None
            try:
                raw, peer = listener.accept()
            except BlockingIOError:
                continue
            with raw:
                if not _local(peer[0]):
                    continue
                raw.setblocking(False)
                with context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as sock:
                    link = Link(sock, cancel)
                    end = min(deadline, time.monotonic() + 8)
                    try:
                        link._io(sock.do_handshake, end)
                        if not secrets.compare_digest(link.read(32, end), token):
                            continue
                    except OSError:
                        check(cancel)
                        continue
                    listener.close()
                    link.put({"state": "paired"})
                    yield link, peer[0]
                    return
        raise ConnectionError("Too many failed connections. Start a new receiver.")
