"""Local policy for protected watch jobs. Never serialize a loaded password or private key."""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from transfer import _identity, native_path
from utils import application_data_dir


def _read(path, roots, *, private=True):
    """Accept bounded, standalone regular files outside the managed directories."""
    path = native_path(path)
    if ".." in path.parts or path.drive.startswith(("\\\\", "//")):
        raise ValueError("Choose a local credential file without parent traversal.")
    for parent in path.parents:
        _identity(parent)
    before = _identity(path)
    if not stat.S_ISREG(before[2]) or not 0 < before[3] <= 65536 or path.lstat().st_nlink != 1:
        raise ValueError("Use a nonempty standalone credential file up to 64 KiB.")
    if any(path.resolve().is_relative_to(Path(root).resolve()) for root in (*roots, application_data_dir())):
        raise ValueError("Keep protection files outside watch, output and application data directories.")
    if os.name == "posix" and before[2] & (0o077 if private else 0o022):
        raise ValueError("Restrict private files to the scheduled account and protect public keys from modification.")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != before[:2]:
            raise ValueError("Protection file changed while opening.")
        data = stream.read(65537)
    if len(data) != before[3] or _identity(path) != before:
        raise ValueError("Protection file changed while reading.")
    return data


def _password(path, roots):
    try:
        raw = _read(path, roots)
        value = raw.decode("utf-8-sig").removesuffix("\n").removesuffix("\r")
    except UnicodeError:
        raise ValueError("Use a single-line UTF-8 archive password file.") from None
    if not 12 <= len(value) <= 128 or not value.isprintable() or value.strip() != value:
        raise ValueError("Use a single line of 12–128 printable characters without outer whitespace.")
    try:
        import py7zr  # noqa: F401
    except ImportError:
        raise ValueError("Encrypted schedules require the 7z component.") from None
    return value


def _verifier(password, salt):
    # A raw password digest would expose a fast password oracle in the schedule database.
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          maxmem=64 * 1024 * 1024, dklen=32)


def _signer(policy, roots):
    private = _read(policy["signing_key"], roots)
    trusted = _read(policy["trusted_public_key"], roots, private=False)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        key = serialization.load_pem_private_key(private, password=None).public_key()
        public = serialization.load_pem_public_key(trusted)
    except Exception:
        raise ValueError("Select a usable PEM private key and independently trusted public key.") from None
    if not ((isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048) or
            (isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= 256)):
        raise ValueError("Use an RSA key of at least 2048 bits or an EC key of at least 256 bits.")
    fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if key.public_bytes(*fmt) != public.public_bytes(*fmt):
        raise ValueError("The signing key and trusted public key do not match.")
    return hashlib.sha256(public.public_bytes(*fmt)).hexdigest()


def _binding(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).digest()


def register(db, name, config, password_file, signing_key, trusted_public_key):
    """Persist only file references, the signer fingerprint and a separate salted verifier."""
    if bool(signing_key) != bool(trusted_public_key):
        raise ValueError("Supply both --signing-key and --trusted-public-key for scheduled signing.")
    roots = config["watch"]
    policy = {}
    salt = verifier = None
    if password_file:
        policy["password_file"] = str(native_path(password_file))
        salt = secrets.token_bytes(16)
        verifier = _verifier(_password(policy["password_file"], roots), salt)
    if signing_key:
        policy.update(signing_key=str(native_path(signing_key)), trusted_public_key=str(native_path(trusted_public_key)))
        policy["signer"] = _signer(policy, roots)
    if not policy:
        raise ValueError("Select encryption, signing or both.")
    config["protection"] = policy
    db.execute("""CREATE TABLE IF NOT EXISTS schedule_protection(
        name TEXT PRIMARY KEY, binding BLOB NOT NULL, salt BLOB, verifier BLOB)""")
    db.execute("INSERT INTO schedule_protection VALUES(?,?,?,?)", (name, _binding(config), salt, verifier))


def load(db, name, config):
    """An absent or incomplete policy must never downgrade a protected job to ordinary ZIP."""
    row = None
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedule_protection'").fetchone():
        row = db.execute("SELECT binding,salt,verifier FROM schedule_protection WHERE name=?", (name,)).fetchone()
    if not row and "protection" not in config:
        return None
    if not row or "protection" not in config or row[0] != _binding(config):
        raise ValueError("Protection settings changed or missing. Review and register a new schedule.")
    policy = config["protection"]
    if bool(policy.get("password_file")) != bool(row[1] and row[2]):
        raise ValueError("Archive password binding is missing.")
    return Protection(policy, tuple(config["watch"]), row[1], row[2])


@dataclass(frozen=True, repr=False)
class Protection:
    policy: dict
    roots: tuple
    salt: bytes | None
    verifier: bytes | None

    @property
    def summary(self):
        return {"encrypted": bool(self.policy.get("password_file")), "signer": self.policy.get("signer")}

    def options(self):
        options = {}
        if self.summary["encrypted"]:
            password = _password(self.policy["password_file"], self.roots)
            if not hmac.compare_digest(_verifier(password, self.salt), self.verifier):
                raise ValueError("Archive password changed. Review and register a new schedule.")
            options["password"] = password
        if self.summary["signer"]:
            if _signer(self.policy, self.roots) != self.summary["signer"]:
                raise ValueError("Signer changed. Review and register a new schedule.")
            options.update(signing_key=Path(self.policy["signing_key"]), expected_signer=self.summary["signer"],
                           trusted_public_key=Path(self.policy["trusted_public_key"]))
        if not options:
            raise ValueError("Protection settings incomplete.")
        return options

    def capacity(self, snapshot):
        # Conservative estimate for incompressible inputs plus directory and metadata overhead.
        size = sum(item[3] for item in snapshot.values() if stat.S_ISREG(item[2]))
        required = size + size // 50 + 4096 * len(snapshot) + 1024 * 1024
        if shutil.disk_usage(self.roots[1]).free < required:
            raise ValueError("Insufficient free space for a protected archive. Check the output volume.")

    def check(self, report):
        self.options()  # Detect changes during a long packaging operation before any delivery.
        checks = report["verification"]
        signer = self.summary["signer"]
        digest = report["manifest_sha256"].lower()
        if (report.get("protection") != self.summary or report.get("status") != "ready_for_review"
                or report.get("source_retained") is not True or checks.get("content_status") != "verified"
                or checks.get("trusted_key_sha256") != signer
                or checks.get("signature_status") != ("verified" if signer else "not_requested")
                or checks.get("manifest_sha256", "").lower() != digest):
            raise ValueError("Package does not meet the scheduled protection requirements.")
        raw = Path(report["manifest"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Verified manifest changed before delivery.")
        if self.summary["encrypted"] and (checks.get("archive_encryption") != "7z-aes256-headers"
                                          or json.loads(raw).get("archive_encryption") != "7z-aes256-headers"):
            raise ValueError("Encrypted archive verification is missing.")
        if signer:
            from provenance import verify_bytes
            if verify_bytes(raw, Path(report["signature_path"]).read_bytes(), Path(self.policy["trusted_public_key"])) != signer:
                raise ValueError("Manifest signer mismatch.")
