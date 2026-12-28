"""Recovery policy for new protected attempts. Never checkpoint secret material."""
import hashlib
from pathlib import Path

from provenance import verify_bytes


def profile(password, signing_key, certificate):
    fingerprint = None
    if signing_key:
        from cryptography.hazmat.primitives import serialization
        private = serialization.load_pem_private_key(Path(signing_key).read_bytes(), password=None)
        public = private.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint = hashlib.sha256(public).hexdigest()
    return {"encrypted": bool(password), "signer": fingerprint,
            "certificate": hashlib.sha256(Path(certificate).read_bytes()).hexdigest() if certificate else None}


def check(policy, password, signing_key=None, certificate=None, trusted=None, *, committed=False):
    if not policy or bool(password) != policy["encrypted"]:
        raise ValueError("Missing recovery policy or incorrect encryption selection")
    if not committed and profile(password, signing_key, certificate) != policy:
        raise ValueError("Supply the original signing key and matching certificate where applicable")
    if bool(trusted) != bool(policy["signer"]):
        raise ValueError("Supply the independently trusted public key for signed packages only")
    if trusted:
        from cryptography.hazmat.primitives import serialization
        key = serialization.load_pem_public_key(Path(trusted).read_bytes())
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if hashlib.sha256(der).hexdigest() != policy["signer"]:
            raise ValueError("Trusted signer differs from original checkpoint")


def verify_signature(manifest, trusted, fingerprint, expected_digest=None):
    path = Path(manifest)
    signature = path.with_name(path.name + ".sig")
    raw = path.read_bytes()
    if expected_digest is not None and hashlib.sha256(raw).hexdigest() != expected_digest.lower():
        raise ValueError("Signed manifest differs from retained digest")
    if verify_bytes(raw, signature.read_bytes(), trusted) != fingerprint:
        raise ValueError("Manifest signer mismatch")
