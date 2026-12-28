"""Offline detached signatures. Trust is explicitly provisioned by the examiner."""
import hashlib
from pathlib import Path


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    except ImportError as exc:
        raise RuntimeError("Digital signatures require the cryptography package") from exc
    return InvalidSignature, hashes, serialization, ec, padding, rsa


def sign_bytes(raw: bytes, key_path: Path) -> bytes:
    _, hashes, serialization, ec, padding, rsa = _crypto()
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(raw, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(raw, ec.ECDSA(hashes.SHA256()))
    raise ValueError("Unsupported signing key; use RSA or ECDSA")


def verify_bytes(raw: bytes, signature: bytes, trusted_public_key: Path) -> str:
    """Return a public-key fingerprint only after verifying exact bytes.

    This authenticates possession of a separately trusted key, not a person's
    identity, certificate chain, timestamp or revocation status.
    """
    return verify_pem(raw, signature, Path(trusted_public_key))


def verify_pem(raw: bytes, signature: bytes, pem: bytes | Path) -> str:
    invalid, hashes, serialization, ec, padding, rsa = _crypto()
    key = serialization.load_pem_public_key(pem.read_bytes() if isinstance(pem, Path) else pem)
    try:
        if isinstance(key, rsa.RSAPublicKey):
            if key.key_size < 2048:
                raise ValueError("RSA keys must be at least 2048 bits")
            key.verify(signature, raw, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            if key.key_size < 256:
                raise ValueError("ECDSA keys must be at least 256 bits")
            key.verify(signature, raw, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError("Unsupported trusted public key; use RSA or ECDSA")
    except invalid as exc:
        raise ValueError("Detached signature does not match the trusted public key") from exc
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()
