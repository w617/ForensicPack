"""Optional offline code-signing certificate policy in addition to the key pin."""
import shutil
import subprocess
import tempfile
from pathlib import Path


def check_chain(bundle, roots, crls, fingerprint):
    import hashlib
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.x509.oid import ExtendedKeyUsageOID

    tool = shutil.which("openssl")
    if not tool:
        raise RuntimeError("Certificate checks require trusted OpenSSL with codesign support")
    leaf, *issuers = x509.load_pem_x509_certificates(Path(bundle).read_bytes())
    der = leaf.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("Certificate does not match the verified signer")
    try:
        ext = leaf.extensions.get_extension_for_class
        if (ext(x509.BasicConstraints).value.ca or not ext(x509.KeyUsage).value.digital_signature
                or ExtendedKeyUsageOID.CODE_SIGNING not in ext(x509.ExtendedKeyUsage).value):
            raise ValueError("Expected an end-entity code signing certificate")
    except x509.ExtensionNotFound as exc:
        raise ValueError("Missing certificate use constraints") from exc
    with tempfile.TemporaryDirectory() as work:
        cmd = [tool, "verify", "-trusted", str(Path(roots).absolute()), "-purpose", "codesign",
               "-auth_level", "2", "-x509_strict", "-verify_depth", "8"]
        if issuers:
            chain = Path(work) / "chain.pem"
            chain.write_bytes(b"".join(c.public_bytes(ser.Encoding.PEM) for c in issuers))
            cmd.extend(["-untrusted", str(chain)])
        if crls:
            cmd.extend(["-crl_check_all", "-CRLfile", str(Path(crls).absolute())])
        try:
            result = subprocess.run(cmd, input=leaf.public_bytes(ser.Encoding.PEM),
                                    capture_output=True, timeout=30)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Certificate validation timed out") from exc
        if result.returncode:
            raise ValueError("Certificate validation failed. Check issuer, validity, CRLs and OpenSSL codesign support")
    return {"certificate_sha256": hashlib.sha256(leaf.public_bytes(ser.Encoding.DER)).hexdigest(),
            "chain": "verified", "revocation": "offline_crls_checked" if crls else "not_checked"}
