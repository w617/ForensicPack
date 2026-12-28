import datetime as dt
import hashlib
import shutil
import subprocess

import pytest

from certificate_trust import check_chain


def test_pinned_chain(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    if not shutil.which("openssl") or b"codesign" not in subprocess.run(
            ["openssl", "verify", "-help"], capture_output=True).stderr:
        pytest.skip("OpenSSL codesign unavailable")
    now = dt.datetime.now(dt.timezone.utc)
    root, leaf = [ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Authority")])

    def issue(key, ca):
        pub = key.public_key()
        subject = name if ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Signer")])
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(name).public_key(pub)
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
             .not_valid_after(now + dt.timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca, None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key()), False)
             .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), True))
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
        return b.sign(root, hashes.SHA256())

    roots, bundle, crls = [tmp_path / p for p in ("roots", "chain", "crls")]
    roots.write_bytes(issue(root, True).public_bytes(ser.Encoding.PEM))
    cert = issue(leaf, False)
    bundle.write_bytes(cert.public_bytes(ser.Encoding.PEM))
    fp = hashlib.sha256(leaf.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    assert check_chain(bundle, roots, None, fp)["revocation"] == "not_checked"
    with pytest.raises(ValueError, match="signer"):
        check_chain(bundle, roots, None, "0" * 64)
    crl = x509.CertificateRevocationListBuilder().issuer_name(name).last_update(now).next_update(now + dt.timedelta(days=1))
    crls.write_bytes(crl.sign(root, hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    assert check_chain(bundle, roots, crls, fp)["revocation"] == "offline_crls_checked"
    revoked = x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(now).build()
    crls.write_bytes(crl.add_revoked_certificate(revoked).sign(root, hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    with pytest.raises(ValueError, match="validation failed"):
        check_chain(bundle, roots, crls, fp)
