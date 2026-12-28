import os
import uuid

import pytest

from token_signing import sign_retained


def test_software_token(tmp_path, monkeypatch):
    if not os.getenv("FORENSICPACK_TEST_SOFTHSM"):
        pytest.skip("Requires explicitly configured disposable SoftHSM")
    import pkcs11
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import rsa
    from history import HistoryStore
    from test_integrity_safeguards import run
    from case_workflow import verify_delivery
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "state"))
    source = tmp_path / "case"
    source.mkdir()
    (source / "file").write_bytes(b"sample")
    out = tmp_path / "output"
    result = run(source, out)
    label = uuid.uuid4().hex
    public, sig = tmp_path / "public", tmp_path / "sig"
    module = os.environ["FORENSICPACK_PKCS11_MODULE"]
    assert "softhsm" in os.path.basename(module).lower()
    token = pkcs11.lib(module).get_token(token_label="TestPack")
    pin = os.environ["FORENSICPACK_TEST_SOFTHSM"]
    with token.open(user_pin=pin, rw=True) as session:
        pub, _ = session.generate_keypair(pkcs11.KeyType.RSA, 2048, label=label, store=True)
        e, n = [int.from_bytes(pub[k], "big") for k in (pkcs11.Attribute.PUBLIC_EXPONENT, pkcs11.Attribute.MODULUS)]
        public.write_bytes(rsa.RSAPublicNumbers(e, n).public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    try:
        args = (result.run_id, "TestPack", label, public, sig, lambda: pin)
        sign_retained(*args)
        manifest = HistoryStore().get(result.run_id)["manifest_path"]
        assert verify_delivery(manifest, out, trusted_public_key=public, signature=sig)["signature_status"] == "verified"
        with pytest.raises(ValueError, match="new signature"):
            sign_retained(*args)
    finally:
        with token.open(user_pin=pin, rw=True) as session:
            for obj in list(session.get_objects({pkcs11.Attribute.LABEL: label})):
                obj.destroy()
