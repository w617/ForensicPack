"""Optional detached RSA signing of an already retained manifest."""
import hashlib
import json
import os
import tempfile
from pathlib import Path

from history import HistoryStore
from provenance import verify_bytes
from transfer import publish_new


def token_sign(raw, label, key_label, prompt):
    module = Path(os.environ.get("FORENSICPACK_PKCS11_MODULE", ""))
    if not module.is_absolute() or not module.is_file():
        raise ValueError("Provision an absolute trusted FORENSICPACK_PKCS11_MODULE path")
    try:
        import pkcs11
    except ImportError as exc:
        raise RuntimeError("Install optional python-pkcs11 token support") from exc
    if not label or not key_label:
        raise ValueError("Token and private key labels required")
    try:
        token = pkcs11.lib(str(module)).get_token(token_label=label)
        with token.open(user_pin=prompt()) as session:
            key = session.get_key(object_class=pkcs11.ObjectClass.PRIVATE_KEY,
                                  key_type=pkcs11.KeyType.RSA, label=key_label)
            return key.sign(raw, mechanism=pkcs11.Mechanism.SHA256_RSA_PKCS)
    except pkcs11.PKCS11Error as exc:
        raise RuntimeError(f"Token operation failed ({type(exc).__name__}). Check device before retrying.") from None


def sign_retained(run, label, key_label, trusted, output, prompt, *, store=None):
    store = store or HistoryStore()
    row = store.get(run)
    if not row["finished_utc"] or not row["manifest_path"] or not row["manifest_sha256"]:
        raise ValueError("Require a finished run with retained manifest")
    path = Path(row["manifest_path"])
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != row["manifest_sha256"].lower():
        raise ValueError("Retained manifest changed")
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("schema") != "org.forensicpack.package-manifest/v1"
            or data.get("run_id") != run or data.get("content_verification") != "PASS" or data.get("scan_issues")):
        raise ValueError("Require a matching verified manifest")
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new signature path")
    signature = token_sign(raw, label, key_label, prompt)
    fingerprint = verify_bytes(raw, signature, trusted)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "detached.sig"
        stage.write_bytes(signature)
        if path.read_bytes() != raw or store.get(run)["manifest_sha256"].lower() != sha:
            raise ValueError("Manifest changed during signing")
        publish_new(stage, output)
    return {"run": run, "manifest_sha256": sha, "signer_sha256": fingerprint, "signature": str(output)}
