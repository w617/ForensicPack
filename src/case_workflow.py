"""Offline, source-retaining case closeout and independent recipient checks."""
import hashlib
import json
import os
import re
from pathlib import Path

from content_verification import verify_archive_member_hashes
from engine import run_session
from delivery_volumes import verified_parts
from history import HistoryStore, utc_now
from lab_tools import replicate_run
from models import JobConfig, FileRecord, CancellationToken
from package_validation import source_snapshot_error
from transfer import _inventory
from utils import application_data_dir
from verification_center import quiet_callbacks, load_record_manifest, validate_record_metadata


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate field in delivery manifest")
    return fields


def verify_delivery(manifest, archive_dir, trusted_sha256=None, password=None, *,
                    trusted_public_key=None, signature=None, signer_chain=None, trust_roots=None, crls=None, expected_parts=None):
    """Verify exact manifest bytes with an independent digest or pinned public key."""
    if (trusted_public_key is None) != (signature is None):
        raise ValueError("Signature verification requires both a trusted public key and detached signature")
    if not trusted_sha256 and trusted_public_key is None:
        raise ValueError("Supply an independently trusted SHA-256 or a trusted public key and signature")
    raw = Path(manifest).read_bytes()
    fingerprint = None
    if trusted_public_key is not None:
        from provenance import verify_bytes
        fingerprint = verify_bytes(raw, Path(signature).read_bytes(), Path(trusted_public_key))
    certificate = None
    if any(x is not None for x in (signer_chain, trust_roots, crls)):
        if not fingerprint or not signer_chain or not trust_roots:
            raise ValueError("Require signer chain, independent roots, trusted public key and signature")
        from certificate_trust import check_chain
        certificate = check_chain(signer_chain, trust_roots, crls, fingerprint)
    if trusted_sha256 is not None and hashlib.sha256(raw).hexdigest() != trusted_sha256.lower():
        raise ValueError("Manifest does not match the trusted SHA-256")
    data = json.loads(raw, object_pairs_hook=_unique_fields)
    if (not isinstance(data, dict) or data.get("schema") != "org.forensicpack.package-manifest/v1"
            or data.get("content_verification") != "PASS" or data.get("scan_issues")
            or "embedded_manifest" not in data):
        raise ValueError("Requires a complete verified package with explicit embedded manifest information")
    fmt = data.get("archive_format")
    if fmt not in ("ZIP", "TAR.GZ", "TAR.BZ2", "TAR.ZST", "7z"):
        raise ValueError("Unsupported recipient archive format")
    parts = data.get("archive_parts")
    if (not isinstance(parts, dict) or not parts
            or any(not isinstance(name, str) or not isinstance(digest, str)
                   or not re.fullmatch(r"[0-9a-fA-F]{64}", digest) for name, digest in parts.items())):
        raise ValueError("Invalid manifest archive volumes")
    protected = data.get("archive_encryption") == "7z-aes256-headers"
    if protected and (fmt != "7z" or len(parts) != 1 or not password):
        raise ValueError("Protected archive verification requires a single 7z volume and a password")
    # v1 writes explicit JSON null for --no-embed-manifest. The presence
    # check above distinguishes this from a missing declaration.
    embedded = data["embedded_manifest"]
    if not (embedded is None or embedded == "legacy"
            or (isinstance(embedded, list) and len(embedded) == 2
                and isinstance(embedded[0], str) and embedded[0] and isinstance(embedded[1], str)
                and re.fullmatch(r"[0-9a-fA-F]{64}", embedded[1]))):
        raise ValueError("Invalid manifest embedded manifest reference")
    entries = data.get("files")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Invalid manifest file list")
    for entry in entries:
        if (not isinstance(entry, dict) or not isinstance(entry.get("archive_path"), str)
                or not isinstance(entry.get("relative_path"), str)
                or type(entry.get("size")) is not int or entry["size"] < 0
                or not isinstance(entry.get("hashes"), dict)
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in entry["hashes"].items())):
            raise ValueError("Invalid manifest file entry")
    if expected_parts is not None and expected_parts != {n: d.lower() for n, d in parts.items()}:
        raise ValueError("Recovery index does not match manifest volumes")
    paths = verified_parts(archive_dir, parts, fmt)
    archive = paths[0]
    name, digest = archive.name, parts[archive.name]
    records, hashes = [], {}
    for entry in data["files"]:
        key = Path(entry["archive_path"])
        records.append(FileRecord(key, entry["relative_path"], entry["archive_path"], entry["size"], "", ""))
        hashes[key] = entry["hashes"]
    cfg = JobConfig(Path("."), archive.parent, fmt, "Normal (5)", False, "", ["SHA256"], password, False, False,
                    stream_7z=fmt == "7z", protected_7z=protected)
    ok, detail, count = verify_archive_member_hashes(
        archive, records, hashes, cfg, CancellationToken(), quiet_callbacks(), 0, embedded=data["embedded_manifest"],
        volumes=paths if len(paths) > 1 else None)
    if not ok or count != len(records) or not records:
        raise ValueError(detail)
    if verified_parts(archive_dir, parts, fmt) != paths:
        raise ValueError("Archive changed during readback")
    return {"status": "content_verified", "members": count, "archive": name, "sha256": digest,
            "archive_parts": parts,
            **({"archive_encryption": "7z-aes256-headers"} if protected else {}),
            "checked_utc": utc_now(), "content_status": "verified",
            "signature_status": "verified" if fingerprint else "not_requested",
            "trusted_key_sha256": fingerprint,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "scope": ("Volume and member hashes against manifest authenticated by supplied public key"
                      if fingerprint else "Volume and member hashes against supplied manifest digest"),
            **({"certificate": certificate, "identity_scope": "Pinned key and code signing chain at verification time"}
               if certificate else {"identity_scope": "Independent key trust required; certificate chain and revocation not checked"})}


def complete_case(source, output, case_id, destinations=(), signing_key=None, *,
                  password=None, expected_signer=None, trusted_public_key=None):
    source, output = Path(source).absolute(), Path(output).absolute()
    if not case_id.strip() or not source.is_dir() or source == source.parent:
        raise ValueError("Select a named case folder and provide its case ID")
    if not output.is_dir() or any(output.iterdir()):
        raise ValueError("Select a new empty output directory")
    roots = [source.resolve(), output.resolve(), *(p.resolve(strict=True) for p in destinations)]
    for i, root in enumerate(roots):
        if not root.is_dir() or any(root == other or root in other.parents or other in root.parents for other in roots[:i]):
            raise ValueError("Select separate non-overlapping case, output and replica directories")
    appdata = application_data_dir().resolve()
    if any(appdata.is_relative_to(root) or root.is_relative_to(appdata) for root in roots):
        raise ValueError("Application records must be separate from case and delivery paths")
    if signing_key and any(Path(signing_key).resolve().is_relative_to(root) for root in roots):
        raise ValueError("Keep private keys outside case and delivery directories")
    encrypted = password is not None
    if encrypted and (not isinstance(password, str) or not 12 <= len(password) <= 128
                      or password.strip() != password or not password.isprintable()):
        raise ValueError("A protected case requires a single line of 12–128 printable characters")
    if expected_signer is not None or trusted_public_key is not None or (encrypted and signing_key):
        if not signing_key or not trusted_public_key or not re.fullmatch(r"[0-9a-f]{64}", expected_signer or ""):
            raise ValueError("A pinned signing key and an independent trusted public key are required")
        from recovery_protection import check
        check({"encrypted": encrypted, "signer": expected_signer, "certificate": None},
              password, signing_key=signing_key, trusted=trusted_public_key)
    token, cb = CancellationToken(), quiet_callbacks()
    before = _inventory(source)
    config = JobConfig(source.parent, output, "7z" if encrypted else "ZIP",
                       "Normal (5)" if encrypted else "Smart ZIP (mixed)", False, "",
                       ["SHA256"], password, False, False, case_metadata={"Case ID": case_id},
                       selected_item_names=[source.name], scan_error_mode="strict", report_json=True,
                       exclude_generated_outputs=False, signing_key_path=Path(signing_key) if signing_key else None,
                       stream_7z=encrypted, protected_7z=encrypted, recovery_signer=expected_signer,
                       recovery_trusted_key=Path(trusted_public_key) if trusted_public_key else None)
    results = run_session(config, cb, token)
    if len(results) != 1:
        raise ValueError("Expected one completed package")
    result = results[0]
    if result.status != "success" or result.content_verify != "PASS" or result.warnings or result.scan_issues:
        raise ValueError(f"Case needs review: {result.verify} {result.warnings}")
    store = HistoryStore()
    row = store.get(result.run_id)
    payload = load_record_manifest(row)
    validate_record_metadata(row, payload)
    reason = source_snapshot_error(source, payload["files"], token, cb, 0)
    if reason or before != _inventory(source):
        raise ValueError(reason or "Source changed during packaging")
    if encrypted and payload.get("archive_encryption") != "7z-aes256-headers":
        raise ValueError("Protected package is missing its encryption declaration")
    checked = verify_delivery(row["manifest_path"], output, row["manifest_sha256"], password,
                              trusted_public_key=trusted_public_key,
                              signature=result.signature_path if expected_signer else None)
    if encrypted and checked.get("archive_encryption") != "7z-aes256-headers":
        raise ValueError("Encrypted archive verification is incomplete")
    if expected_signer and (checked.get("signature_status") != "verified"
                            or checked.get("trusted_key_sha256") != expected_signer):
        raise ValueError("Package signature did not verify with the approved signer")
    copies = replicate_run(result.run_id, list(destinations), store=store) if destinations else None
    if copies and copies["status"] != "pass":
        raise ValueError(f"Replication incomplete. Review {copies['report_path']}")
    seen, repeated = set(), 0
    for entry in payload["files"]:
        key = entry["hashes"]["SHA256"]
        if key in seen:
            repeated += entry["size"]
        seen.add(key)
    receipt = {"status": "ready_for_review", "case_id": case_id, "run_id": result.run_id,
               "manifest": row["manifest_path"], "manifest_sha256": row["manifest_sha256"],
               "signature_path": result.signature_path, "verification": checked, "replication": copies,
               "source_retained": True, "duplicate_logical_bytes": repeated, "completed_utc": utc_now(),
               "drive_condition": config.drive_condition}
    if encrypted or expected_signer:
        receipt["protection"] = {"encrypted": encrypted, "signer": expected_signer}
    path = Path(row["run_dir"]) / "case-review.json"
    with path.with_suffix(".partial").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    path.with_suffix(".partial").rename(path)
    return {**receipt, "receipt": str(path)}
