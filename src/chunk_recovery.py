"""Pinned portable chunk index. Only export needs the sender's database."""
import hashlib
import json
import re
import stat
import tempfile
from pathlib import Path, PureWindowsPath

import remote_chunks
from history import HistoryStore
from remote_storage import client, validate_transfer_id
from transfer import _identity, native_path, publish_new
from utils import application_data_dir
from vault import copy, digest, isolated_destination, parts
from verification_center import _part_name

SCHEMA = "org.forensicpack.chunk-index/v1"
LIMIT = 64 * 1024 * 1024


def _validate(index):
    if (not isinstance(index, dict) or index.get("schema") != SCHEMA
            or index.get("block") != remote_chunks.BLOCK
            or not isinstance(index.get("volumes"), list) or not index["volumes"]
            or not re.fullmatch("[0-9a-f]{64}", index["manifest_sha256"])):
        raise ValueError("Invalid recovery index")
    validate_transfer_id(index["id"])
    names = set()
    for item in index["volumes"]:
        name, size, chunks = _part_name(item["name"]), item["size"], item["chunks"]
        if (name.casefold() in names or name != name.rstrip(" .") or PureWindowsPath(name).is_reserved()
                or any(ord(c) < 32 for c in name) or not re.fullmatch("[0-9a-f]{64}", item["sha"])
                or type(size) is not int or size <= 0 or not isinstance(chunks, list)
                or len(chunks) != (size + remote_chunks.BLOCK - 1) // remote_chunks.BLOCK):
            raise ValueError("Invalid recovery volume")
        names.add(name.casefold())
        for chunk in chunks:
            if (not re.fullmatch("[0-9a-f]{32}", chunk["object_id"])
                    or not re.fullmatch("[0-9a-f]{64}", chunk["sha"])):
                raise ValueError("Invalid chunk reference")


def export_index(run, remote, transfer_id, output):
    validate_transfer_id(transfer_id)
    row, volumes = parts(run)
    output = isolated_destination(row, output)
    index = dict(schema=SCHEMA, block=remote_chunks.BLOCK, id=transfer_id,
                 manifest_sha256=row["manifest_sha256"].lower(), volumes=[])
    with HistoryStore().connect() as db:
        db.execute("BEGIN")
        record = db.execute("""SELECT a.status FROM upload_progress p
            JOIN remote_attempts a ON a.attempt=p.attempt WHERE p.id=?""", (transfer_id,)).fetchone()
        if not record or record["status"] != "verified":
            raise ValueError("Require a completed upload")
        sizes = remote_chunks.layout(db, transfer_id, run, remote, row, volumes, False)
        if not sizes:
            raise ValueError("This upload has no chunk map")
        for i, (name, sha) in enumerate(volumes):
            chunks = []
            for part, obj, checksum in db.execute(
                    "SELECT part,object_id,sha FROM remote_chunks WHERE id=? AND volume=? ORDER BY part",
                    (transfer_id, i)):
                if part != len(chunks):
                    raise ValueError("Nonconsecutive chunk map")
                chunks.append(dict(object_id=obj, sha=checksum))
            index["volumes"].append(dict(name=name, size=sizes[i], sha=sha, chunks=chunks))
    _validate(index)
    raw = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > LIMIT:
        raise ValueError("Recovery index exceeds 64 MiB")
    pin = hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        stage = Path(work) / "index.json"
        stage.write_bytes(raw)
        if digest(stage) != pin:
            raise ValueError("Index readback failed")
        publish_new(stage, output)
    return {"index_sha256": pin, "id": transfer_id, "volumes": len(volumes),
            "notice": "Keep this SHA-256 independently of the index. Protect archive filenames."}


def recover(index_path, pin, output, *, chunks=None, config=None, remote=None,
            manifest=None, password=None, trusted_public_key=None, signature=None,
            signer_chain=None, trust_roots=None, crls=None):
    trust = dict(trusted_public_key=trusted_public_key, signature=signature,
                 signer_chain=signer_chain, trust_roots=trust_roots, crls=crls)
    if manifest is None and (password is not None or any(v is not None for v in trust.values())):
        raise ValueError("Supply --manifest for content and signer verification")
    if (signature is None) != (trusted_public_key is None):
        raise ValueError("Supply both the trusted public key and signature")
    if not stat.S_ISREG(_identity(index_path)[2]):
        raise ValueError("Require a regular index file")
    with index_path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != pin.lower():
        raise ValueError("Recovery index does not match independent SHA-256")
    index = json.loads(raw)
    _validate(index)
    output = native_path(output)
    for path in (output.parent, *output.parent.parents):
        _identity(path)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(application_data_dir().resolve()):
        raise ValueError("Use a new output folder outside application data")
    if chunks is not None:
        if config or remote or output.resolve().is_relative_to(chunks.resolve()):
            raise ValueError("Use a separate output and select only one storage source")
        identity = _identity(chunks)
        if not stat.S_ISDIR(identity[2]):
            raise ValueError("Expected a directory of chunk objects")

        def transfer(key, part):
            if _identity(chunks) != identity:
                raise ValueError("Chunk directory changed")
            copy(chunks / key.rsplit("/", 1)[1], part)
    else:
        if not config or not remote:
            raise ValueError("Supply --chunks or both --config and --remote")
        transfer = client(config, remote)
    record = {"id": index["id"], "remote": remote or "offline", "checked_bytes": 0}
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        scratch = Path(temp)
        stage = scratch / "verified"
        stage.mkdir()
        for i, volume in enumerate(index["volumes"]):
            remote_chunks.process_volume(None, transfer, record, i, volume["size"], None,
                                         stage / volume["name"], volume["sha"], scratch,
                                         upload=False, restore=True, mapping=volume["chunks"])
        extra = {}
        if manifest is not None:
            from case_workflow import verify_delivery
            expected = {v["name"]: v["sha"] for v in index["volumes"]}
            extra["delivery"] = verify_delivery(manifest, stage, index["manifest_sha256"], password,
                                                expected_parts=expected, **trust)
        publish_new(stage, output)
    return {**extra, "status": "volume_hashes_verified", "bytes": record["checked_bytes"],
            "manifest_sha256": index["manifest_sha256"], "volumes": len(index["volumes"])}


def recovery_arguments(parser):
    parser.add_argument("--manifest", type=Path, help="Verify members across all volumes before publishing")
    parser.add_argument("--ask-password", action="store_true")
    parser.add_argument("--trusted-public-key", type=Path, help="Independent signer PEM public key")
    parser.add_argument("--signature", type=Path, help="Detached manifest signature")
    parser.add_argument("--signer-chain", type=Path)
    parser.add_argument("--trust-roots", type=Path)
    parser.add_argument("--crls", type=Path)
    parser.add_argument("--input", type=Path, required=True, help="Portable chunk index")
    parser.add_argument("--index-sha256", required=True, help="Independently retained index digest")
    parser.add_argument("--output", type=Path, required=True, help="New isolated output directory")
    parser.add_argument("--chunks", type=Path, help="Offline directory containing the chunk objects")
    parser.add_argument("--config", type=Path, help="Trusted local rclone configuration for remote access")
    parser.add_argument("--remote", help="SFTP or S3 profile and prefix, excluding transfer ID")


def recover_args(args, read_secret):
    if args.ask_password and args.manifest is None:
        raise ValueError("Supply --manifest with --ask-password")
    return recover(args.input, args.index_sha256, args.output, chunks=args.chunks,
                   config=args.config, remote=args.remote, manifest=args.manifest,
                   password=read_secret() if args.ask_password else None,
                   trusted_public_key=args.trusted_public_key, signature=args.signature,
                   signer_chain=args.signer_chain, trust_roots=args.trust_roots, crls=args.crls)
