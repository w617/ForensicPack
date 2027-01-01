"""Exercise shipped desktop and verifier executables on synthetic evidence only."""
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def check_watch(root, env, desktop, verifier, invoke):
    """Use the packaged scheduler without registering an OS service or setting up a remote."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    root = root.resolve()
    watch, out, state = root / "watch", root / "protected", root / "private-state"
    case = watch / "Demo"
    case.mkdir(parents=True)
    out.mkdir()
    member = case / "sensitive-name.txt"
    marker = watch / "Demo.ready.json"
    sample = b"Synthetic protected sample only"
    member.write_bytes(sample)
    marker.write_text('{"case_id":"ProtectedDemo"}')
    old = time.time() - 180
    for path in (member, marker, case):
        os.utime(path, (old, old))
    password, private, trusted = root / "demo.pass", root / "private.pem", root / "trusted.pem"
    key = ec.generate_private_key(ec.SECP256R1())
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    trusted.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    password.write_text(os.urandom(18).hex(), encoding="utf-8")
    password.chmod(0o600)
    private.chmod(0o600)
    trusted.chmod(0o644)
    env["FORENSICPACK_APPDATA"] = str(state)
    invoke(desktop, "schedule", "watch", "--name", "Synthetic", "--watch", watch, out,
           "--archive-password-file", password, "--signing-key", private, "--trusted-public-key", trusted)
    invoke(desktop, "schedule", "tick")
    path, = state.rglob("case-review.json")
    receipt = json.loads(path.read_bytes())
    archive, = out.rglob("*.7z")
    manifest = Path(receipt["manifest"])
    signature = Path(receipt["signature_path"])
    key.public_key().verify(signature.read_bytes(), manifest.read_bytes(), ec.ECDSA(hashes.SHA256()))
    if (member.read_bytes() != sample or not marker.is_file() or not receipt["protection"]["encrypted"]
            or receipt["verification"]["signature_status"] != "verified"
            or receipt["verification"]["content_status"] != "verified"
            or member.name.encode("utf-16le") in archive.read_bytes() or sample in archive.read_bytes()):
        raise RuntimeError("Protected scheduled package failed native readback")
    if os.name == "posix":
        # No terminal in this isolated session. Only a generated test password goes through the pipe.
        result = subprocess.run([verifier, "--manifest", manifest, "--archive-dir", archive.parent,
                                 "--trusted-public-key", trusted, "--signature", signature, "--ask-password"],
                                start_new_session=True, input=password.read_bytes() + b"\n", capture_output=True,
                                cwd=root, timeout=180, env=dict(env, FORENSICPACK_APPDATA=str(root / "offline")))
        if result.returncode or json.loads(result.stdout)["content_status"] != "verified":
            raise RuntimeError("Independent protected delivery verification failed")
    print(f"{platform.system()} encrypted and signed scheduled case passed native readback")


def check(dist):
    dist = dist.resolve()
    system = platform.system()
    desktop = {
        "Windows": dist / "ForensicPackPortable.exe",
        "Darwin": dist / "ForensicPack.app/Contents/MacOS/ForensicPack",
        "Linux": dist / "ForensicPack/ForensicPack",
    }[system]
    verifier = dist / "ForensicPackVerifier" / ("ForensicPackVerifier.exe" if system == "Windows"
                                               else "ForensicPackVerifier")
    with tempfile.TemporaryDirectory(prefix="ForensicPack test ") as work:
        root = Path(work)
        state, source, delivery = root / "state", root / "intake" / "Synthetic case", root / "delivery"
        source.mkdir(parents=True)
        delivery.mkdir()
        sample = source / "sample.bin"
        original = bytes(range(256)) * 401
        sample.write_bytes(original)
        env = dict(os.environ, FORENSICPACK_APPDATA=str(state))
        env.pop("PYTHONPATH", None)

        def invoke(*args, expected=0):
            process = subprocess.run(args, env=env, cwd=root, capture_output=True, timeout=180,
                                     stdin=subprocess.DEVNULL)
            if process.returncode != expected:
                raise RuntimeError(f"Unexpected exit {process.returncode} from {args[0].name}: "
                                   f"{process.stdout[-1024:]!r} {process.stderr[-1024:]!r}")
            return process.stdout

        # Windowed executables can lack stdout. The command validates version
        # and licensing itself and exits nonzero for a PATH fallback.
        from stage_rclone import VERSION
        invoke(desktop, "transfer-engine", "--require-bundled", "--expected-version", VERSION)
        print(f"{system} bundled rclone {VERSION} passed offline startup")
        invoke(desktop, "scheduler-service", "plan")
        # Validate the actual shipped installation against a synthetic, isolated profile.
        invoke(desktop, "validate-installation")
        record, = (state / "Validation").glob("*.json")
        acceptance = json.loads(record.read_bytes())
        if acceptance.get("status") != "pass" or len(acceptance.get("checks", [])) != 8:
            raise RuntimeError("Packaged installation validation did not pass all eight checks")

        invoke(desktop, "complete-case", "--source", source, "--output", delivery, "--case-id", "SYNTHETIC")
        receipt_path, = state.rglob("case-review.json")
        receipt = json.loads(receipt_path.read_bytes())
        manifest = delivery / "recipient.json"
        manifest.write_bytes(Path(receipt["manifest"]).read_bytes())
        digest = receipt["manifest_sha256"]
        archive, = delivery.glob("*.zip")
        if hashlib.sha256(manifest.read_bytes()).hexdigest() != digest.lower():
            raise RuntimeError("Manifest changed during transfer")
        source.rename(root / "disconnected")
        state.rename(root / "sender records")
        env["FORENSICPACK_APPDATA"] = str(root / "recipient")
        args = (verifier, "--manifest", manifest, "--archive-dir", delivery, "--manifest-sha256", digest)
        report = json.loads(invoke(*args))
        if report.get("content_status") != "verified" or report.get("members") != 1:
            raise RuntimeError("Expected one verified synthetic member")
        # Independent offline fixture for the v1 wire format, without sender history.
        objects, restored = root / "objects", root / "restored"
        objects.mkdir()
        index = root / "index.json"
        data = archive.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        obj = "a" * 32
        (objects / obj).write_bytes(data)
        index.write_text(json.dumps({
            "schema": "org.forensicpack.chunk-index/v1", "block": 64 * 1024 * 1024,
            "id": "b" * 32, "manifest_sha256": digest.lower(),
            "volumes": [{"name": archive.name, "size": len(data), "sha": sha,
                         "chunks": [{"object_id": obj, "sha": sha}]}],
        }), encoding="utf-8")
        recover = (verifier, "chunk-recover", "--input", index, "--index-sha256",
                   hashlib.sha256(index.read_bytes()).hexdigest(), "--chunks", objects, "--output", restored,
                   "--manifest", manifest)
        retained = manifest.read_bytes()
        manifest.write_bytes(retained + b" ")
        invoke(*recover, expected=1)
        if restored.exists():
            raise RuntimeError("Published recovery despite manifest mismatch")
        manifest.write_bytes(retained)
        result = json.loads(invoke(*recover))
        if result["delivery"]["content_status"] != "verified" or (restored / archive.name).read_bytes() != data:
            raise RuntimeError("Packaged recovery failed member or byte checks")
        with archive.open("ab") as stream:
            stream.write(b"deliberate synthetic damage")
        if b"mismatched archive" not in invoke(*args, expected=1):
            raise RuntimeError("Verifier did not identify the damaged archive")
        # Exercise the sender's external-only format with a fresh recipient profile.
        external, records = root / "external delivery", root / "external state"
        external.mkdir()
        env["FORENSICPACK_APPDATA"] = str(records)
        invoke(desktop, "pack", "--format", "ZIP", "--source", root / "disconnected",
               "--output", external, "--strict-result", "--no-embed-manifest")
        sidecar, = records.glob("Cases/*/Runs/*/*.manifest.json")
        raw = sidecar.read_bytes()
        if json.loads(raw)["embedded_manifest"] is not None:
            raise RuntimeError("Expected explicit external-only delivery")
        transferred = external / "recipient.json"
        transferred.write_bytes(raw)
        records.rename(root / "external sender records")
        env["FORENSICPACK_APPDATA"] = str(root / "external recipient")
        report = json.loads(invoke(verifier, "--manifest", transferred, "--archive-dir", external,
                                   "--manifest-sha256", hashlib.sha256(raw).hexdigest()))
        if report.get("content_status") != "verified" or report.get("members") != 1:
            raise RuntimeError("External-only delivery failed independent verification")
        if (root / "disconnected" / sample.name).read_bytes() != original:
            raise RuntimeError("Synthetic evidence changed")
        print(f"{system} packaged embedded and external-only round trips and damage detection passed")
        check_watch(root, env, desktop, verifier, invoke)


if __name__ == "__main__":
    check(Path(sys.argv[1]))
