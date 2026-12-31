"""Exercise shipped desktop and verifier executables on synthetic evidence only."""
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path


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


if __name__ == "__main__":
    check(Path(sys.argv[1]))
