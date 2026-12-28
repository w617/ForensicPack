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
        with archive.open("ab") as stream:
            stream.write(b"deliberate synthetic damage")
        if b"mismatched archive" not in invoke(*args, expected=1):
            raise RuntimeError("Verifier did not identify the damaged archive")
        if (root / "disconnected" / sample.name).read_bytes() != original:
            raise RuntimeError("Synthetic evidence changed")
        print(f"{system} packaged round trip and damage detection passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
