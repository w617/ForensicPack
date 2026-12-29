"""Operator-run release checks. No credentials or automatic submissions in development builds."""
import argparse
import json
import platform
import re
import subprocess
import tempfile
from pathlib import Path


def macos(dist, team, profile=None):
    if not re.fullmatch("[A-Z0-9]{10}", team):
        raise ValueError("Expected an Apple Developer team ID")
    app = dist / "ForensicPack.app"
    verifier = dist / "ForensicPackVerifier/ForensicPackVerifier"
    # Build both targets with PyInstaller --codesign-identity before using this gate.
    for target in (app, verifier):
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", target], check=True)
        details = subprocess.run(["/usr/bin/codesign", "--display", "--verbose=4", target],
                                 capture_output=True, text=True, check=True).stderr.splitlines()
        if f"TeamIdentifier={team}" not in details or not any("runtime" in line for line in details):
            raise ValueError(f"Unexpected signing team or missing hardened runtime for {target.name}")
    if profile:
        with tempfile.TemporaryDirectory() as work:
            upload = Path(work) / "ForensicPack.zip"
            subprocess.run(["/usr/bin/ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", dist, upload], check=True)
            process = subprocess.run(["/usr/bin/xcrun", "notarytool", "submit", upload, "--keychain-profile",
                                      profile, "--wait", "--output-format", "json"], capture_output=True, check=True)
            if json.loads(process.stdout)["status"] != "Accepted":
                raise ValueError("Notarization was not accepted")
        subprocess.run(["/usr/bin/xcrun", "stapler", "staple", app], check=True)
    subprocess.run(["/usr/bin/xcrun", "stapler", "validate", app], check=True)
    subprocess.run(["/usr/sbin/spctl", "--assess", "--type", "execute", app], check=True)


def windows(dist, signtool, thumbprint, timestamp=None):
    if not signtool.is_absolute() or not re.fullmatch("[0-9A-Fa-f]{40}", thumbprint):
        raise ValueError("Use an absolute SignTool path and Windows certificate thumbprint")
    if timestamp and not timestamp.startswith("https://"):
        raise ValueError("An HTTPS timestamp service is required")
    for name in ("ForensicPackPortable.exe", "ForensicPack/ForensicPack.exe",
                 "ForensicPackVerifier/ForensicPackVerifier.exe"):
        target = dist / name
        if timestamp:
            subprocess.run([signtool, "sign", "/sha1", thumbprint, "/fd", "SHA256", "/tr", timestamp,
                            "/td", "SHA256", target], check=True)
        subprocess.run([signtool, "verify", "/pa", "/all", "/tw", target], check=True)
        import os
        env = dict(os.environ, FP_TARGET=str(target), FP_THUMB=thumbprint)
        command = ("$s=Get-AuthenticodeSignature -LiteralPath $env:FP_TARGET; "
                   "if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $env:FP_THUMB "
                   "-or !$s.TimeStamperCertificate) {exit 1}")
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command], env=env, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--team")
    parser.add_argument("--submit-with-profile", help="Explicitly send the clean signed dist folder to Apple")
    parser.add_argument("--signtool", type=Path)
    parser.add_argument("--thumbprint")
    parser.add_argument("--sign-with-timestamp", help="Explicitly sign using the selected certificate and timestamp URL")
    args = parser.parse_args()
    if platform.system() == "Darwin" and args.team:
        macos(args.dist.resolve(strict=True), args.team, args.submit_with_profile)
    elif platform.system() == "Windows" and args.signtool and args.thumbprint:
        windows(args.dist.resolve(strict=True), args.signtool, args.thumbprint, args.sign_with_timestamp)
    else:
        parser.error("Select native signing tools and an independent signer identity")
