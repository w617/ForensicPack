"""Build-only rclone staging. No binary download or key discovery at app startup.

Use --offline DIRECTORY with the original SHA256SUMS and release ZIP for an
offline build. Both modes verify the same upstream clear-signed manifest.
"""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from urllib.error import URLError
from urllib.request import Request, urlopen
from zipfile import ZipFile

# https://rclone.org/release_signing/ and rclone/rclone@v1.76.1 docs/content/KEYS
# signing-key.asc contains only the documented public signing key (minimal export).
VERSION = "v1.76.1"
SIGNER = "FBF737ECE9F8AB18604BD2AC93935E02FF3B54FA"
RESOURCES = Path(__file__).resolve().with_name("rclone")
STAGE = RESOURCES.parents[1] / "build" / "rclone-tools"


def target(system, machine):
    os_name = {"Windows": "windows", "Darwin": "osx", "Linux": "linux"}.get(system)
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    if not os_name or not arch:
        raise ValueError(f"No pinned rclone build for {system} {machine}")
    return f"rclone-{VERSION}-{os_name}-{arch}.zip", "rclone.exe" if system == "Windows" else "rclone"


def fetch(filename, offline, limit):
    if offline:
        stream = (offline / filename).open("rb")
    else:
        # Both distribution sites must pass identical offline authentication.
        origins = (f"https://github.com/rclone/rclone/releases/download/{VERSION}",
                   f"https://downloads.rclone.org/{VERSION}")
        for origin in origins:
            try:
                request = Request(f"{origin}/{filename}", headers={"User-Agent": "ForensicPack-build"})
                stream = urlopen(request, timeout=120)  # nosec B310 -- fixed HTTPS origins and build constants
                break
            except (URLError, TimeoutError):
                if origin == origins[-1]:
                    raise
    with stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Unexpected rclone release file size")
    return data


def verify_manifest(signed, directory):
    """Parse only GnuPG's authenticated output. Never trust unsigned text around it."""
    if not signed.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
        raise ValueError("Expected the clear-signed rclone SHA256SUMS")
    gpg = shutil.which("gpg") or shutil.which("gpg2")
    if not gpg and os.name == "nt":
        git_gpg = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/usr/bin/gpg.exe"
        if git_gpg.is_file():
            gpg = str(git_gpg)
    if not gpg:
        raise RuntimeError("GnuPG is required on the build host to verify the rclone release")
    (directory / "SHA256SUMS").write_bytes(signed)
    shutil.copyfile(RESOURCES / "signing-key.asc", directory / "signing-key.asc")

    def run(*args):
        return subprocess.run([gpg, "--no-options", "--homedir", ".", "--batch", "--no-tty",
                               "--no-auto-key-retrieve", *args], cwd=directory,
                              stdout=subprocess.PIPE, check=True, timeout=30).stdout

    # Use a private, read-only keyring without importing into a user keychain.
    run("--output", "key.gpg", "--dearmor", "signing-key.asc")
    status = run("--no-default-keyring", "--keyring", "./key.gpg", "--status-fd", "1",
                 "--output", "verified.txt", "--decrypt", "SHA256SUMS")
    signers = [line.split()[2] for line in status.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG ")]
    if signers != [SIGNER.encode("ascii")]:
        raise ValueError("Unexpected rclone release signer")
    return (directory / "verified.txt").read_text(encoding="ascii")


def checksum(manifest, filename):
    matches = re.findall(r"^([a-fA-F0-9]{64}) +\*?" + re.escape(filename) + r"$", manifest, flags=re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous rclone archive checksum")
    return matches[0].lower()


def extract(data, expected, filename, executable, directory):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("rclone archive SHA-256 mismatch")
    archive = directory / filename
    archive.write_bytes(data)
    binary = directory / executable
    with ZipFile(archive) as source:
        entry = f"{archive.stem}/{executable}"
        if source.namelist().count(entry) != 1 or not 0 < source.getinfo(entry).file_size <= 180 * 1024**2:
            raise ValueError("Unexpected rclone archive layout")
        # Extract this one member to a fixed filename, without using any archive paths.
        with source.open(entry) as member, binary.open("xb") as out:
            shutil.copyfileobj(member, out)
    binary.chmod(0o755)  # nosec B103 -- public executable without configuration
    return binary


def check_version(binary):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
    result = subprocess.run([str(binary), "version"], env=env, stdin=subprocess.DEVNULL,
                            check=True, capture_output=True, timeout=30)
    if result.stdout.splitlines()[:1] != [f"rclone {VERSION}".encode("ascii")]:
        raise ValueError("Unexpected rclone version")


def check_tools(directory):
    _, executable = target(platform.system(), platform.machine())
    binary = directory / executable
    if binary.read_bytes() != (STAGE / executable).read_bytes():
        raise ValueError("Packaged executable differs from verified release")
    if (directory / "rclone-LICENSE.txt").read_bytes() != (RESOURCES / "COPYING.txt").read_bytes():
        raise ValueError("Packaged rclone license mismatch")
    check_version(binary.resolve())


def stage(offline=None):
    filename, executable = target(platform.system(), platform.machine())
    with tempfile.TemporaryDirectory(prefix="fp-rclone-") as tmp:
        work = Path(tmp)
        manifest = verify_manifest(fetch("SHA256SUMS", offline, 128 * 1024), work)
        expected = checksum(manifest, filename)
        data = fetch(filename, offline, 90 * 1024**2)
        binary = extract(data, expected, filename, executable, work)
        check_version(binary)
        STAGE.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, STAGE / executable)
        shutil.copyfile(RESOURCES / "COPYING.txt", STAGE / "rclone-LICENSE.txt")
        print(f"Verified {filename} signed by {SIGNER}, SHA-256 {expected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", type=Path, default=os.getenv("FORENSICPACK_RCLONE_RELEASE_DIR") or None)
    parser.add_argument("--check-tools", type=Path, help="Verify the Windows folder build against the staged release")
    args = parser.parse_args()
    if args.check_tools:
        check_tools(args.check_tools)
    else:
        stage(args.offline)
