"""Assemble development bundles without deploying, signing or installing anything."""
import hashlib
from importlib.metadata import distribution
import os
import platform
import re
import tempfile
import shutil
import subprocess
import sys
from pathlib import Path


def write_checksum(archive):
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    archive.with_name(archive.name + ".sha256").write_bytes(f"{digest}  {archive.name}\n".encode("ascii"))


def debian(dist, output):
    """Build without elevated privileges, then exercise the extracted package."""
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    version = (Path(__file__).resolve().parents[1] / "release_version.txt").read_text().strip()
    revision = os.getenv("GITHUB_RUN_NUMBER", "0") + "." + os.getenv("GITHUB_RUN_ATTEMPT", "1")
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+)*", version) or not re.fullmatch(r"[0-9]+[.][0-9]+", revision):
        raise ValueError("Invalid package version")
    version += "+dev" + revision
    package = output / f"ForensicPack-{version.replace('+', '-')}-{arch}.deb"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "package"
        metadata = root / "DEBIAN"
        metadata.mkdir(parents=True)
        (metadata / "control").write_text(f"""Package: forensicpack-dev
Version: {version}
Section: utils
Priority: optional
Architecture: {arch}
Maintainer: ForensicPack Development
Depends: libc6, libx11-6, libxext6, libxrender1, libxft2, libfontconfig1
Description: ForensicPack development desktop and offline recipient verifier
""", encoding="utf-8")
        shutil.copytree(dist, root / "opt/forensicpack", symlinks=True)
        links = root / "usr/bin"
        links.mkdir(parents=True)
        for name, executable in (("forensicpack", "ForensicPack"), ("forensicpack-verify", "ForensicPackVerifier")):
            (links / name).symlink_to(f"../../opt/forensicpack/{executable}/{executable}")
        desktop = root / "usr/share/applications"
        desktop.mkdir(parents=True)
        (desktop / "forensicpack.desktop").write_text("""[Desktop Entry]
Type=Application
Name=ForensicPack (development)
Exec=/usr/bin/forensicpack
Icon=/opt/forensicpack/forensicpack.png
Terminal=false
Categories=Utility;
""", encoding="ascii")
        shutil.copyfile(Path(__file__).resolve().parents[1] / "assets/forensicpack_icon.png",
                        root / "opt/forensicpack/forensicpack.png")
        staged = root.parent / package.name
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", "-Zgzip", "-z3", root, staged], check=True)
        extracted = root.parent / "readback"
        subprocess.run(["dpkg-deb", "--extract", staged, extracted], check=True)
        for cmd in ("forensicpack", "forensicpack-verify"):
            subprocess.run([extracted / "usr/bin" / cmd, "--help"], check=True, timeout=60,
                           stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, Path(__file__).with_name("check_native.py"), extracted / "opt/forensicpack"],
                       check=True, timeout=600)
        shutil.copyfile(staged, package)
    write_checksum(package)
    return package


def bundle(dist, output):
    dist = dist.resolve()
    output.mkdir(parents=True, exist_ok=True)
    system = platform.system()
    name = f"ForensicPack-dev-{system}-{platform.machine()}"
    verifier = dist / "ForensicPackVerifier" / ("ForensicPackVerifier.exe" if system == "Windows"
                                                else "ForensicPackVerifier")
    subprocess.run([str(verifier), "--help"], check=True, timeout=90)
    shutil.copyfile(Path(__file__).resolve().parents[2] / "LICENSE.txt", dist / "LICENSE.txt")
    shutil.copyfile(Path(__file__).with_name("schedule_service.py"), dist / "schedule_service.py")
    token = distribution("python-pkcs11")
    license_file, = [f for f in token.files if f.name == "LICENSE" and ".dist-info" in str(f)]
    shutil.copyfile(token.locate_file(license_file), dist / "python-pkcs11-LICENSE.txt")
    if system == "Darwin":
        desktop = dist / "ForensicPack.app" / "Contents" / "MacOS" / "ForensicPack"
        if not desktop.is_file():
            raise RuntimeError("Missing macOS app")
        archive = output / (name + ".zip")
        subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(dist), str(archive)],
                       check=True)
    else:
        if system == "Windows":
            if not (dist / "ForensicPackPortable.exe").is_file():
                raise RuntimeError("Missing single-file Windows build")
            kind = "zip"
        else:
            subprocess.run([str(dist / "ForensicPack" / "ForensicPack"), "--help"], check=True, timeout=90)
            kind = "gztar"
        archive = Path(shutil.make_archive(str(output / name), kind, dist.parent, dist.name))
    write_checksum(archive)
    if system == "Linux" and shutil.which("dpkg-deb"):
        print(debian(dist, output))
    return archive


if __name__ == "__main__":
    print(bundle(Path(sys.argv[1]), Path(sys.argv[2])))
