"""Assemble development bundles without deploying, signing or installing anything."""
import hashlib
from importlib.metadata import distribution
import platform
import shutil
import subprocess
import sys
from pathlib import Path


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
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (output / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    return archive


if __name__ == "__main__":
    print(bundle(Path(sys.argv[1]), Path(sys.argv[2])))
