"""Create PyInstaller Windows version resources from the packaged application version."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAUNCHERS = {
    "ForensicPack": "ForensicPack",
    "ForensicPackPortable": "ForensicPack Portable",
    "ForensicPackVerifier": "ForensicPack Recipient Verifier",
}


def generate(source, output):
    version = source.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", version):
        raise ValueError("Expected a numeric major.minor.patch release version")
    parts = (*map(int, version.split(".")), 0)
    if max(parts) > 65535:
        raise ValueError("Windows version components must fit an unsigned 16-bit field")
    output.mkdir(parents=True, exist_ok=True)
    for name, title in LAUNCHERS.items():
        resource = f"""VSVersionInfo(
    ffi=FixedFileInfo(filevers={parts!r}, prodvers={parts!r},
                      mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
    kids=[StringFileInfo([StringTable('040904B0', [
        StringStruct('FileDescription', '{title}'),
        StringStruct('FileVersion', '{version}'),
        StringStruct('InternalName', '{name}'),
        StringStruct('OriginalFilename', '{name}.exe'),
        StringStruct('ProductName', 'ForensicPack'),
        StringStruct('ProductVersion', '{version}')
    ])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])])
"""
        (output / f"{name}.version").write_text(resource, encoding="utf-8")


if __name__ == "__main__":
    generate(ROOT / "release_version.txt", ROOT / "build")
