"""Release metadata must agree across the UI, legacy imports and Windows binaries."""
import ast
import runpy
from pathlib import Path

import pytest

import app_metadata
from scripts.windows_version import LAUNCHERS, generate
from version import APP_VERSION


ROOT = Path(__file__).resolve().parent


def test_release_metadata(tmp_path):
    source = ROOT / "release_version.txt"
    version = source.read_text(encoding="utf-8").strip()
    assert version == app_metadata.APP_VERSION == app_metadata._DEFAULT_VERSION == APP_VERSION
    assert runpy.run_path(str(ROOT / "version.py"))["APP_VERSION"] == version
    generate(source, tmp_path)
    for launcher in LAUNCHERS:
        resource = (tmp_path / f"{launcher}.version").read_text(encoding="utf-8")
        ast.parse(resource, mode="eval")
        assert f"StringStruct('ProductVersion', '{version}')" in resource
        assert f"StringStruct('FileVersion', '{version}')" in resource
        assert f"'{launcher}.exe'" in resource
        assert resource.count(str((*map(int, version.split(".")), 0))) == 2


@pytest.mark.parametrize("invalid", ["", "v2.5.0", "2.5", "2.5.0-dev", "1.65536.0", "2.5.1\n2.5.2"])
def test_invalid_windows_version_does_not_write_files(tmp_path, invalid):
    source = tmp_path / "release_version.txt"
    source.write_text(invalid, encoding="utf-8")
    with pytest.raises(ValueError):
        generate(source, tmp_path / "build")
    assert not (tmp_path / "build").exists()


def test_desktop_license_matches_repository():
    from gui_assets import resolve_gui_asset_path

    assert resolve_gui_asset_path("LICENSE.txt").read_bytes() == (ROOT.parent / "LICENSE.txt").read_bytes()
