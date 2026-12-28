from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_forensicpack_appdata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORENSICPACK_APPDATA", str(tmp_path / "ForensicPackAppData"))
