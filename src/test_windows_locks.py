import os
import pytest
from windows_locks import inspect_file_locks, is_elevated


def test_missing_file(tmp_path):
    result = inspect_file_locks(tmp_path / "missing")
    assert result["status"] in {"unsupported", "unavailable"}
    assert not result["processes"]


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_restart_manager_query(tmp_path):
    path = tmp_path / "example.bin"
    path.write_bytes(b"unchanged")
    result = inspect_file_locks(path)
    assert result["status"] in {"holders reported", "no holders reported"}, result
    assert path.read_bytes() == b"unchanged"
    assert isinstance(is_elevated(), bool)
