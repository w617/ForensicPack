import hashlib
import zipfile
from pathlib import Path

import pytest

import engine
from core_v2 import validate_config
from safety import preflight_session
from test_hardening_core import callbacks, config_for
from utils import SMART_ZIP_LABEL


def test_smart_zip_round_trip(tmp_path):
    source = tmp_path / "source"
    case = source / "case"
    case.mkdir(parents=True)
    inputs = {"image.E01": b"container" * 4096, "notes.txt": b"notes" * 4096}
    for name, data in inputs.items():
        (case / name).write_bytes(data)
    output = tmp_path / "output"
    result = engine.run_session(config_for(source, output, compress_level_label=SMART_ZIP_LABEL), callbacks())[0]
    assert result.status == "success"
    assert result.content_verify == "PASS"
    assert case.exists()
    with zipfile.ZipFile(Path(result.archive_path)) as archive:
        for name, expected in inputs.items():
            member = "case/" + name
            assert hashlib.sha256(archive.read(member)).digest() == hashlib.sha256(expected).digest()
        assert archive.getinfo("case/image.E01").compress_type == zipfile.ZIP_STORED
        assert archive.getinfo("case/notes.txt").compress_type == zipfile.ZIP_DEFLATED


def test_smart_zip_rejects_non_zip(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    config = config_for(source, tmp_path / "output", archive_fmt="7z", compress_level_label=SMART_ZIP_LABEL)
    with pytest.raises(ValueError, match="only supported for ZIP"):
        validate_config(config)


def test_preflight_logs_space_estimate(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    item = source / "image.bin"
    item.write_bytes(b"data" * 256)
    output = tmp_path / "output"
    output.mkdir()
    config = config_for(source, output, preflight_space_check=True)
    messages = []
    preflight_session([item], config, log_cb=lambda text, _color: messages.append(text))
    assert any("Source estimate: 1,024 bytes" in message and "Estimated headroom:" in message for message in messages)
