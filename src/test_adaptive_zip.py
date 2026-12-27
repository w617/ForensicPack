import json
import random
import zipfile
from pathlib import Path

import pytest

from adaptive_zip import profile, sample, WINDOW
from cli import run_cli
from engine import run_session
from test_hardening_core import callbacks, config_for
from utils import ADAPTIVE_ZIP_LABEL, SMART_ZIP_LABEL


@pytest.mark.parametrize("signature,label", [(b"SQLite format 3\x00", "SQLite"), (b"PK\x03\x04", "ZIP"),
                                             (b"\xff\xd8\xff", "JPEG"), (b"1234ftyp", "ISO media")])
def test_recognition(tmp_path, signature, label):
    p = tmp_path / "unlabeled"
    p.write_bytes(signature)
    assert sample(p, len(signature))[1] == label


def test_adaptive_roundtrip(tmp_path):
    source = tmp_path / "input"
    case = source / "case"
    case.mkdir(parents=True)
    files = {"text.jpg": b"case data\n" * 200000, "noise.log": random.Random(21).randbytes(2000000), "empty": b""}
    for name, data in files.items():
        (case / name).write_bytes(data)
    preview = profile(case)
    assert preview["methods"] == {"deflate": 1, "store": 2}
    assert preview["sampled_bytes"] == WINDOW * 6
    assert preview["source_bytes"] == 4000000
    sizes = []
    for label in [SMART_ZIP_LABEL, ADAPTIVE_ZIP_LABEL]:
        result, = run_session(config_for(source, tmp_path / label, compress_level_label=label,
                                         embed_manifest_in_archive=False), callbacks())
        assert result.content_verify == "PASS"
        assert json.loads(Path(result.external_manifest_json).read_bytes())["compression_setting"] == label
        sizes.append(result.archive_size)
        with zipfile.ZipFile(result.archive_path) as archive:
            for name, data in files.items():
                assert archive.read("case/" + name) == data
            if label == ADAPTIVE_ZIP_LABEL:
                assert archive.getinfo("case/noise.log").compress_type == zipfile.ZIP_STORED
                assert archive.getinfo("case/text.jpg").compress_type == zipfile.ZIP_DEFLATED
    print("Synthetic archive bytes:", sizes)
    assert sizes[1] < sizes[0]


def test_profile_private(tmp_path, capsys):
    p = tmp_path / "sensitive-name"
    p.write_bytes(b"private-data" * 200)
    assert run_cli(["profile-zip", "--source", str(p)]) == 0
    output = capsys.readouterr().out
    assert "private-data" not in output and p.name not in output
    assert list(tmp_path.iterdir()) == [p]
    with pytest.raises(ValueError):
        sample(p, 1)


def test_reject_nonzip(tmp_path):
    from core_v2 import validate_config
    with pytest.raises(ValueError, match="only supported for ZIP"):
        validate_config(config_for(tmp_path, tmp_path, archive_fmt="7z", compress_level_label=ADAPTIVE_ZIP_LABEL))
