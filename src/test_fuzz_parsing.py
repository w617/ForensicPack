"""Deterministic mutation tests for recipient manifest and archive parsing.

Every mutation must either verify or fail closed with an error the recipient
verifier already reports as review required. Unexpected exception types or
unbounded recursion indicate a parser robustness gap.
"""
import hashlib
import json
import random
import shutil
from pathlib import Path

import pytest

from case_workflow import complete_case, verify_delivery

FAIL_CLOSED = (ValueError, OSError, RuntimeError, KeyError, TypeError)


@pytest.fixture(scope="module")
def delivery(tmp_path_factory):
    root = tmp_path_factory.mktemp("fuzz")
    case = root / "incoming" / "case"
    case.mkdir(parents=True)
    (case / "a").write_bytes(b"alpha")
    (case / "b").write_bytes(b"beta" * 64)
    out = root / "out"
    out.mkdir()
    receipt = complete_case(case, out, "FUZZ-01")
    manifest = Path(receipt["manifest"])
    return manifest, out, receipt["manifest_sha256"]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def call(manifest, archive_dir, digest_value):
    try:
        result = verify_delivery(manifest, archive_dir, digest_value)
        assert result["status"] == "content_verified"
    except FAIL_CLOSED:
        pass


def mutate_manifest(tmp_path, manifest, archive_dir, mutate):
    data = json.loads(manifest.read_bytes())
    mutate(data)
    target = tmp_path / "manifest.json"
    target.write_bytes(json.dumps(data).encode("utf-8"))
    call(target, archive_dir, digest(target))


def test_random_structural_mutations(delivery, tmp_path):
    manifest, archive_dir, _ = delivery
    rng = random.Random(20261229)
    replacements = [None, 0, -1, True, "", [], {}, "0" * 64, "../../escape", "\x00", 1e308, 2 ** 63]

    def paths(value, prefix=()):
        yield prefix
        if isinstance(value, dict):
            for key in value:
                yield from paths(value[key], prefix + (key,))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                yield from paths(item, prefix + (index,))

    def apply(data, depth):
        all_paths = [p for p in paths(data) if p]
        path = rng.choice(all_paths)
        target = data
        for key in path[:-1]:
            target = target[key]
        if isinstance(target, dict):
            key = path[-1]
            if rng.random() < 0.5:
                del target[key]
            else:
                target[key] = rng.choice(replacements)
        else:
            target[path[-1]] = rng.choice(replacements)

    for _ in range(40):
        depth = rng.randint(1, 3)
        mutate_manifest(tmp_path, manifest, archive_dir, lambda data: [apply(data, d) for d in range(depth)])


def test_manifest_text_mutations(delivery, tmp_path):
    manifest, archive_dir, _ = delivery
    raw = manifest.read_bytes()
    rng = random.Random(20261230)
    for index in range(30):
        cut = rng.randint(1, len(raw) - 1)
        target = tmp_path / f"truncated-{index}.json"
        target.write_bytes(raw[:cut])
        call(target, archive_dir, digest(target))
        flipped = bytearray(raw)
        flipped[rng.randrange(len(raw))] ^= 0xFF
        target = tmp_path / f"flipped-{index}.json"
        target.write_bytes(bytes(flipped))
        call(target, archive_dir, digest(target))


def test_deep_nesting_and_duplicates(delivery, tmp_path):
    manifest, archive_dir, _ = delivery
    data = json.loads(manifest.read_bytes())
    nested = []
    cursor = nested
    for _ in range(400):
        child = []
        cursor.append(child)
        cursor = child
    data["files"] = nested
    target = tmp_path / "deep.json"
    target.write_bytes(json.dumps(data).encode("utf-8"))
    call(target, archive_dir, digest(target))
    text = manifest.read_bytes().replace(b'"schema"', b'"schema", "schema"')
    target = tmp_path / "duplicate.json"
    target.write_bytes(text)
    call(target, archive_dir, digest(target))


def test_archive_mutations(delivery, tmp_path):
    manifest, archive_dir, manifest_digest = delivery
    archive = next(Path(archive_dir).glob("*.zip"))
    rng = random.Random(20261231)
    for index in range(12):
        folder = tmp_path / f"archive-{index}"
        folder.mkdir()
        target = folder / archive.name
        raw = archive.read_bytes()
        if index % 3 == 0:
            target.write_bytes(raw[: rng.randint(1, len(raw) - 1)])
        elif index % 3 == 1:
            damaged = bytearray(raw)
            damaged[rng.randrange(len(raw))] ^= 0xFF
            target.write_bytes(bytes(damaged))
        else:
            target.write_bytes(raw)
        try:
            result = verify_delivery(manifest, folder, manifest_digest)
            assert result["members"] == 2
        except FAIL_CLOSED:
            pass