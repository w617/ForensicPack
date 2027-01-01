"""A test session can clean up only its own generated, reverified synthetic object."""
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import remote_storage
import transfer_profiles as profiles


ID = "a" * 32
OTHER = "b" * 32
FOLDER = "Lab:root/verified/forensicpack-test-" + ID
OBJECT = FOLDER + "/probe.bin"
HEADER = b"ForensicPack synthetic destination check\n" + ID.encode() + b"\n"
PAYLOAD = HEADER.ljust(16384, b"x")


@pytest.fixture
def probe(tmp_path, monkeypatch, request):
    backend = getattr(request, "param", "sftp")
    credential = tmp_path / "credentials"
    credential.write_text("[default]\naws_access_key_id=demo\naws_secret_access_key=secret_value\n")
    known = tmp_path / "known"
    known.write_text("sample host key")
    options = dict(region="us-east-1") if backend == "s3" else dict(host="example.test", user="demo",
                                                                    known_hosts=known)
    settings = profiles.save_profile("Lab", backend, "root/verified", credential, **options)
    source, output = tmp_path / "probe.bin", tmp_path / "restored.bin"
    source.write_bytes(PAYLOAD)
    state = SimpleNamespace(calls=[], occupied=False, data=None, error=None, source=source, output=output,
                            credential=credential, undeleted=False)

    def run(args, **kwargs):
        name = args[1]
        state.calls.append(args)
        assert kwargs["timeout"] <= 45 and kwargs["stderr"] == subprocess.DEVNULL
        assert "secret_value" not in str(args)
        assert "--config" in args and "--ask-password=false" in args
        if state.error == name:
            return SimpleNamespace(returncode=9, stdout=b"untrusted response")
        result = b""
        if name == "lsf":
            assert args[2] == "Lab:root/verified" and "/forensicpack-test-" + ID + "/" in args
            result = b"test path found\n" if state.occupied else b""
        elif name == "copyto":
            assert set(("--error-on-no-transfer", "--ignore-existing", "--immutable")).issubset(args)
            assert args[3] == OBJECT and Path(args[2]) != source
            state.data = Path(args[2]).read_bytes()
            assert state.data == PAYLOAD
            state.occupied = True
        elif name == "cat":
            assert args[2] == FOLDER and args[args.index("--count")+1] == "16385"
            assert args[args.index("--include")+1] == "/probe.bin"
            result = state.data[:16385]
        elif name == "deletefile":
            assert args[2] == OBJECT
            if not state.undeleted:
                state.data = None
                state.occupied = backend != "s3"
        elif name == "rmdir":
            assert backend != "s3" and args[2] == FOLDER and state.data is None
            state.occupied = False
        else:
            pytest.fail(f"Unexpected command {name}")
        return SimpleNamespace(returncode=0, stdout=result)

    monkeypatch.setattr(remote_storage, "rclone_executable", lambda: "rclone")
    monkeypatch.setattr(remote_storage.subprocess, "run", run)
    with profiles._connection("Lab", settings["fingerprint"], None) as (_, path, client):
        state.client = client
        state.config = path
        yield state


@pytest.mark.parametrize("probe", ["sftp", "s3"], indirect=True)
def test_scoped_cleanup_requires_verified_readback(probe):
    client = probe.client
    assert not probe.calls
    client.test_upload(ID, probe.source)
    with pytest.raises(ValueError):
        client.test_cleanup(ID)
    client.test_download(ID, probe.output)
    assert probe.output.read_bytes() == PAYLOAD
    with pytest.raises(ValueError):
        client.test_cleanup(OTHER)
    client.test_cleanup(ID)
    assert not probe.occupied
    assert [args[1] for args in probe.calls] == [
        "lsf", "copyto", "cat", "cat", "deletefile", *(["rmdir"] if client.protocol == "sftp" else []), "lsf"]
    with pytest.raises(ValueError):
        client.test_cleanup(ID)
    with pytest.raises(ValueError):
        client.test_upload(ID, probe.source)


def test_unmanaged_connection_cannot_remove_objects(probe):
    raw = remote_storage.client(probe.config, "Lab:root/verified")
    assert not any(hasattr(raw, key) for key in ("test_cleanup", "test_upload", "test_download"))


def test_reject_unrelated_files_and_paths(probe):
    client = probe.client
    for name, payload in (("../foo", PAYLOAD), (ID, PAYLOAD[:-1]), (ID, PAYLOAD + b"!"),
                          (OTHER, PAYLOAD), (ID, b"z" * 16384)):
        probe.source.write_bytes(payload)
        with pytest.raises(ValueError):
            client.test_upload(name, probe.source)
    with pytest.raises(ValueError):
        client.test_cleanup(ID)
    assert not probe.calls


def test_refuse_preexisting_remote_and_local_targets(probe):
    probe.occupied = True
    with pytest.raises(FileExistsError):
        probe.client.test_upload(ID, probe.source)
    with pytest.raises(ValueError):
        probe.client.test_cleanup(ID)
    assert [args[1] for args in probe.calls] == ["lsf"]


def test_restore_requires_exclusive_private_path(probe):
    client = probe.client
    client.test_upload(ID, probe.source)
    with pytest.raises(ValueError):
        client.test_download(ID, probe.source)
    probe.output.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        client.test_download(ID, probe.output)
    assert probe.output.read_bytes() == b"existing"
    with pytest.raises(ValueError):
        client.test_cleanup(ID)


@pytest.mark.parametrize("failure", ["copyto", "cat", "credentials", "changed", "oversize"])
def test_failed_or_ambiguous_test_never_deletes(probe, failure):
    client = probe.client
    probe.error = failure
    with pytest.raises((RuntimeError, ValueError)):
        client.test_upload(ID, probe.source)
        if failure == "oversize":
            probe.data += b"suffix"
        client.test_download(ID, probe.output)
        if failure == "changed":
            probe.data = b"z" * 16384
        elif failure == "credentials":
            probe.credential.write_bytes(b"different")
        client.test_cleanup(ID)
    with pytest.raises(ValueError):
        client.test_cleanup(ID)
    assert all(call[1] not in ("deletefile", "rmdir") for call in probe.calls)


@pytest.mark.parametrize("failure", ["deletefile", "rmdir", "lsf", "undeleted"])
def test_unconfirmed_cleanup_is_an_error(probe, failure):
    client = probe.client
    client.test_upload(ID, probe.source)
    client.test_download(ID, probe.output)
    probe.error = failure
    probe.undeleted = failure == "undeleted"
    if probe.undeleted:
        probe.error = "rmdir"  # A nonempty folder refuses removal.
    with pytest.raises(RuntimeError, match="failed"):
        client.test_cleanup(ID)
    assert sum(call[1] == "deletefile" for call in probe.calls) == 1
    with pytest.raises(ValueError):
        client.test_cleanup(ID)


@pytest.mark.parametrize("probe", ["s3"], indirect=True)
def test_cleanup_requires_confirmed_absence(probe):
    client = probe.client
    client.test_upload(ID, probe.source)
    client.test_download(ID, probe.output)
    probe.undeleted = True
    with pytest.raises(RuntimeError, match="still present"):
        client.test_cleanup(ID)
    assert probe.data == PAYLOAD
