"""Exercise the actual transfer helper against disposable, loopback-only FTP servers."""
import os
import shutil
import subprocess
import threading
from contextlib import contextmanager

import pytest

import transfer_profiles as profiles
from test_vault import _watch_delivery, package as package


@contextmanager
def _receiver(directory, mode, cert, key, password):
    pytest.importorskip("pyftpdlib")
    pytest.importorskip("OpenSSL")
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
    from pyftpdlib.ioloop import IOLoop
    from pyftpdlib.servers import FTPServer

    class ImplicitTLS(TLS_FTPHandler):
        # An implicit server sends its greeting only after the TLS handshake.
        def handle(self):
            self.secure_connection(self.ssl_context)

        def handle_ssl_established(self):
            super().handle()

    commands = []
    protocol = {"ftp": FTPHandler, "explicit": TLS_FTPHandler, "implicit": ImplicitTLS}[mode]

    class Receiver(protocol):
        def pre_process_command(self, line, cmd, arg):
            # Record verbs only, never the credentials or file names.
            commands.append(f"PROT {arg}" if cmd == "PROT" else cmd)
            return super().pre_process_command(line, cmd, arg)

    if mode != "ftp":
        Receiver.certfile, Receiver.keyfile = str(cert), str(key)
        Receiver.tls_control_required = Receiver.tls_data_required = True
    Receiver.authorizer = DummyAuthorizer()
    Receiver.authorizer.add_user("demo", password, str(directory), perm="elradfmwMT")
    server = FTPServer(("127.0.0.1", 0), Receiver, ioloop=IOLoop())
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            server.ioloop.loop(timeout=.05, blocking=False)

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield server.address[1], commands
    finally:
        stopped.set()
        worker.join(timeout=5)
        server.close_all()
        assert not worker.is_alive()


@pytest.mark.parametrize("mode", ["ftp", "explicit", "implicit"])
def test_ftp_loopback(mode, package, tmp_path, monkeypatch):
    if not shutil.which("rclone") or not shutil.which("openssl"):
        pytest.skip("Requires rclone and OpenSSL")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    if mode != "ftp":
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    server = tmp_path / "receiver"
    incoming = server / "incoming"
    incoming.mkdir(parents=True)
    password, credential = "synthetic-only#42!", tmp_path / "credential"
    profiles.write_ftp_password(credential, password)
    assert password not in credential.read_text()

    with _receiver(server, mode, cert, key, password) as (port, commands):
        settings = dict(host="127.0.0.1", port=port, user="demo", retries=0)
        if mode == "ftp":
            # This receiver cannot upgrade with AUTH TLS. Never send a login if that fails.
            secure = profiles.save_profile("Secure", "ftps", "incoming", credential, tls_mode="explicit", **settings)
            with pytest.raises(RuntimeError):
                profiles.probe_profile("Secure", secure["fingerprint"])
            assert "AUTH" in commands and not {"USER", "PASS"}.intersection(commands)
            managed = profiles.save_profile("Lab", "ftp", "incoming", credential, allow_plaintext=True, **settings)
        else:
            managed = profiles.save_profile("Lab", "ftps", "incoming", credential, tls_mode=mode, **settings)
            # An untrusted server must be refused before sending a username or password.
            with pytest.raises(RuntimeError):
                profiles.probe_profile("Lab", managed["fingerprint"])
            assert not {"USER", "PASS"}.intersection(commands)
            monkeypatch.setenv("SSL_CERT_FILE", str(cert))

        commands.clear()
        pin = managed["fingerprint"]
        assert "succeeded" in profiles.probe_profile("Lab", pin)
        from cli import run_cli

        def command(*args, expected=0):
            executable = os.environ.get("FP_TEST_PACKAGED_CLI")
            argv = ["transfer", *args, "--connection", "Lab"]
            if executable:
                result = subprocess.run([executable, *argv], capture_output=True, timeout=90)
                assert password.encode() not in result.stdout + result.stderr
                assert result.returncode == expected
            else:
                assert run_cli(argv) == expected

        consent = ["--allow-plaintext-ftp"] if mode == "ftp" else []
        if consent:
            count = len(commands)
            command("test", expected=1)
            assert len(commands) == count
        command("test", *consent)
        assert not list(incoming.iterdir())
        if mode != "ftp":
            assert ("AUTH" in commands) == (mode == "explicit")
            assert "PROT P" in commands and "PROT C" not in commands

        run, archive = package
        original = archive.read_bytes()
        if mode == "implicit":
            def interrupt(phase, *_):
                if phase == "Reading back":
                    raise RuntimeError("Interrupted before readback")

            with pytest.raises(RuntimeError, match="Interrupted before readback"):
                profiles.send_profile("Lab", run, expected_fingerprint=pin, progress=interrupt)
            prior, = incoming.iterdir()
            receipt = profiles.run_profile("Lab", run, operation="resume", transfer_id=prior.name,
                                           expected_fingerprint=pin)
            assert receipt["id"] == prior.name and commands.count("STOR") == 1
        else:
            receipt = profiles.send_profile("Lab", run, expected_fingerprint=pin)
        assert receipt["status"] == "verified" and receipt["verified_volumes"] == 1
        assert receipt["protocol"] == managed["backend"] and receipt["tls_mode"] == managed.get("tls_mode")
        obj = incoming / receipt["id"] / "000000"
        assert obj.read_bytes() == original
        args = dict(expected_fingerprint=pin, transfer_id=receipt["id"])
        assert profiles.run_profile("Lab", run, operation="check", **args)["status"] == "verified"
        command("check", "--run", run, "--transfer-id", receipt["id"], *consent)
        restored = tmp_path / "restored"
        profiles.run_profile("Lab", run, operation="restore", output=restored, **args)
        assert (restored / archive.name).read_bytes() == original

        # A same-size mutation must fail both the read-only check and the staged restore.
        obj.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        with pytest.raises(ValueError, match="mismatch"):
            profiles.run_profile("Lab", run, operation="check", **args)
        with pytest.raises(ValueError, match="mismatch"):
            profiles.run_profile("Lab", run, operation="restore", output=tmp_path / "bad", **args)
        assert not (tmp_path / "bad").exists() and archive.read_bytes() == original
        if mode == "explicit":
            _watch_delivery(tmp_path, managed)
