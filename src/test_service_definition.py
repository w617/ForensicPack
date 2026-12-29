import plistlib

from defusedxml import ElementTree

from scripts.schedule_service import definition


def test_service_definitions():
    path = "/private/Lab & intake/ForensicPack"
    mac = plistlib.loads(definition("Darwin", path).encode())
    assert mac["ProgramArguments"] == [path, "schedule", "tick"]
    win = ElementTree.fromstring(definition("Windows", path))
    assert win.find(".//{*}Command").text == path
    assert win.find(".//{*}RunLevel").text == "LeastPrivilege"
    assert 'ExecStart="/a %% $$" schedule serve' in definition("Linux", "/a % $")


def test_registration_plans(tmp_path, monkeypatch):
    import sys
    import pytest
    import scheduler_service as service
    for system, runner in (("Windows", "schtasks.exe"), ("Darwin", "launchctl"), ("Linux", "systemctl")):
        path, text, status, commands = service.service_plan(system, "/app/ForensicPack", tmp_path, 502)
        assert tmp_path in path.parents and "/app/ForensicPack" in text
        assert status[0].endswith(runner) and all(cmd[0] == status[0] for cmd in commands)
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    with pytest.raises(ValueError):
        service.control("register", apply=True)
    monkeypatch.setattr(service.platform, "system", lambda: "Linux")
    monkeypatch.setattr(service.os, "getuid", lambda: 502, raising=False)
    monkeypatch.setattr(service.Path, "home", lambda: tmp_path)
    monkeypatch.delenv("FORENSICPACK_APPDATA", raising=False)
    binary = tmp_path / "ForensicPack"
    binary.write_bytes(b"test")
    monkeypatch.setattr(sys, "executable", str(binary))
    monkeypatch.setattr(sys, "frozen", True)
    actions = []

    def call(cmd, **kw):
        actions.append(cmd)
        return service.subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(service.subprocess, "run", call)
    with pytest.raises(ValueError):
        service.control("register")
    assert not actions
    assert service.control("register", apply=True)["status"] == "registered"
    assert len(actions) == 2
    with pytest.raises(FileExistsError):
        service.control("register", apply=True)


def test_service_cli(capsys):
    import json
    from cli import run_cli
    assert run_cli(["scheduler-service", "plan"]) == 0
    assert json.loads(capsys.readouterr().out)["packaged"] is False
    assert run_cli(["scheduler-service", "register"]) == 1


def test_native_qualification_gates(tmp_path, monkeypatch):
    import pytest
    from scripts import qualify_native as gate
    commands = []

    def run(args, **kw):
        commands.append(list(map(str, args)))
        return gate.subprocess.CompletedProcess(args, 0, b'{"status":"Accepted"}',
                                               "TeamIdentifier=ABCDEFGHIJ\nflags=0x10000(runtime)")

    monkeypatch.setattr(gate.subprocess, "run", run)
    with pytest.raises(ValueError):
        gate.macos(tmp_path, "0123456789", "test")
    assert not any("submit" in args for args in commands)
    gate.macos(tmp_path, "ABCDEFGHIJ")
    assert not any("submit" in args for args in commands)
    gate.macos(tmp_path, "ABCDEFGHIJ", "test")
    assert sum("submit" in args for args in commands) == 1
    assert any("staple" in args for args in commands)
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    gate.windows(tmp_path, tmp_path / "signtool", "a" * 40)
    assert sum("verify" in args for args in commands) == 3
    assert not any("sign" in args for args in commands)
