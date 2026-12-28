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
