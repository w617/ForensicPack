"""Generate an opt-in per-user scheduler definition. Never install or start a job."""
import argparse
import platform
import plistlib
from pathlib import Path
from xml.sax.saxutils import escape


def definition(system, executable):
    path = str(executable)
    if any(c in path for c in '\r\n"'):
        raise ValueError("Invalid executable path")
    if system == "Darwin":
        return plistlib.dumps({"Label": "org.forensicpack.scheduler", "RunAtLoad": True,
                               "ProgramArguments": [path, "schedule", "tick"], "StartInterval": 60,
                               "ProcessType": "Background"}).decode()
    if system == "Windows":
        return f"""<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><LogonTrigger><Repetition><Interval>PT1M</Interval></Repetition></LogonTrigger></Triggers>
<Principals><Principal id="Operator"><LogonType>InteractiveToken</LogonType>
<RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
<ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
<Actions Context="Operator"><Exec><Command>{escape(path)}</Command>
<Arguments>schedule tick</Arguments></Exec></Actions></Task>
"""
    if system != "Linux":
        raise ValueError("Unknown operating system")
    path = path.replace("%", "%%").replace("$", "$$").replace("\\", "\\\\")
    return f"""[Unit]
Description=ForensicPack per-user scheduled jobs
After=network.target

[Service]
Type=simple
ExecStart="{path}" schedule serve
UMask=0077
NoNewPrivileges=yes
Restart=on-failure
RestartSec=60
StandardOutput=null

[Install]
WantedBy=default.target
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="Absolute native ForensicPack executable")
    parser.add_argument("output", type=Path, help="New .service, .plist or .xml definition")
    args = parser.parse_args()
    if not args.executable.is_absolute() or not args.executable.is_file():
        parser.error("Use an existing absolute executable path")
    text = definition(platform.system(), args.executable)
    with args.output.open("x", encoding="utf-8") as out:
        out.write(text)
