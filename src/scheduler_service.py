"""Explicit per-user registration of the current packaged ForensicPack scheduler."""
import os
import platform
import subprocess
import sys
from pathlib import Path

from scripts.schedule_service import definition
from transfer import _identity


def service_plan(system, executable, home, uid=0):
    if system == "Linux":
        path = home / ".config/systemd/user/forensicpack.service"
        manager = ["/usr/bin/systemctl", "--user"]
        status = manager + ["is-active", path.name]
        activate = [manager + ["daemon-reload"], manager + ["enable", "--now", path.name]]
    elif system == "Darwin":
        name = "org.forensicpack.scheduler"
        path = home / "Library/LaunchAgents" / (name + ".plist")
        domain = f"gui/{uid}"
        status = ["/bin/launchctl", "print", domain + "/" + name]
        activate = [["/bin/launchctl", "bootstrap", domain, str(path)]]
    elif system == "Windows":
        path = home / "AppData/Local/ForensicPack/ForensicPackScheduler.xml"
        manager = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/schtasks.exe")
        name = "ForensicPackScheduler"
        status = [manager, "/Query", "/TN", name]
        activate = [[manager, "/Create", "/TN", name, "/XML", str(path)]]
    else:
        raise ValueError("Unsupported operating system")
    return path, definition(system, executable), status, activate


def control(action, *, apply=False):
    system = platform.system()
    uid = getattr(os, "getuid", lambda: 0)()
    executable = Path(sys.executable)
    path, content, status, commands = service_plan(system, executable, Path.home(), uid)
    packaged = bool(getattr(sys, "frozen", False))
    if action == "plan":
        return {"packaged": packaged, "path": str(path), "definition": content if packaged else None,
                "registration": commands, "notice": "Use a stable per-user native installation. Existing files are never replaced."}
    if action == "status":
        result = subprocess.run(status, capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
        return {"exit": result.returncode, "status": "review" if result.returncode else "registered",
                "detail": (result.stdout or result.stderr)[:4096].decode(errors="replace")}
    if not packaged or not apply or action != "register":
        raise ValueError("Registration requires an explicit --apply from the installed native application")
    if system == "Windows":
        import ctypes
        if ctypes.WinDLL("shell32").IsUserAnAdmin() or executable.name.lower() != "forensicpackportable.exe":
            raise ValueError("Use the standard-user portable Windows application")
    elif uid == 0:
        raise ValueError("Run as the intended non-root operator")
    if os.getenv("FORENSICPACK_APPDATA"):
        raise ValueError("Automatic registration requires default application data. Custom paths need manual setup.")
    _identity(executable)
    for parent in reversed(path.parents):
        if parent.is_symlink() or parent.exists():
            _identity(parent)
        else:
            parent.mkdir(mode=0o700)
    # Avoid an interactive task replacement prompt and refuse any unreviewed definition.
    if system == "Windows" and subprocess.run(status, stdin=subprocess.DEVNULL, capture_output=True,
                                               timeout=15).returncode == 0:
        raise ValueError("Task already registered")
    with path.open("x", encoding="utf-8", newline="") as stream:
        stream.write(content)
    for command in commands:
        if path.read_text(encoding="utf-8") != content:
            raise ValueError("Scheduler definition changed")
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError(f"Registration failed ({result.returncode}). Review the retained definition at {path}")
    return {"status": "registered", "definition": str(path), "scope": "current user"}
