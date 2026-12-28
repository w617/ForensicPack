"""Run external par2cmdline on private copies with fixed, generated names."""
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from transfer import _identity, publish_new
from vault import parts, digest, copy


def parity(run, directory, output=None, pin=None, damaged=None):
    row, volumes = parts(run)
    executable = shutil.which("par2")
    if not executable:
        raise RuntimeError("Install par2cmdline on the trusted application PATH")
    executable = str(Path(executable).resolve())
    destination = output or directory
    _identity(destination.parent)
    source = damaged or Path(row["archive_path"]).parent
    _identity(source)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        work = Path(tmp)
        stage = work / "result"
        stage.mkdir()
        names = []
        for i, (name, sha) in enumerate(volumes):
            alias = f"volume{i:06d}"
            names.append(alias)
            path = source / name
            if output and not path.exists():
                continue
            copy(path, work / alias, None if output else sha)

        def invoke(*args):
            subprocess.run([executable, *args], cwd=work, check=True,
                           stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

        if output:
            _identity(directory)
            index = directory / "index.json"
            _identity(index)
            data = index.read_bytes()
            if hashlib.sha256(data).hexdigest() != pin:
                raise ValueError("Untrusted parity index")
            record = json.loads(data)
            if record["manifest"] != row["manifest_sha256"]:
                raise ValueError("Wrong package")
            for name, sha in record["files"].items():
                if not re.fullmatch(r"repair(?:\.vol\d+\+\d+)?\.par2", name):
                    raise ValueError("Unsafe parity filename")
                copy(directory / name, work / name, sha)
            invoke("r", "-t1", "repair.par2")
            for alias, (name, sha) in zip(names, volumes):
                copy(work / alias, stage / name, sha)
        else:
            invoke("c", "-t1", "-r10", "-b200", "repair.par2", *names)
            invoke("v", "-t1", "repair.par2")
            files = {}
            for path in work.glob("repair*.par2"):
                files[path.name] = digest(path)
                path.rename(stage / path.name)
            if "repair.par2" not in files or len(files) < 2:
                raise ValueError("Incomplete recovery set")
            index = stage / "index.json"
            index.write_bytes(json.dumps({"manifest": row["manifest_sha256"],
                                          "files": files}, sort_keys=True).encode())
            pin = digest(index)
        publish_new(stage, destination)
    return {"run": run, "index_sha256": pin, "destination": str(destination)}
