"""Run archive tools without blocking cancellation on a quiet stdout pipe."""
import subprocess
import tempfile
from pathlib import Path

from models import CancellationToken, JobCallbacks, RuntimeState
from utils import redact_command


def run_process(command: list[str], token: CancellationToken, job_id: int,
                callbacks: JobCallbacks, runtime: RuntimeState | None = None,
                cwd: Path | None = None, *, password: str | None = None) -> bool:
    token.raise_if_requested(job_id)
    secret = None
    if password:
        if any(c in password for c in ("\r", "\n", "\0")) or len(password.encode("utf-8")) > 1024:
            raise ValueError("7-Zip requires a single-line password of at most 1024 UTF-8 bytes")
        command = [*command, "-sccUTF-8"]
        secret = (password + "\n").encode("utf-8") * (2 if command[1] == "a" else 1)
    callbacks.log_cb(f"  [CMD] {redact_command(command)}", "#8b949e")
    # Disk-backed output avoids pipe deadlocks and unbounded memory consumption.
    with tempfile.TemporaryFile(mode="w+b") as output:
        process = subprocess.Popen(command, stdin=subprocess.PIPE if secret else subprocess.DEVNULL, stdout=output,
                                   stderr=subprocess.STDOUT, cwd=cwd)
        if runtime:
            runtime.set_process(job_id, process)
        try:
            if secret:
                try:
                    with process.stdin as pipe:
                        pipe.write(secret)
                except BrokenPipeError:
                    return False
            previous_mode = None
            while process.poll() is None:
                token.raise_if_requested(job_id)
                if token.performance is not None:
                    mode = token.performance.mode
                    if mode != previous_mode:
                        from performance import set_windows_priority
                        applied = set_windows_priority(mode, process)
                        callbacks.log_cb(f"  [PERFORMANCE] Child process {mode} priority {'applied' if applied else 'unavailable'}", "#8b949e")
                        previous_mode = mode
                try:
                    process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    pass
            token.raise_if_requested(job_id)
            if secret:
                # Never forward tool diagnostics that could echo sensitive input.
                return process.returncode == 0
            output.seek(max(0, output.tell() - 32768))
            lines = output.read().decode("utf-8", errors="replace").splitlines()
            if process.returncode:
                for line in lines[-15:]:
                    callbacks.log_cb(f"  [7z] {line}", "#f85149")
            elif callbacks.verbose_cb:
                for line in lines:
                    callbacks.verbose_cb(line)
            return process.returncode == 0
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            if runtime:
                runtime.set_process(job_id, None)
