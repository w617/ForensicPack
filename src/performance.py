"""Live workload limits. Never change verification or compression policy."""
import os
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

MODES = ("Quiet", "Balanced", "Turbo")
PRIORITIES = {"Quiet": 0x4000, "Balanced": 0x20, "Turbo": 0x8000}


class PerformanceControl:
    def __init__(self, mode="Balanced"):
        self._lock = threading.Lock()
        self._mode = "Balanced"
        self.set_mode(mode)

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError("Unknown performance mode")
        with self._lock:
            self._mode = mode

    @property
    def mode(self):
        with self._lock:
            return self._mode

    def limit(self, kind, baseline, count):
        if kind not in {"jobs", "hashes"}:
            raise ValueError("Unknown worker category")
        mode = self.mode
        cpu = os.cpu_count() or 1
        ceiling = 4 if kind == "jobs" else 8
        requested = 1 if mode == "Quiet" else baseline
        if mode == "Turbo":
            requested = max(baseline, min(ceiling, cpu))
        # Balanced preserves the engine's configured baseline (including I/O
        # concurrency higher than the number of logical CPUs).
        cap = max(baseline, cpu)
        return max(1, min(requested, max(1, count), cap))

    def capacity(self, kind, baseline, count):
        ceiling = 4 if kind == "jobs" else 8
        return max(1, min(max(baseline, min(ceiling, os.cpu_count() or 1)), max(1, count)))


def limited_results(items, work, limit, capacity):
    """Submit only up to the current limit. Reductions drain, never interrupt.
    Poll while jobs are active so increases do not wait for an existing job to finish.
    Work retains ownership of cancellation, reporting and exception handling.
    """
    iterator = iter(items)
    exhausted = False
    with ThreadPoolExecutor(max_workers=max(1, capacity)) as executor:
        pending = set()
        while pending or not exhausted:
            target = max(1, min(capacity, limit()))
            while not exhausted and len(pending) < target:
                try:
                    item = next(iterator)
                except StopIteration:
                    exhausted = True
                    break
                pending.add(executor.submit(work, item))
            if not pending:
                break
            done, pending = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                yield future.result()


def get_current_priority():
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.GetPriorityClass.argtypes = [wintypes.HANDLE]
        kernel.GetPriorityClass.restype = wintypes.DWORD
        return kernel.GetPriorityClass(kernel.GetCurrentProcess()) or None
    except (OSError, AttributeError):
        return None


def set_windows_priority(mode, process=None):
    return set_priority_class(PRIORITIES[mode], process)


def set_priority_class(priority, process=None):
    """Use the current process or an owned Popen handle, never a PID lookup."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        get_current = kernel.GetCurrentProcess
        get_current.restype = wintypes.HANDLE
        setter = kernel.SetPriorityClass
        setter.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        setter.restype = wintypes.BOOL
        handle = get_current() if process is None else int(process._handle)
        return bool(setter(handle, priority))
    except (OSError, AttributeError, ValueError):
        return False


def set_keep_awake(enabled):
    """Request system wakefulness on the calling thread; no display override."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        call = ctypes.WinDLL("kernel32.dll", use_last_error=True).SetThreadExecutionState
        call.argtypes = [wintypes.DWORD]
        call.restype = wintypes.DWORD
        return bool(call(0x80000000 | (0x00000001 if enabled else 0)))
    except (OSError, AttributeError):
        return False
