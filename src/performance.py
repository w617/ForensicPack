"""Live workload limits. Never change verification or compression policy."""
import os
import shutil
import threading
import time
from contextlib import contextmanager
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

MODES = ("Quiet", "Balanced", "Turbo")
PRIORITIES = {"Quiet": 0x4000, "Balanced": 0x20, "Turbo": 0x8000}


MIB = 1048576
GIB = 1024 * MIB


def low_space(free, total):
    """Conservative concurrency warning, not a replacement for preflight."""
    return free < max(256 * MIB, min(5 * GIB, total // 20))


class PerformanceControl:
    def __init__(self, mode="Balanced"):
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._mode = "Balanced"
        self._job_cap = None
        self._hash_cap = None
        self._output = None
        self._scratch = None
        self._generation = 0
        self._snapshot = {}
        self._sample_at = None
        self._active_jobs = 0
        self._active_hashes = 0
        self._monitor_stop = None
        self.set_mode(mode)

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError("Unknown performance mode")
        with self._condition:
            self._mode = mode
            self._condition.notify_all()

    @property
    def mode(self):
        with self._lock:
            return self._mode

    def configure_session(self, job_cap, hash_cap, output, scratch=None):
        """Hard caps established by the engine; live modes never bypass them."""
        with self._condition:
            if self._active_jobs or self._active_hashes:
                raise RuntimeError("Cannot reconfigure an active performance session")
            self._job_cap = max(1, job_cap)
            self._hash_cap = max(1, hash_cap)
            self._output = output
            self._scratch = scratch
            self._generation += 1
            self._snapshot = {}
            self._sample_at = None
            self._condition.notify_all()

    def _pressure(self):
        if self._job_cap is None:
            return ""
        if self._sample_at is None or time.monotonic() - self._sample_at > 10:
            return "Resource data unavailable or stale"
        return self._snapshot.get("pressure", "")

    def _hash_budget(self):
        cpu = os.cpu_count() or 1
        cap = min(cpu, 8, (self._hash_cap or cpu) * (self._job_cap or 1))
        if self._mode == "Quiet" or self._pressure():
            return 1
        if self._mode == "Balanced":
            return max(1, min(cap, (cpu + 1) // 2, self._hash_cap or cpu))
        return max(1, cap)

    def limit(self, kind, baseline, count):
        if kind not in {"jobs", "hashes"}:
            raise ValueError("Unknown worker category")
        with self._lock:
            if self._job_cap is not None:
                if kind == "jobs":
                    requested = 1 if self._mode == "Quiet" or self._pressure() else min(baseline, self._job_cap)
                else:
                    requested = min(baseline, self._hash_cap or baseline, self._hash_budget())
                return max(1, min(requested, max(1, count)))
            # Compatibility for standalone schedulers not configured by the engine.
            cpu = os.cpu_count() or 1
            ceiling = 4 if kind == "jobs" else 8
            requested = 1 if self._mode == "Quiet" else baseline
            if self._mode == "Turbo":
                requested = max(baseline, min(ceiling, cpu))
            return max(1, min(requested, max(1, count), max(baseline, cpu)))

    def capacity(self, kind, baseline, count):
        with self._lock:
            if self._job_cap is not None:
                cap = self._job_cap if kind == "jobs" else self._hash_cap
                return max(1, min(baseline, cap or baseline, max(1, count)))
            ceiling = 4 if kind == "jobs" else 8
            return max(1, min(max(baseline, min(ceiling, os.cpu_count() or 1)), max(1, count)))

    def child_threads(self):
        """Bound 7z creation threads when the child starts; no mid-child mutation."""
        with self._lock:
            cap = max(1, min(8, (os.cpu_count() or 1) // (self._job_cap or 1)))
            if self._mode == "Quiet" or self._pressure():
                return 1
            return cap if self._mode == "Turbo" else max(1, cap // 2)

    @contextmanager
    def job_slot(self):
        with self._condition:
            self._active_jobs += 1
        try:
            yield
        finally:
            with self._condition:
                self._active_jobs -= 1
                self._condition.notify_all()

    @contextmanager
    def hash_slot(self, token, job_id):
        """One global hash budget per session, including all packaging jobs."""
        with self._condition:
            while self._active_hashes >= self._hash_budget():
                token.raise_if_requested(job_id)
                self._condition.wait(0.2)
            token.raise_if_requested(job_id)
            self._active_hashes += 1
        try:
            yield
        finally:
            with self._condition:
                self._active_hashes -= 1
                self._condition.notify_all()

    def snapshot(self):
        with self._lock:
            return dict(self._snapshot, active_jobs=self._active_jobs,
                        active_hashes=self._active_hashes, hash_budget=self._hash_budget(),
                        job_cap=self._job_cap, pressure=self._pressure())

    def _sample(self, previous):
        with self._lock:
            generation = self._generation
            output, scratch = self._output, self._scratch
        now = time.monotonic()
        sample = {}
        pressure = []
        try:
            import psutil

            sample["cpu"] = psutil.cpu_percent(interval=None)
            memory = psutil.virtual_memory()
            sample["memory"] = memory.percent
            if memory.available < max(512 * MIB, memory.total // 10):
                pressure.append("Low available memory")
            counters = psutil.disk_io_counters()
            if counters is not None:
                current = (now, counters.read_bytes, counters.write_bytes)
                if previous is not None and now > previous[0]:
                    sample["read_mib"] = max(0, current[1] - previous[1]) / ((now - previous[0]) * MIB)
                    sample["write_mib"] = max(0, current[2] - previous[2]) / ((now - previous[0]) * MIB)
                previous = current
        except (ImportError, OSError, RuntimeError, AttributeError):
            pressure.append("System telemetry unavailable")
        if output is not None:
            try:
                usage = shutil.disk_usage(output)
                sample["output_free"] = usage.free
                if low_space(usage.free, usage.total):
                    pressure.append("Low destination space")
            except OSError:
                pressure.append("Destination space unavailable")
        if scratch is not None:
            try:
                from verification_space import available_scratch_bytes

                usage = shutil.disk_usage(scratch)
                free = available_scratch_bytes(scratch)
                sample["scratch_free"] = free
                if low_space(free, usage.total):
                    pressure.append("Low verification scratch headroom")
            except OSError:
                pressure.append("Scratch space unavailable")
        sample["pressure"] = "; ".join(pressure)
        with self._condition:
            if generation == self._generation:
                self._snapshot = sample
                self._sample_at = now
                self._condition.notify_all()
        return previous

    def start_monitor(self):
        self.stop_monitor()
        stop = threading.Event()
        self._monitor_stop = stop

        def monitor():
            previous = None
            while not stop.is_set():
                try:
                    previous = self._sample(previous)
                except Exception:
                    with self._condition:
                        self._sample_at = None
                        self._condition.notify_all()
                stop.wait(2.0)

        threading.Thread(target=monitor, daemon=True, name="ForensicPackResourceMonitor").start()

    def stop_monitor(self):
        if self._monitor_stop is not None:
            self._monitor_stop.set()
            self._monitor_stop = None
        with self._condition:
            # Invalidate any sample from a previous or blocked monitor.
            self._generation += 1
            self._sample_at = None
            self._condition.notify_all()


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


def windows_idle_seconds():
    """Session-local idle time; no input contents are read or recorded."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class LastInput(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

        info = LastInput()
        info.cbSize = ctypes.sizeof(info)
        user = ctypes.WinDLL("user32.dll", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        user.GetLastInputInfo.argtypes = [ctypes.POINTER(LastInput)]
        user.GetLastInputInfo.restype = wintypes.BOOL
        kernel.GetTickCount.restype = wintypes.DWORD
        if not user.GetLastInputInfo(ctypes.byref(info)):
            return None
        return ((kernel.GetTickCount() - info.dwTime) & 0xFFFFFFFF) / 1000.0
    except (OSError, AttributeError, ValueError):
        return None


def idle_mode(idle_seconds, minutes):
    """Unavailable idle telemetry fails back to Balanced, not Turbo."""
    if idle_seconds is None or minutes < 1 or minutes > 120:
        return "Balanced"
    return "Turbo" if idle_seconds >= minutes * 60 else "Balanced"
