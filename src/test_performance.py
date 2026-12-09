import threading

import pytest

import performance
from performance import PerformanceControl, limited_results
from models import CancellationToken


def test_live_limits(monkeypatch):
    monkeypatch.setattr(performance.os, "cpu_count", lambda: 16)
    control = PerformanceControl()
    assert control.limit("jobs", 2, 20) == 2
    control.set_mode("Turbo")
    assert control.limit("jobs", 2, 20) == 4
    assert control.limit("hashes", 2, 20) == 8
    assert control.limit("jobs", 2, 1) == 1
    control.set_mode("Quiet")
    assert control.limit("jobs", 4, 20) == 1
    assert control.limit("hashes", 8, 20) == 1
    assert control.capacity("jobs", 2, 20) == 4
    with pytest.raises(ValueError):
        control.set_mode("Realtime")


def test_live_increase_before_existing_work_finishes(monkeypatch):
    monkeypatch.setattr(performance.os, "cpu_count", lambda: 8)
    control = PerformanceControl("Quiet")
    first = threading.Event()
    second = threading.Event()
    release = threading.Event()
    outputs = []

    def work(item):
        (first if item == 0 else second).set()
        if not release.wait(10):
            raise RuntimeError("Test timed out")
        return item

    def run():
        outputs.extend(limited_results(range(2), work, lambda: control.limit("jobs", 1, 2), 2))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        assert first.wait(5)
        assert not second.is_set()
        control.set_mode("Turbo")
        assert second.wait(5)
    finally:
        release.set()
        thread.join(10)
    assert sorted(outputs) == [0, 1]


def test_reduction_drains_before_next_submission():
    control = PerformanceControl("Balanced")
    started = [threading.Event() for _ in range(3)]
    releases = [threading.Event() for _ in range(3)]
    observed = threading.Event()
    outputs = []

    def work(i):
        started[i].set()
        if not releases[i].wait(10):
            raise RuntimeError("Test timed out")
        return i

    def limit():
        result = control.limit("jobs", 2, 3)
        if control.mode == "Quiet":
            observed.set()
        return result

    def run():
        outputs.extend(limited_results(range(3), work, limit, 2))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        assert started[0].wait(5) and started[1].wait(5)
        control.set_mode("Quiet")
        releases[0].set()
        assert observed.wait(5)
        assert not started[2].is_set()
        releases[1].set()
        assert started[2].wait(5)
    finally:
        for release in releases:
            release.set()
        thread.join(10)
    assert sorted(outputs) == [0, 1, 2]


def test_token_and_legacy_defaults():
    assert CancellationToken().performance is None
    control = PerformanceControl()
    assert CancellationToken(performance=control).performance is control
    assert sorted(limited_results(range(10), lambda i: i * 2, lambda: 2, 2)) == list(range(0, 20, 2))


def test_configured_session_respects_storage_and_manual_caps(monkeypatch, tmp_path):
    monkeypatch.setattr(performance.os, "cpu_count", lambda: 32)
    control = PerformanceControl("Turbo")
    control.configure_session(1, 2, tmp_path)
    with control._condition:
        control._snapshot = {"pressure": ""}
        control._sample_at = performance.time.monotonic()
    assert control.limit("jobs", 8, 20) == 1
    assert control.capacity("jobs", 8, 20) == 1
    assert control.limit("hashes", 8, 20) == 2
    assert control.snapshot()["hash_budget"] == 2
    assert control.child_threads() == 8
    control.configure_session(2, 4, tmp_path)
    with control._condition:
        control._snapshot = {"pressure": ""}
        control._sample_at = performance.time.monotonic()
    assert control.limit("jobs", 8, 20) == 2
    assert control.snapshot()["hash_budget"] == 8
    assert control.limit("hashes", 8, 20) == 4
    control.set_mode("Balanced")
    assert control.snapshot()["hash_budget"] == 4
    with control._condition:
        control._snapshot = {"pressure": "Low destination space"}
    control.set_mode("Turbo")
    assert control.limit("jobs", 8, 20) == 1
    assert control.snapshot()["hash_budget"] == 1
    assert control.child_threads() == 1
    with control._condition:
        control._snapshot = {"pressure": ""}
        control._sample_at = performance.time.monotonic() - 20
    assert control.limit("jobs", 8, 20) == 1


def test_global_hash_gate_cancels_waiter(tmp_path):
    from models import JobCancelled

    control = PerformanceControl("Quiet")
    control.configure_session(2, 8, tmp_path)
    token = CancellationToken(performance=control)
    waiting = threading.Event()
    cancelled = threading.Event()
    entered = threading.Event()

    def work():
        waiting.set()
        try:
            with control.hash_slot(token, 1):
                entered.set()
        except JobCancelled:
            cancelled.set()

    with control.hash_slot(token, 0):
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        assert waiting.wait(5)
        assert not entered.is_set()
        assert control.snapshot()["active_hashes"] == 1
        token.request_cancel()
        assert cancelled.wait(5)
    thread.join(5)
    assert not entered.is_set()
    assert control.snapshot()["active_hashes"] == 0


def test_idle_policy_and_low_space():
    assert performance.idle_mode(900, 15) == "Turbo"
    assert performance.idle_mode(899, 15) == "Balanced"
    assert performance.idle_mode(None, 15) == "Balanced"
    assert performance.idle_mode(9000, 0) == "Balanced"
    assert performance.low_space(100 * performance.MIB, 100 * performance.GIB)
    assert not performance.low_space(10 * performance.GIB, 100 * performance.GIB)
