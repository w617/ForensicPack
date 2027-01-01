"""The performance UI reads the existing per-run series without changing it."""
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

import pytest

from gui_components.performance_chart import PerformanceChart, index_at, plot_series, reading


def observations():
    return [
        {"run_id": "new", "case_id": "A", "metrics": {"Archive Creation MiB/s": 42.3}},
        {"run_id": "middle", "case_id": "B", "metrics": {"Verification Seconds": 6}},
        {"run_id": "old", "case_id": "C", "metrics": {"Archive Creation MiB/s": 0}},
    ]


def test_charts_keep_gaps_and_true_zeroes():
    rows = observations()
    assert plot_series(rows, "Archive speed") == [("old", 0), ("middle", None), ("new", 42.3)]
    assert plot_series(rows, "Verification") == [("old", None), ("middle", 6), ("new", None)]
    assert plot_series([], "Verification") == []
    assert rows == observations()
    assert reading(None, "s") == "Unavailable"
    assert reading(0, "s") == "0.000 s"
    assert reading(0.000001, "s") == "<0.001 s"


@pytest.mark.parametrize("value", [-1, float("inf"), float("nan"), "3", True])
def test_invalid_rates_are_gaps(value):
    rows = observations()
    rows[0]["metrics"]["Archive Creation MiB/s"] = value
    assert plot_series(rows, "Archive speed")[-1] == ("new", None)


def test_chart_bounds_resize_and_navigation():
    assert index_at(0, 50, 350, 3) is None
    assert index_at(350, 50, 350, 3) is None
    assert index_at(110, 50, 350, 0) is None
    assert index_at(160, 50, 350, 3) == 1
    assert index_at(160, 50, 650, 3) == 0
    selected = []
    chart = SimpleNamespace(series=plot_series(observations(), "Verification"),
                            active="new", select=selected.append)
    PerformanceChart.step(chart, 1)
    PerformanceChart.step(chart, -1)
    assert selected == ["new", "middle"]


def test_chart_sync_with_table():
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    errors = []
    root.report_callback_exception = lambda *exc: errors.append(exc)
    try:
        root.geometry("760x380")
        tree = ttk.Treeview(root, height=3)
        chart = PerformanceChart(root, tree)
        chart.pack(fill="x")
        tree.pack(fill="x")
        for row in observations():
            tree.insert("", "end", iid=row["run_id"])
        chart.set_rows(observations())
        root.update()
        assert chart.active == "new"
        left, right = chart.bounds
        assert right > left
        chart.inspect(SimpleNamespace(x=(left+right)/2))
        assert chart.readout.cget("text").startswith("Unavailable")
        assert tree.selection() == ("new",)
        chart.click(SimpleNamespace(x=(left+right)/2))
        assert tree.selection() == ("middle",)
        chart.metric.set("Verification")
        chart.change_metric()
        assert "6.000 s" in chart.readout.cget("text")
        tree.selection_set("old")
        root.update()
        assert chart.active == "old"
        chart.set_rows([])
        assert not chart.readout.cget("text")
        assert not errors
    finally:
        root.destroy()
