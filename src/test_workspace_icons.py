"""Render workspace artwork through Tk's actual native image decoder."""

import tkinter as tk

import pytest

from gui_components.icons import _PATHS, glyph, ring


@pytest.fixture
def root():
    try:
        app = tk.Tk()
    except tk.TclError:
        pytest.skip("Tk display required")
    app.withdraw()
    try:
        yield app
    finally:
        app.destroy()


def test_native_workspace_artwork(root):
    for name in (*_PATHS, "logo"):
        size = 34 if name == "logo" else 18
        image = glyph(root, name, "#258aff", size)
        assert image.width() == image.height() == size
        assert image.transparency_get(0, 0)
        assert any(not image.transparency_get(x, y) for x in range(size) for y in range(size)), name


def test_native_ring_weights_and_gaps(root):
    # A quarter-turn of blue followed by three quarters of green.
    chart = ring(root, 65, ((1, "#0000ff"), (0, "#ffffff"), (3, "#00ff00")))
    assert chart.transparency_get(32, 32)
    assert chart.transparency_get(32, 3)
    assert chart.get(53, 11) == (0, 0, 255)
    for x, y in ((53, 53), (11, 53), (11, 11)):
        assert chart.get(x, y) == (0, 255, 0)
    assert not ring(root, 65, ((5, "#445566"),)).transparency_get(32, 3)
    assert ring(root, 65, ((0, "#445566"),)).transparency_get(32, 3)
