import pytest
from tape_library import control, inventory

BEFORE = """ Storage Changer /dev/sg4:1 Drives, 2 Slots ( 1 Import/Export )
Data Transfer Element 0:Empty
      Storage Element 1:Full :VolumeTag=LAB001L8
      Storage Element 2 IMPORT/EXPORT:Empty
"""
AFTER = """ Storage Changer /dev/sg4:1 Drives, 2 Slots ( 1 Import/Export )
Data Transfer Element 0:Full (Storage Element 1 Loaded):VolumeTag = LAB001L8
      Storage Element 1:Empty
      Storage Element 2 IMPORT/EXPORT:Empty
"""
OPTIONS = dict(slot=1, drive=0, barcode="LAB001L8", confirm=True)


def test_synthetic_changer():
    actions = []
    def runner(*args):
        actions.append(args)
        return AFTER if len(actions) >= 3 else BEFORE
    assert control("load", "changer", runner, **OPTIONS)["status"] == "loaded"
    assert actions == [("status",), ("status",), ("load", "1", "0"), ("status",)]
    assert control("status", "changer", runner)["pending"] is None
    with pytest.raises(ValueError):
        control("load", "changer", runner, **OPTIONS)


def test_interrupted_load():
    def interrupted(action, *args):
        if action == "load":
            raise OSError("power loss")
        return BEFORE
    with pytest.raises(OSError):
        control("load", "changer", interrupted, **OPTIONS)
    with pytest.raises(ValueError, match="Reconcile"):
        control("load", "changer", interrupted, **OPTIONS)
    assert control("reconcile", "changer", lambda _: AFTER)["status"] == "loaded"


@pytest.mark.parametrize("text", [BEFORE.replace("LAB001L8", "WRONG"),
                                  BEFORE.replace("0:Empty", "0:Full"),
                                  BEFORE.replace("1:Full", "1 IMPORT/EXPORT:Full"),
                                  BEFORE.replace("2 Slots", "3 Slots"),
                                  BEFORE.replace("0:Empty", "0:Empty unexpected")])
def test_unsafe_move_refused(text):
    with pytest.raises(ValueError):
        control("load", "changer", lambda _: text, **OPTIONS)
    with pytest.raises(ValueError):
        inventory("unknown")


def test_concurrent_control():
    from history import HistoryStore
    from resumable import _lock
    store = HistoryStore()
    with _lock(store.path.parent / "tape-library.lock"):
        with pytest.raises(OSError):
            control("load", "device", lambda _: BEFORE, **OPTIONS)
