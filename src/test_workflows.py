"""Dedicated workflow argument builders and dialogs."""
from pathlib import Path

import pytest

from cli import build_parser
from gui_components.workflows import (build_chunk_recover_args, build_lab_snapshot_args, build_scrub_args,
                                      build_tiering_args, build_verify_delivery_args)


def parsed(args):
    return build_parser().parse_args(args)


def test_verify_delivery_args():
    base = dict(manifest="m.json", archive_dir="out", manifest_sha256="a" * 64,
                trusted_public_key="", signature="", ask_password=False)
    args = build_verify_delivery_args(base)
    assert parsed(args).manifest_sha256 == "a" * 64
    with pytest.raises(ValueError):
        build_verify_delivery_args({**base, "manifest_sha256": ""})
    with pytest.raises(ValueError):
        build_verify_delivery_args({**base, "manifest_sha256": "", "trusted_public_key": "k.pem"})
    signed = build_verify_delivery_args({**base, "manifest_sha256": "", "trusted_public_key": "k.pem",
                                         "signature": "s.sig", "ask_password": True})
    assert "--ask-password" in signed and parsed(signed).trusted_public_key == Path("k.pem")


def test_chunk_recover_args():
    base = dict(input="index.json", index_sha256="b" * 64, output="new", chunks="objects", config="",
                remote="", manifest="", trusted_public_key="", signature="", ask_password=False)
    assert parsed(build_chunk_recover_args(base)).chunks == Path("objects")
    remote = build_chunk_recover_args({**base, "chunks": "", "config": "rclone.conf", "remote": "sftp:case"})
    assert parsed(remote).remote == "sftp:case"
    with pytest.raises(ValueError):
        build_chunk_recover_args({**base, "chunks": "", "config": "", "remote": ""})
    with pytest.raises(ValueError):
        build_chunk_recover_args({**base, "ask_password": True})
    ok = build_chunk_recover_args({**base, "manifest": "m.json", "ask_password": True})
    assert parsed(ok).ask_password


def test_lab_snapshot_and_scrub_args():
    snapshot = build_lab_snapshot_args(dict(output="snap.json", admin_key="a.key", admin_public="a.pem",
                                            expected_head="head", include_reports=True))
    assert parsed(snapshot).include_reports
    scrub = build_scrub_args(dict(runs="r1\n\nr2\n"))
    assert parsed(scrub).run == ["r1", "r2"]
    with pytest.raises(ValueError):
        build_scrub_args(dict(runs="  \n"))


def test_tiering_args():
    values = dict(name="tiers", case_id="DEMO", hot="D:/hot|HOT", warm="D:/warm|WARM", cold="D:/cold|COLD",
                  warm_after="1", cold_after="30")
    args = build_tiering_args(values)
    assert args[:3] == ["schedule", "tiering", "--name"]
    assert parsed(args).warm_after == 1 and parsed(args).cold_after == 30
    with pytest.raises(ValueError):
        build_tiering_args({**values, "warm": "D:/warm"})
    with pytest.raises(ValueError):
        build_tiering_args({**values, "cold_after": "x"})


def test_workflow_dialogs_open():
    import tkinter as tk
    from gui_components import workflows
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Requires display")
    try:
        for opener in (workflows.verify_delivery, workflows.chunk_recover, workflows.lab_snapshot,
                       workflows.tiering, workflows.scrub):
            win = opener(root)
            root.update()
            assert win.winfo_exists()
            win.destroy()
    finally:
        root.destroy()