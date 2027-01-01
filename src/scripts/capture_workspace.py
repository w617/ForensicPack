"""Capture real Tk windows on a dedicated Linux Xvfb display using disposable cases only."""
import os
import sys
import time
import tempfile
import traceback
from pathlib import Path


def local_delivery(root, run_id):
    """Exercise the real SFTP transport only on loopback with ephemeral keys."""
    import socket
    import subprocess
    from transfer_profiles import save_profile, send_profile, run_profile
    from destination_check import test_destination
    from remote_storage import rclone_executable
    destination = root / "receiver"
    destination.mkdir()
    for key in ("host", "client"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / key)], check=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    known = root / "known_hosts"
    known.write_text(f"[127.0.0.1]:{port} " + (root / "host.pub").read_text())
    connection = save_profile("LocalLab", "sftp", "incoming", root / "client", host="127.0.0.1",
                              user="demo", port=port, known_hosts=known, bandwidth=25, retries=1)
    command = [rclone_executable(), "serve", "sftp", str(destination), "--dir-cache-time", "0", "--addr", f"127.0.0.1:{port}",
               "--key", str(root / "host"), "--authorized-keys", str(root / "client.pub"), "--config", os.devnull]
    with subprocess.Popen(command) as server:
        try:
            for _ in range(100):
                with socket.socket() as sock:
                    if not sock.connect_ex(("127.0.0.1", port)):
                        break
                time.sleep(.03)
            pin = connection["fingerprint"]
            receipt = send_profile("LocalLab", run_id, expected_fingerprint=pin, chunked=True)
            verified = run_profile("LocalLab", run_id, expected_fingerprint=pin,
                                   operation="check", transfer_id=receipt["id"])
            assert verified["status"] == "verified"
            checked = test_destination("LocalLab", pin)
            assert checked["status"] == "verified", checked
        finally:
            server.terminate()


def capture(target):
    # Never capture a user's active desktop. CI supplies a fresh Xvfb and isolated HOME.
    if not sys.platform.startswith("linux") or os.getenv("FP_ISOLATED_XVFB") != "1" or not os.getenv("DISPLAY"):
        raise RuntimeError("Requires a dedicated Xvfb session")
    from PIL import ImageGrab
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    with tempfile.TemporaryDirectory(prefix="fp-demo-") as tmp:
        root = Path(tmp)
        os.environ["FORENSICPACK_APPDATA"] = str(root / "profile")
        from gui import ForensicPackApp
        from gui_components.workspace import transfer
        from gui_components.performance_chart import PerformanceChart
        from engine import run_session
        from history import HistoryStore
        from models import JobConfig, CancellationToken
        from verification_center import quiet_callbacks, reverify_run

        source, out = root / "Intake", root / "Delivery"
        runs = []
        store = HistoryStore()
        cases = ("Camera export", "Lab notes", "SD card", "Network logs", "Workstation",
                 "Mailbox export", "Mobile export", "USB image")
        for i, name in enumerate(cases, 1):
            case = source / f"Demo-{i:03}"
            item = case / name
            item.mkdir(parents=True)
            (item / "sample.bin").write_bytes(bytes(range(256)) * (2048 * i))
            cfg = JobConfig(source_dir=case, output_dir=out, archive_fmt="ZIP",
                            compress_level_label="Normal (5)", split_enabled=False,
                            split_size_str="", hash_algorithms=["SHA256"], password=None,
                            delete_source=False, skip_existing=False,
                            case_metadata={"Case ID": case.name, "Evidence ID": f"EX-{i:02}"})
            result, = run_session(cfg, quiet_callbacks(), CancellationToken())
            assert result.content_verify == "PASS", result.warnings
            runs.append(result)
        transfer(store, result.run_id, "Intake desk", "Examiner A", "Initial review")
        assert reverify_run(result.run_id)["status"] == "pass"
        damaged = runs[cases.index("Workstation")]
        broken = Path(damaged.archive_path)
        assert out.resolve() in broken.resolve().parents
        broken.write_bytes(b"deliberately damaged synthetic fixture")
        assert reverify_run(damaged.run_id)["status"] == "failed"
        app = ForensicPackApp()
        errors = []
        app.report_callback_exception = lambda *exc: errors.append("".join(traceback.format_exception(*exc)))

        def wait(ready=lambda: True):
            until = time.monotonic()+10
            while time.monotonic() < until:
                app.update()
                if errors:
                    raise AssertionError(errors)
                if ready():
                    return
                time.sleep(.025)
            raise TimeoutError("View did not settle")

        def snap(name, window=app):
            window.lift()
            wait()
            window.update_idletasks()
            x, y = window.winfo_rootx(), window.winfo_rooty()
            w, h = window.winfo_width(), window.winfo_height()
            assert x >= 0 and y >= 0 and w > 600 and h > 350
            assert x+w <= window.winfo_screenwidth() and y+h <= window.winfo_screenheight()
            image = ImageGrab.grab(bbox=(x, y, x+w, y+h), xdisplay=os.environ["DISPLAY"])
            assert image.getcolors(10) is None, "Blank display"
            image.save(target / f"{name}.png")

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        try:
            target.mkdir(exist_ok=True, parents=True)
            ws = app.workspace
            app.geometry("1440x900+0+0")
            wait(lambda: not ws.loading)
            assert ws.totals["Failed"] == 1 and ws.totals["Verified"] == len(cases) - 1
            ws.tree.selection_set(result.run_id)
            wait()
            assert result.run_id in ws.detail.get("1.0", "end")
            wait(lambda: len(ws.samples) >= 2)
            snap("Dashboard")
            ws.rail.settings.invoke()
            settings = app._settings_window
            wait(settings.winfo_viewable)
            snap("Settings", settings)
            settings.destroy()
            ws.tree.selection_set(damaged.run_id)
            wait(lambda: ws.selected == damaged.run_id)
            snap("Failed-recheck")
            ws.tree.selection_set(result.run_id)
            wait(lambda: ws.selected == result.run_id)
            ws.graph.event_generate("<Button-1>", x=15, y=15)
            wait()
            assert ws.expanded and ws.graph.winfo_height() >= 120
            snap("System-load")
            ws.toggle_stats()
            app._toggle_theme()
            wait()
            snap("Dashboard-light")
            app._toggle_theme()
            app.geometry("1040x640+0+0")
            wait()
            assert ws.tree.winfo_height() > 70
            snap("Compact")
            app.geometry("1440x900+0+0")
            app._src_var.set(str(source))
            app._dst_var.set(str(out))
            ws.show("Packaging")
            wait()
            assert app._start_btn.winfo_ismapped()
            snap("Packaging")
            # Exercise the real asynchronous window with synthetic device responses only.
            from unittest.mock import patch
            from drive_health_dialog import open_drive_health
            devices = [
                dict(id="linux:sda", product="Synthetic HDD", bus="usb", size=10**12,
                     temperature_c=42, predict_failure=False, pending_sectors=2, reallocated_sectors=4,
                     power_on_hours=5412, smart_source="Synthetic ATA"),
                dict(id="linux:nvme0n1", product="Synthetic SSD", bus="nvme", size=2 * 10**12,
                     temperature_c=38, predict_failure=False, wear_percent=12, media_errors=0,
                     smart_source="Synthetic NVMe"),
            ]

            def lookup(path, **kwargs):
                return "linux:sda" if path == source else "linux:nvme0n1"

            with patch("drive_mapping.drive_id", lookup), patch("drive_health.drives", return_value=devices):
                center = open_drive_health(app, packaging=True)
                wait(lambda: not center.pending)
                assert center.report["status"] == "warning" and center.report["count"] == 2
                snap("Drive-Health-Center", center)
                center.destroy()
            app._open_intake()
            intake = app._intake_window
            wait(lambda: not intake.browser.pending)
            intake.add_paths(sorted(source.iterdir())[:3])
            snap("Evidence-browser", intake)
            intake.close()
            app._open_job_history()
            history = app._history_window
            history.tree.selection_set(result.run_id)
            snap("Job-history", history)
            history.close()
            for page in ("Verification", "Chain of custody"):
                ws.show(page)
                wait(lambda: not ws.loading)
                ws.tree.selection_set(result.run_id)
                wait()
                if ws.track:
                    assert "Transfer note · unsigned" in ws.detail.get("1.0", "end")
                    assert sum(ws.track.type(i) == "oval" for i in ws.track.find_all()) == 4
                snap(page.replace(" ", "-"))
            ws.show("Operations center")
            book = ws.enterprise
            book.select(book.tabs()[-1])
            chart = next(child for child in descendants(book) if isinstance(child, PerformanceChart))
            wait(lambda: len(chart.series) == len(cases))
            chart.step(-1)
            wait()
            snap("Performance")
            # No external endpoints, persistent runner or operating system task.
            local_delivery(root, result.run_id)
            from cli import build_parser
            from local_schedule import schedule
            from transfer_profiles import save_profile
            from tkinter import ttk
            credential = root / "synthetic.ini"
            credential.write_text("[default]\naws_access_key_id=demo\naws_secret_access_key=demo\n")
            save_profile("LabArchive", "s3", "example-bucket/verified", credential,
                         region="us-east-1", bandwidth=25, retries=2)
            ws.show("Transfers")
            ws.transfers.refresh("LocalLab")
            wait(lambda: ws.transfers.last_check is not None)
            assert len(ws.transfers.attempts) == 2
            ws.transfers.query.set("")
            ws.transfers.search()
            wait()
            assert len(ws.transfers.packages.get_children()) == len(cases)
            snap("Transfers")
            from gui_components.transfers_window import show_destination_result
            dialog = show_destination_result(app, ws.transfers.last_check)
            wait(dialog.winfo_viewable)
            snap("Destination-test", dialog)
            dialog.destroy()
            wait()
            # Show both editors with disposable, offline-only profiles.
            from gui_components.transfers_window import edit_connection
            from transfer_profiles import write_ftp_password
            password_file = root / "training.pass"
            write_ftp_password(password_file, "synthetic-test-only")
            for mode, name in (("ftps", "SecureArchive"), ("ftp", "LegacyLab")):
                profile = save_profile(name, mode, "training/incoming", password_file, user="examiner",
                                       host="archive.example.test", allow_plaintext=mode == "ftp")
                editor = edit_connection(app, profile, ws.transfers.refresh)
                editor.minsize(700, 440)
                wait(editor.winfo_viewable)
                snap(mode.upper(), editor)
                editor.destroy()
                wait()
            parse = build_parser().parse_args
            schedule(parse(["schedule", "watch", "--watch", str(source), str(out), "--name", "Intake",
                            "--cadence", "daily", "--delay", "86400", "--upload-profile", "LabArchive", "--chunked"]))
            schedule(parse(["schedule", "scrub", "--name", "Integrity review", "--run", result.run_id,
                            "--cadence", "monthly"]))
            assert schedule(parse(["schedule", "tick"]))["status"] == "pass"
            ws.show("Scheduler")
            wait(lambda: any(isinstance(w, ttk.Treeview) and len(w.get_children()) == 2
                             for w in descendants(ws.scheduler)))
            snap("Scheduler")
            from gui_components.scheduler_window import watch_editor
            editor = watch_editor(app, lambda: None)
            panel, = editor.winfo_children()
            panel.grid_slaves(row=2, column=1)[0].insert(0, "Protected intake")
            for row in (12, 13):
                panel.grid_slaves(row=row, column=0)[0].invoke()
            for row, path in ((3, source), (4, out), (12, root / "archive.pass"),
                              (13, root / "signer.pem"), (14, root / "trusted.pem")):
                widget = panel.grid_slaves(row=row, column=1)[0]
                widget.setvar(str(widget.cget("textvariable")), str(path))
            wait(editor.winfo_viewable)
            snap("Protected-schedule", editor)
            editor.destroy()
        finally:
            app.destroy()


if __name__ == "__main__":
    capture(Path(sys.argv[1]))
