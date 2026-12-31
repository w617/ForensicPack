"""Repeatable, isolated synthetic end-to-end acceptance checks."""
import hashlib
import json
import os
import platform
import tempfile
import time
import uuid
from pathlib import Path

from case_workflow import complete_case, verify_delivery
from history import utc_now
from lab_tools import _write_json
from utils import application_data_dir


def validation_suite():
    """Run only in a dedicated CLI/GUI worker process, never against selected evidence."""
    destination = application_data_dir() / "Validation" / f"{uuid.uuid4().hex}.json"
    old_profile = os.environ.get("FORENSICPACK_APPDATA")
    start = time.monotonic()
    checks = []

    def check(name, action):
        try:
            result = action()
            if not result:
                raise ValueError("Expected result was not observed")
            checks.append({"check": name, "status": "pass"})
        except Exception as exc:
            checks.append({"check": name, "status": "failed", "detail": str(exc)})

    with tempfile.TemporaryDirectory(prefix="ForensicPack-validation-") as work:
        root = Path(work)
        os.environ["FORENSICPACK_APPDATA"] = str(root / "profile")
        try:
            source, delivery = root / "intake" / "synthetic", root / "delivery"
            source.mkdir(parents=True)
            delivery.mkdir()
            fixtures = {"readme.txt": b"synthetic forensic fixture\n" * 400,
                        "nested/bytes.bin": bytes(range(256)) * 128, "empty": b""}
            for name, contents in fixtures.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(contents)
            expected = {name: hashlib.sha256(contents).hexdigest() for name, contents in fixtures.items()}
            receipt = {}
            def package():
                receipt.update(complete_case(source, delivery, "VALIDATION"))
                return receipt.get("source_retained") and receipt["verification"]["members"] == len(fixtures)
            check("Create verified ZIP from fixed synthetic dataset", package)
            if receipt:
                manifest = Path(receipt["manifest"])
                pin = receipt["manifest_sha256"]
                raw = manifest.read_bytes()
                payload = json.loads(raw)
                def members():
                    # Independently read ZIP members using the standard library.
                    import zipfile
                    archive, = delivery.glob("*.zip")
                    with zipfile.ZipFile(archive) as stream:
                        for item in payload["files"]:
                            relative = item["relative_path"]
                            digest = hashlib.sha256(stream.read(item["archive_path"])).hexdigest()
                            if digest != expected[relative] or digest != item["hashes"]["SHA256"].lower():
                                return False
                    return len(payload["files"]) == len(expected)
                check("Independent member SHA-256 comparison", members)
                received = root / "recipient.json"
                received.write_bytes(raw)
                # Move records out of the configured profile, and disconnect source.
                source.rename(root / "retained")
                (root / "profile").rename(root / "sender-profile")
                os.environ["FORENSICPACK_APPDATA"] = str(root / "recipient-profile")
                check("Offline verification under fresh recipient profile",
                      lambda: verify_delivery(received, delivery, pin)["members"] == len(fixtures))

                def rejects(action):
                    try:
                        action()
                    except (ValueError, OSError):
                        return True
                    return False

                received.write_bytes(raw + b" ")
                check("Reject altered manifest", lambda: rejects(lambda: verify_delivery(received, delivery, pin)))
                received.write_bytes(raw)
                archive, = delivery.glob("*.zip")
                with archive.open("ab") as stream:
                    stream.write(b"synthetic corruption")
                check("Reject altered archive", lambda: rejects(lambda: verify_delivery(received, delivery, pin)))
                source = root / "retained"
            check("Original fixture bytes retained", lambda: all(
                hashlib.sha256((source / name).read_bytes()).hexdigest() == digest for name, digest in expected.items()))
        finally:
            if old_profile is None:
                os.environ.pop("FORENSICPACK_APPDATA", None)
            else:
                os.environ["FORENSICPACK_APPDATA"] = old_profile
    report = dict(schema="org.forensicpack.validation/v1", checked_utc=utc_now(),
                  platform=platform.platform(), fixture_sha256=expected, checks=checks,
                  elapsed_seconds=round(time.monotonic()-start, 3),
                  status="pass" if len(checks) == 6 and all(x["status"] == "pass" for x in checks) else "review",
                  scope="Synthetic ZIP workflow only. No certification or hardware validation. "
                        "Use controlled platform-specific acceptance tests before live evidence.")
    report["report_path"] = _write_json(destination, report)
    return report
