"""Retry only a recorded, unchanged regular file as a distinct verified run."""
import json
import stat
from pathlib import Path

from exception_log import get, record
from preservation import check_locations, checked_path
from transfer import _identity


def identity(path):
    try:
        path = checked_path(path)
        value = _identity(path)
        if stat.S_ISREG(value[2]) and value[1]:
            return json.dumps(value)
    except (OSError, ValueError):
        pass
    return ""


def retry_file(event_id, destination):
    from engine import run_session
    from models import JobConfig
    from verification_center import quiet_callbacks

    event = get(event_id)
    if not event["retryable"]:
        raise ValueError("An original regular file identity is required for retry.")
    source = Path(event["retry_path"])
    try:
        source, destination = check_locations(source, destination)
        if identity(source) != event["retry_identity"]:
            raise ValueError("Source identity, size or timestamps changed. Review the original failure.")
        if destination.is_relative_to(source.parent) or source.parent.is_relative_to(destination):
            raise ValueError("Choose a new retry destination outside the source folder.")
        destination.mkdir(mode=0o700, exist_ok=False)
        config = JobConfig(source.parent, destination, "ZIP", "Normal (5)", False, "",
                           ["SHA256"], None, False, False, selected_item_names=[source.name],
                           scan_error_mode="strict", report_json=True, exclude_generated_outputs=False,
                           case_metadata={"Retry event": event_id, "Original run": event["run_id"]})
        config.retry_identity = event["retry_identity"]
        results = run_session(config, quiet_callbacks())
        if len(results) != 1 or results[0].status != "success" or results[0].content_verify != "PASS":
            raise RuntimeError("Retry did not complete with verified contents. Review the new job.")
        result = results[0]
        if not record("File retry", "Verified a separate package. Original exception retained.",
                      path=source, run_id=result.run_id, code="RETRY_VERIFIED", severity="info", state="verified",
                      action=f"Compare against the original exception {event_id}."):
            raise RuntimeError(f"Retry verified in run {result.run_id}. Receipt could not be saved.")
        return result.run_id
    except Exception as exc:
        if not getattr(exc, "_fp_recorded", False):
            record("File retry", exc, path=source, run_id=event["run_id"])
        raise
