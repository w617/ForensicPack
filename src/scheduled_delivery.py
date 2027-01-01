"""Hand off only newly verified watch jobs to an explicitly pinned destination."""
from pathlib import Path

from history import utc_now
from remote_storage import bind_upload, validate_transfer_id
from schedule_history import checkpoint
from watch_intake import watch_once


def destination(name, paths):
    from transfer_profiles import load_profile
    profile = load_profile(name)
    for path in paths:
        root = Path(path).resolve()
        for key in ("credential", "known_hosts"):
            if profile.get(key) and Path(profile[key]).resolve().is_relative_to(root):
                raise ValueError("Keep credential and trust files outside watched and output folders.")
    return profile


class _Delivery:
    def __init__(self, store, config, attempt, deliveries):
        self.store = store
        self.config = config
        self.attempt = attempt
        self.deliveries = deliveries

    def claim(self, db, source, target):
        self.deliveries.append({"source": source, "output": target, "status": "packaging",
                                "profile": self.config["upload_profile"], "remote": self.config["upload_remote"]})
        checkpoint(db, self.attempt, {"deliveries": self.deliveries})

    def send(self, report):
        from transfer_profiles import send_profile
        item = self.deliveries[-1]
        run, manifest = report["run_id"], report["manifest_sha256"]
        row = self.store.get(run)
        item.update(run_id=run, manifest_sha256=manifest, receipt=report["receipt"])
        checks = report["verification"]
        if (report.get("status") != "ready_for_review" or report.get("source_retained") is not True
                or not isinstance(checks, dict) or checks.get("content_status") != "verified"
                or not isinstance(manifest, str) or str(checks.get("manifest_sha256")).lower() != manifest.lower()
                or row["status"] != "success" or row["content_verification"] != "PASS"
                or row["manifest_sha256"] != manifest or row["case_id"] != report["case_id"]
                or Path(row["source_path"]) != Path(item["source"])
                or Path(row["archive_path"]).parent != Path(item["output"])):
            raise ValueError("Watched package verification or record binding failed. Upload refused.")
        # The pre-send checkpoint and permanent watch claim survive process death.
        # Recovery requires explicit review, even if the remote write already succeeded.
        item.update(status="sending", fingerprint=self.config["fingerprint"])
        with self.store.connect() as db:
            checkpoint(db, self.attempt, {"deliveries": self.deliveries})

        def link(db, record):
            if (record["run"] != run or record["manifest"] != manifest or record["remote"] != item["remote"]
                    or record.get("fingerprint") != item["fingerprint"] or "transfer_id" in item):
                raise ValueError("Upload does not match the scheduled package.")
            validate_transfer_id(record["id"])
            item["transfer_id"] = record["id"]
            checkpoint(db, self.attempt, {"deliveries": self.deliveries})

        try:
            with bind_upload(link):
                receipt = send_profile(self.config["upload_profile"], run,
                                       expected_fingerprint=self.config["fingerprint"],
                                       chunked=self.config["chunked"])
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValueError("Transfer interrupted or unverified. Review transfer history before resuming.") from exc
        if (not isinstance(receipt, dict) or receipt.get("status") != "verified" or receipt.get("run") != run
                or receipt.get("manifest") != manifest or receipt.get("remote") != item["remote"]
                or receipt.get("id") != item.get("transfer_id") or receipt.get("fingerprint") != item["fingerprint"]):
            raise ValueError("Remote readback receipt does not match the verified package")
        validate_transfer_id(receipt.get("id"))
        item.update(status="verified", verified_utc=utc_now())
        with self.store.connect() as db:
            checkpoint(db, self.attempt, {"deliveries": self.deliveries})


def watch_and_send(store, config, attempt, deliveries):
    from transfer_profiles import confirm_protocol
    profile = destination(config["upload_profile"], config["watch"])
    confirm_protocol(profile, config.get("allow_plaintext_ftp", False))
    if config.get("upload_protocol", profile["backend"]) != profile["backend"]:
        raise ValueError("Transfer protocol changed. Review the destination and create a new schedule.")
    if profile["fingerprint"] != config["fingerprint"] or profile["remote"] != config["upload_remote"]:
        raise ValueError("Transfer profile changed. Review the destination and create a new schedule.")
    delivery = _Delivery(store, config, attempt, deliveries)
    options = {"protection": config["protection"]} if "protection" in config else {}
    result = watch_once(*config["watch"], store=store, delivery=delivery, **options)
    result["deliveries"] = deliveries
    return result
