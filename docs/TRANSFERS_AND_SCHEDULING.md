# Transfers and scheduled packaging

ForensicPack works offline with local packaging, verification and history. Network access starts when an operator tests a connection, requests a remote operation or enables a job with a remote destination and a scheduler processes it. Opening Transfers or Scheduler does not contact an endpoint.

## Set up a destination

1. Open **Transfers → New connection**. Give the connection a unique name with 2–40 letters, digits, dashes or underscores. Start with a letter.
2. Select the protocol and the external credential files for the intended operating system account. Restrict access to that account. Keep credentials and trust files outside evidence, output and watched directories. Keep application data separate from both input and output.
3. Enter the destination as a relative folder or bucket/prefix. Use letters, digits, periods, dashes, underscores and forward slashes. Omit leading or trailing slashes.
4. Set a whole MiB/s limit per copy. Zero leaves bandwidth unrestricted. Set zero to five extra attempts for an individual copy. A failed integrity check requires review.
5. Save the connection. Select **Test connection** for a read-only listing of an existing destination. This checks list permission. Use a synthetic package to separately check write access, readback and recovery before moving case data.

| Protocol | Required settings | Trust and credential handling |
| --- | --- | --- |
| SFTP | Host, port, SSH user, private key and known hosts file | Use a key that the scheduled account can use without a prompt. Verify the server fingerprint independently before adding it to known hosts. Remote shell execution is disabled. |
| S3 | Bucket/prefix, region, shared credentials file and profile name | Use a standard AWS shared credentials file with an access key ID and secret key in the named section. Leave the endpoint blank for AWS. An S3-compatible appliance requires an HTTPS origin with a trusted certificate. |

Saved connections retain file paths, settings and a fingerprint. Keep credentials protected at their original locations. The connection editor does not copy key contents into history. Rotate credentials or host trust by independently reviewing the replacement, editing the connection and saving it again. Create a new schedule for any changed fingerprint. **Remove** drops the saved reference and leaves files and remote objects intact.

Plain FTP and FTPS are unsupported. Existing dedicated rclone configuration workflows remain available through **Operations center → All operations**.

## Send and recover a package

1. Select a connection and search by case, evidence ID, item or run ID. ForensicPack checks the original packaging result and latest recorded recheck before a managed upload.
2. Select **Send package** and confirm the case and destination. Optional 64 MiB checkpoints allow interrupted copies to resume. Progress reports the current operation and verified volumes.
3. A completed upload must read back the remote bytes and verify them against the retained SHA-256 digests. Allow for the return traffic and temporary storage. The receiver stores archive objects under generated transfer IDs. Retain the sender's history database, manifests, receipts and recovery information.
4. Select an attempt under **Recent transfers** and choose **Verify copy** or **Restore**. Restore publishes a new directory only after verification. Before **Resume**, stop all previous writers and inspect the interrupted attempt. For checkpointed transfers, export and protect a chunk index and its SHA-256 separately if independent recovery is required.

A verified copy records an integrity check at that time. It does not certify signer identity, custody, permanent retention or future availability.

## Schedule packaging

Open **Scheduler → Schedule packaging**. Choose a new name, a watch folder, a separate existing output directory, a frequency and the first run in UTC. Pick a future time within 365 days. A schedule keeps its UTC time when the local clock changes for daylight saving time.

- Daily and weekly jobs retain the original UTC time. Monthly jobs use the selected day or the last available day in a shorter month, then return to the original day. Missed calendar slots are skipped after the next execution.
- Custom intervals run 60 to 31,536,000 seconds after the previous completion.
- **Keep locally** is the default. Select a saved destination to upload each newly verified package and require SHA-256 readback. The confirmation names the destination. The existing single-package upload schedule still pauses after each attempt.

For a folder named `Case_001`, finish writing the files and place `Case_001.ready.json` beside it in the watch folder. A synthetic example follows.

```json
{"case_id":"TRAINING-001"}
```

The marker and folder contents must be stable for at least 60 seconds. Source folders and markers remain in place. A claimed source path is never automatically resubmitted. Give each subsequent case its own new path.

## Activate a runner

Creating a schedule saves a job. A foreground runner or registered operating system task must run to process it. Review outstanding work before activation, since overdue jobs may start immediately.

- On Windows, keep `ForensicPackPortable.exe` at a stable location. Run it as the intended standard user with the default application data path. In **Scheduler → Service setup**, review the plan, then choose **register** and **Apply** if appropriate. The per-user Task Scheduler entry polls at one-minute intervals from logon while that account is signed in.
- macOS uses a per-user LaunchAgent. Linux uses a systemd user unit. For custom application data paths, plan manual registration under the intended account.
- **Check service** queries registration. Confirm actual execution with **Reports**. For source deployments, `python forensicpack.py schedule tick` processes due jobs once and `python forensicpack.py schedule serve` runs in the foreground from the source directory.

The desktop shows local review notices. **Needs review**, **Reports** and **Alert history** show saved outcomes, including failed deliveries. Review a paused watch-and-upload job before resuming. After a process interruption, stop all writers and inspect the local reports, remote attempt and receiver before acknowledging an interrupted job. Acknowledgement places the job in a paused state. Resuming the schedule does not requeue an already claimed case.

## Validate a new installation

1. Start with an empty watch folder and an empty output directory, both separate from application data. Use a test destination and a synthetic file with known contents. Keep operational schedules paused until the trial is complete.
2. Save the marker after the file is closed. Allow at least 60 seconds before the first run. Check **Scheduler → Reports** for the run ID and manifest digest. A remote delivery also needs a verified transfer ID.
3. Match that ID in **Transfers → Recent transfers**, select **Verify copy**, and restore into an empty test location. Compare the original and restored archive SHA-256 values. Confirm the intake file and marker are still present.
4. Allow the next scheduled run to complete with the same marker. Check for a second report with no new deliveries, one local package and one remote upload.

If a delivery fails, the schedule pauses. A previously claimed folder with an unresolved failure continues to block later deliveries while its marker remains in the watch folder. Reconcile the transfer first. Preserve the original records and archive the affected readiness marker outside the watched directory under the lab's procedure before resuming. Do not clear the history database or rename evidence to force a retry.

## Build and deployment checks

Native development packages include a pinned rclone helper and license. The packaged application requires that helper and will not substitute a PATH executable. Source deployments use rclone on a trusted PATH. No engine download occurs at application startup.

Use the Windows AMD64 development ZIP inside the GitHub Actions artifact. Check the inner ZIP against its accompanying SHA-256, extract it and keep the portable executable in its final location before registering a task. Development builds have not been independently qualified for evidence handling. The Linux build uses the Ubuntu 24.04 runner for compatibility with systems that have an older glibc than the latest Ubuntu runner.

The build host needs GnuPG to verify the pinned release signature and archive SHA-256. For an offline build, set `FORENSICPACK_RCLONE_RELEASE_DIR` to a directory containing the pinned platform ZIP and original signed `SHA256SUMS`. Run the build script for the intended platform. The `transfer-engine --require-bundled` command checks the installed helper and license without connecting to a remote. Use its exit status for a windowed executable.
