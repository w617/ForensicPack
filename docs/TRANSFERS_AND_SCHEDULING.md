# Transfers and scheduled packaging

ForensicPack works offline with local packaging, verification and history. Network access starts when an operator tests a connection, requests a remote operation or enables a job with a remote destination and a scheduler processes it. Opening Transfers or Scheduler does not contact an endpoint.

For a one-time handoff between two development builds, see [Direct transfer](DIRECT_TRANSFER.md). Select **Start receiver** to listen on the receiving computer. Select **Send package** and confirm the target on the sending computer.

## Set up a destination

1. Open **Transfers → New connection**. Give the connection a unique name with 2–40 letters, digits, dashes or underscores. Start with a letter. The name becomes read-only after saving.
2. Select the protocol and use **Browse…** to choose external credential and trust files for the intended operating system account. Changing protocols clears these paths. Restrict access to that account. Keep credentials and trust files outside evidence, output and watched directories. Keep application data separate from both input and output.
3. Enter the destination as a relative folder or bucket/prefix. Use letters, digits, periods, dashes, underscores and forward slashes. Omit leading or trailing slashes.
4. Leave **Limit speed** off for unrestricted transfers or enable it and enter a positive whole number of MiB/s per copy. Select zero to five extra attempts for an individual copy. A failed integrity check requires review.
5. Save the connection. **Test connection** performs a read-only listing. **Test destination** asks permission to write and read back generated data. Use a disposable package for a full recovery trial before moving case data.

| Protocol | Required settings | Trust and credential handling |
| --- | --- | --- |
| SFTP | Host, port 22 by default, SSH user, private key and known hosts file | Use a key that the scheduled account can use without a prompt. Verify the server fingerprint independently before adding it to known hosts. Remote shell execution is disabled. |
| S3 | Bucket/prefix, region, shared credentials file and profile name | Use a standard AWS shared credentials file with an access key ID and secret key in the named section. Leave **Custom endpoint** off for AWS. Enable it for an S3-compatible appliance and supply an HTTPS origin with a trusted certificate. |
| FTPS, explicit | Host, port 21 by default, FTP user, password file and remote folder | Upgrades with AUTH TLS before login. A refused upgrade or invalid certificate stops the connection. |
| FTPS, implicit | Host, port 990 by default, FTP user, password file and remote folder | Starts TLS immediately. Both FTPS modes verify the server certificate and protect control and data connections. |
| FTP, unencrypted | Host, port 21 by default, FTP user, password file and remote folder | Anyone able to observe this traffic can read the login and files. Use only on an isolated network where the operator has explicitly accepted that risk. |

Saved connections retain file paths, settings and a fingerprint. Keep credentials protected at their original locations. The connection editor does not copy key contents into history. Rotate credentials or host trust by independently reviewing the replacement, editing the connection and saving it again. Create a new schedule for any changed fingerprint. **Remove** drops the saved reference and leaves files and remote objects intact.

## Configure FTP or FTPS

1. Under **Transfers → New connection**, select **ftps** for an FTP server that supports TLS. Choose the TLS mode specified by the server administrator. Selecting a mode supplies the usual port. Enable **Custom port** only for a nonstandard port. Turning it off restores the default for the selected mode. Use the server name in its certificate. For a private CA, arrange trust through the workstation's approved certificate store before testing.
2. Enter the host without a URL scheme, the FTP username and a relative remote folder. For example, use `archive.example.test` and `training/incoming`. The receiver must support passive transfers. The upload account needs permission to list, create transfer directories, write and read back objects. Some receivers also need permission to rename temporary objects.
3. Next to **Password file**, choose **Create…**. Pick a new path in a restricted folder and enter the password at the masked prompt. Existing files will not be overwritten. **Browse…** accepts a file containing one rclone-obscured password. This format is reversible. Protect the file like the original password. On Windows, restrict the directory's access permissions to the intended account. The helper receives the token through its process environment. Keep the workstation and operating system account trusted.
4. Choose **Save connection**, then **Test connection**. Use **Test destination** once the receiver is ready for synthetic data. FTPS never falls back to FTP. If a certificate or TLS negotiation fails, check the trust chain, server name, mode and port. The server must accept PBSZ 0 and PROT P to protect the data channel. A control-only TLS server is incompatible.

**Plain FTP exposes credentials and contents.** Selecting **ftp** requires confirmation when saving, testing and transferring. Scheduling an automatic plaintext upload requires a separate approval for that job. SHA-256 readback detects a changed copy at verification time. It cannot provide confidentiality or authenticate a plaintext FTP server.

Use **Transfers** for saved connections. The existing dedicated rclone configuration forms in **Operations center → All operations** continue to accept SFTP and S3. Saved FTP and FTPS connections also work with the `transfer` command and watched-folder schedules.

## Test a destination before sending evidence

1. Select the saved connection in **Transfers**. Check the host or endpoint and the folder or bucket prefix. Use the account that will send the package. If the destination retains every object or automatically ingests new files, clear the test with the receiver first.
2. Choose **Test destination**. Review the destination and confirm the write. The command uses a fresh 16 KiB file with random data. It has no case or package input. It checks list access first and records the intended path locally before uploading to `forensicpack-test-<random id>/probe.bin` beneath the selected destination.
3. Choose **View result** to see the UTC time, destination, test path, connection fingerprint and available SHA-256 values. A successful check requires matching length and SHA-256 on readback. ForensicPack reads the test file again before deleting that single object, removes the empty test folder where applicable and checks the visible path is gone.
4. If verification fails or cleanup is uncertain, inspect the recorded path with the receiver. A matching hash and a cleanup failure can occur together. An interruption can also leave a partial file. Follow local retention procedures. Opening the result or running another test never retries cleanup of a previous attempt.

| Result | Operator action |
| --- | --- |
| SHA-256 matched, test file removed | Confirm the destination and time. Proceed to the package recovery trial. |
| SHA-256 matched, check for a remaining file | Review delete permissions and retention. Do not relax an evidence retention policy to clear the warning. |
| Readback not verified or incomplete | Inspect the failure stage and test path before trying again. If the list check failed, no upload was attempted. |
| Stale | Review the saved connection and credential or trust files, then retest. A missing file or a network path that cannot be checked offline can also cause this result. |

Results are local diagnostics, separate from case history, transfer receipts and chain of custody. **Refresh** reloads the latest result and checks the local connection details. The test measures access at the recorded time. It cannot establish available capacity, scheduled-account access under another identity, or recovery of a complete archive. Remote operations are separate requests. Avoid concurrent changes to a test path. Versioning, object lock and backups can retain data after the visible object disappears.

**After a crash**, check the recorded remote path and the interrupted account's private temporary directory. Normal exits clear local staging. Forced termination can leave an `fp-destination-*` or `fp-probe-*` folder with generated data and an `fp-connection-*` folder containing connection settings and file references. Treat these as sensitive. Confirm the process and helper have stopped and identify the specific attempt before applying your cleanup policy. Avoid bulk deletion.

## Send and recover a package

1. Select a connection and search by case, evidence ID, item or run ID. ForensicPack checks the original packaging result and latest recorded recheck before a managed upload.
2. Select **Send package** and confirm the case and destination. Optional 64 MiB checkpoints allow interrupted copies to resume. Progress reports the current operation and verified volumes.
3. A completed upload must read back the remote bytes and verify them against the retained SHA-256 digests. Allow for the return traffic and temporary storage. The receiver stores archive objects under generated transfer IDs. Retain the sender's history database, manifests, receipts and recovery information.
4. Select an attempt under **Recent transfers** and choose **Verify copy** or **Restore**. Restore publishes a new directory only after verification. Before **Resume**, stop all previous writers and inspect the interrupted attempt. For checkpointed transfers, export and protect a chunk index and its SHA-256 separately if independent recovery is required.

### Review an interrupted upload

1. Stop the previous runner and confirm all associated writers, including rclone, have stopped. A helper can still be finishing a remote rename after the desktop exits. A temporary `.partial` file is not a verified object. Inspect the receiver and **Scheduler → Reports** before acknowledging a stopped job. Acknowledgement leaves the schedule paused.
2. In the report for a failed or interrupted watched delivery, choose **Open transfer**. It matches the saved connection, destination, transfer ID, package run and manifest digest against recent history. It never sends anything. If there is no exact match, use the retained ID to review the records and leave the schedule paused.
3. Use **Verify copy** for a read-only check. If the upload was incomplete, select its original send or resume attempt and choose **Resume** after review. The sender keeps the intended object ID and SHA-256 locally before writing a chunk. It reuses matching data, retries an absent object under the same ID and refuses a mismatch or ambiguous read failure. It records a verified checkpoint only after successful readback. Verification alone does not advance a pending checkpoint.
4. Check the verified receipt and perform a test restore. Reconcile the marker and original schedule report separately. Resuming an upload never starts a schedule or erases the interruption from history.

Older attempts may lack this linkage. A remote object written before the earlier client recorded its ID cannot be reliably associated after the fact. Retain the records, inventory the destination and resolve any unreferenced objects under the applicable retention policy. No automatic remote cleanup occurs.

A verified copy records an integrity check at that time. It does not certify signer identity, custody, permanent retention or future availability.

## Schedule packaging

Open **Scheduler → Schedule packaging**. Choose a new name. Use **Browse** to select a watch folder and a separate existing output directory. Enable **Enter folder paths manually** to type or paste paths. Select a frequency and the first run in UTC. Pick a future time within 365 days. A schedule keeps its UTC time when the local clock changes for daylight saving time.

**Choose protection before scheduling.** Existing jobs keep their settings. The default is an unsigned ZIP with SHA-256 verification. Use the dedicated **Schedule packaging** dialog to select either protection or both. The generic Operations form and `watch-once` retain the ordinary ZIP workflow.

| Selection | Package | What to retain |
| --- | --- | --- |
| Neither | ZIP with verified contents | Manifest and independently retained digest |
| Encrypt archive (7z) | 7z with encrypted members and headers | Archive password in an approved protected store, manifest and digest |
| Sign manifest | ZIP with detached manifest signature | Manifest, signature and independently trusted public key |
| Both | Encrypted 7z and a signed manifest | Both sets of recovery material |

**Encryption.** Select a standalone UTF-8 password file with one line of 12–128 printable characters and no surrounding whitespace. Use a strong, unique password. This file contains the actual archive password. It is separate from any rclone FTP password file. Keep a recoverable copy under your organization's key management procedures.

**Signing.** Select an unencrypted RSA private PEM key of at least 2048 bits or EC private PEM key of at least 256 bits. Select the corresponding independently trusted PEM public key. Check its fingerprint separately. ForensicPack pins the public key and verifies the detached signature against it before delivery. This establishes key possession. Personal identity, certificate chain, revocation and trusted time require separate checks.

Keep all three files outside the watched folder, output and application data. Use local files without links. Restrict access to the scheduler account. On Windows, review directory and file ACLs. On POSIX, use owner-only permissions such as `0600` for the private key and password. The public key must have no group or other write permissions. The local history database stores references, a signer fingerprint when applicable, and a separate salted scrypt password verifier for encryption. Protect the database and backups. A missing or altered credential that fails verification pauses the job. Review the change and register a new schedule.

**Review and enable** shows the source, destination, UTC timing, archive protection, transport and available output space where measurable. Before claiming a new protected case the runner checks the output volume against an estimate based on logical file sizes and metadata. Allow extra space for temporary transfer staging and verification. This estimate does not reserve space or measure remote capacity.

For a remote schedule the review also displays the latest local destination test or a notice if no current result is available. Review any warning in **Transfers**. The check is advisory. Enabling a schedule does not initiate a test or require a successful result.

Only archive volumes or chunks go to the saved transfer destination. External manifests, signatures, history, case names, paths and receipts can contain readable metadata. Protect and retain these records separately. Supply the recipient with the exact manifest, detached signature if present and independently trusted verification material. Share the password separately through an approved channel. Never distribute the private signing key. FTPS and SFTP protect the transport. Archive encryption does not protect the FTP login or conceal all metadata.

- Daily and weekly jobs retain the original UTC time. Monthly jobs use the selected day or the last available day in a shorter month, then return to the original day. Missed calendar slots are skipped after the next execution.
- Select **Custom** to edit the interval. Custom intervals run 60 to 31,536,000 seconds after the previous completion.
- **After verification** becomes available when a saved connection exists. Selecting a remote destination enables the optional upload checkpoints. Returning to local storage clears the checkpoint option.
- **Keep locally** is the default. Select a saved destination to upload each newly verified package and require SHA-256 readback. The confirmation names the destination. The existing single-package upload schedule still pauses after each attempt.
- Plain FTP schedules warn that each run exposes credentials and files. A saved FTP connection alone does not authorize a schedule. A missing approval or changed connection pauses the job before packaging.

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

## Use a saved connection from the command line

These source examples assume a saved FTPS connection named `SecureArchive`. Replace the example IDs and paths with the actual values. Run from the source directory. The packaged executable accepts the same arguments.

```sh
python forensicpack.py transfer test --connection SecureArchive
python forensicpack.py transfer test-destination --connection SecureArchive
python forensicpack.py transfer test-history --connection SecureArchive
python forensicpack.py transfer send --connection SecureArchive --run RUN_ID --chunked
python forensicpack.py transfer check --connection SecureArchive --run RUN_ID --transfer-id TRANSFER_ID
python forensicpack.py transfer restore --connection SecureArchive --run RUN_ID --transfer-id TRANSFER_ID --output NEW_FOLDER
python forensicpack.py schedule watch --name Training --watch INBOX OUTPUT --cadence daily --upload-profile SecureArchive --chunked
python forensicpack.py schedule watch --name Protected --watch INBOX OUTPUT --cadence daily --archive-password-file /secure/archive.pass --signing-key /secure/private.pem --trusted-public-key /secure/trusted.pem
python recipient_verify.py --manifest CASE.manifest.json --archive-dir DELIVERY --trusted-public-key /trusted/signer.pem --signature CASE.manifest.json.sig --ask-password
```

`transfer test` only lists the destination. Running `transfer test-destination` authorizes a synthetic upload immediately. It returns a nonzero exit code if the test fails or needs review. `transfer test-history` reads the latest 50 local records by connection name, even if the profile was removed. It takes no plaintext approval flag. None of these commands takes a run ID or transfer ID.

Use `transfer resume` with the same connection, run and transfer ID only after reviewing the interrupted attempt and stopping prior writers. The command requires `--writers-stopped`. Every command that contacts a plaintext FTP connection requires `--allow-plaintext-ftp`. A watched upload takes that flag once when creating its schedule. The runner checks the saved approval on each attempt. Omit this flag for FTPS, SFTP and S3.

The two schedule examples are alternatives. The protected example runs locally. Add `--upload-profile SecureArchive --chunked` to enable an explicit remote handoff. Substitute real paths to the retained files for verification. The verifier prompts for the archive password. Omit `--ask-password` for a signed ZIP. For unsigned archives use an independently trusted `--manifest-sha256` instead of the signature and key flags.

## Validate a new installation

1. Start with an empty watch folder and an empty output directory, both separate from application data. Use a test destination and a synthetic file with known contents. Keep operational schedules paused until the trial is complete.
2. Save the marker after the file is closed. Allow at least 60 seconds before the first run. Check **Scheduler → Reports** for the run ID and manifest digest. A remote delivery also needs a verified transfer ID.
3. Match that ID in **Transfers → Recent transfers**, select **Verify copy**, and restore into an empty test location. Compare the original and restored archive SHA-256 values. Confirm the intake file and marker are still present.
4. Allow the next scheduled run to complete with the same marker. Check for a second report with no new deliveries, one local package and one remote upload.

If a delivery fails, the schedule pauses. Check the receiver for incomplete or temporary files. Review any reported size or SHA-256 mismatch before attempting recovery. Confirm the receiver supports protected passive transfers and has enough capacity. A previously claimed folder with an unresolved failure continues to block later deliveries while its marker remains in the watch folder. Reconcile the transfer first. Preserve the original records and archive the affected readiness marker outside the watched directory under the lab's procedure before resuming. Do not clear the history database or rename evidence to force a retry.

## Build and deployment checks

The v2.6.0 Windows package and native development builds include a pinned rclone helper and license. The packaged application requires that helper and will not substitute a PATH executable. Source deployments use rclone on a trusted PATH. No engine download occurs at application startup.

For a published build, [verify the Windows ZIP](RELEASE_ARTIFACT_POLICY.md#verify-a-download), extract it and place `Portable/ForensicPackPortable.exe` at its final location before registering a task. For a development build, verify the inner archive against its matching checksum and locate the portable executable under `dist`. Validate the scheduler account and a disposable recovery trial before operational use.

The build host needs GnuPG to verify the pinned release signature and archive SHA-256. For an offline build, set `FORENSICPACK_RCLONE_RELEASE_DIR` to a directory containing the pinned platform ZIP and original signed `SHA256SUMS`. Run the build script for the intended platform. The `transfer-engine --require-bundled` command checks the installed helper and license without connecting to a remote. Use its exit status for a windowed executable.
