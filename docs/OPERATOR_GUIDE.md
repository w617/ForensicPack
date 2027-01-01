# Packaging and verification

Start with a disposable copy of a small case and record a known SHA-256 value. Use separate folders for source, output, application data and verification scratch space. Keep the originals until an independent restore and the applicable retention review are complete.

## Package a case

1. From **Dashboard**, choose **New package**. Browse for a source or use the evidence browser to queue items. Review the source, destination, exclusions and case identifiers. Saved queues can contain sensitive paths.
2. Choose an archive format. For a first trial, select ZIP with member verification and SHA-256 enabled. Leave source deletion off. Review the free space estimate. A dry run can check the inventory without creating a package.
3. Start packaging. Keep the source stable throughout the scan and readback. Packaging operates on live files and cannot provide a filesystem snapshot.
4. Review the session report, scan issues, warnings and member verification outcome. The **Open** menu contains **Last report** and **Metadata folder**.
5. Reverify a copy from the delivery location. Confirm that the source remains available and its independently measured digest is unchanged.

Use **F1** on a field or open **Field help** for offline guidance. The elevated Windows desktop may reject drag-and-drop from ordinary Explorer. Use the internal browser or browse controls in that case.

## Review a run

The **Dashboard** links to the developer's GitHub profile and the ForensicPack repository. Both links open in your browser only when selected. Open **Settings** in the sidebar to change the theme or read and copy the MIT license offline.

On **Dashboard**, press **Ctrl+F** (**Cmd+F** on macOS) to find a run. Press **Esc** to clear the search. The document search icon opens ranked full-text results. Select a run and choose **Open in history** to review its verification events. The original outcome stays visible after a failed recheck.

## Drive Health Center

This feature is in development after v2.5.0. In **Packaging**, set both folders and choose **Drive Health Center** to inspect the selected paths. Choose **Drive health** in the sidebar for local inventory. Select a row to review **SMART & wear**, **Device** or **History**. **Limitations** explains the scope of the readings. Changing a packaging folder clears the previous path review.

Pack checks the selected top-level source volumes and the destination before it starts hashing. The desktop shows a preview before confirmation and the engine checks again at startup. A missing destination is checked using its nearest existing parent. A shared disk gets one row with both roles. A folder preview alone can miss separately mounted children. A drive check does not inspect every mount nested inside a case.

| Rating | Interpretation | Default action |
| --- | --- | --- |
| Critical | The drive predicts failure, the OS reports a serious failure, an ATA pre-failure threshold was reached or an NVMe critical warning bit is set. | Stop before packaging. Preserve the source and review the affected device. |
| Warning | A reported error counter, prior failure indication, degraded OS state, low spare capacity, temperature of at least 60 °C or wear of at least 90% needs review. | Show warnings. Block jobs that request source deletion. |
| Unknown | A single local disk could not be identified, or a reliable drive verdict is unavailable. OS health alone can still be displayed. | Show the limitation and allow ordinary packaging. |
| Healthy | An available drive status check reports no predicted failure and no warning indicators were detected. | Continue with the normal integrity checks. |

The temperature and endurance thresholds are conservative review prompts chosen by ForensicPack. Compare readings with the manufacturer's limits. A positive error counter can reflect an older event. A healthy status cannot establish future reliability, evidence integrity or write protection.

### Scope and privacy

- The drive check issues OS queries and optional read-only SMART requests. It never enables SMART, starts a self-test, benchmarks, scans sectors, writes a probe file, changes device settings or requests elevation. Read queries can wake some devices. Continue to use your validated write blocker. Never bypass one to obtain telemetry.
- A blocker, bridge, storage controller, virtual volume, network share or permissions restriction may obscure the drive. ForensicPack reports unavailable values as unknown. It does not infer the health of a remote storage array from the workstation's disks.
- On Windows, native storage queries can supply condition and reliability data. Linux uses sysfs and macOS uses diskutil. Optional locally installed smartmontools can supply additional ATA and NVMe measurements. The SMART command requests a standby guard. Unsupported tool versions and devices may yield no additional data. NVMe byte totals represent reported units of 512,000 bytes. Vendor-specific ATA write counts with uncertain units remain unknown.
- Standalone reviews create no history, destination folder or report file. **Copy summary** and **Copy JSON** export the displayed review through the clipboard. The Device tab can show serial numbers. Exports omit the serial and the internal matching key. Review other identifiers before sharing.
- Ordinary packaging keeps current drive findings in private session reports and enabled job audit logs. The JSON report carries the current measurements. Each completed non-dry session can add one observation per identifiable disk to the workstation's existing history database. The comparison view uses the last 32 observations per matching serial, model and capacity. The local lookup key is a digest. Ambiguous identifiers in one review and USB enclosures lacking a drive-reported serial are excluded. A drive number alone never links history across sessions.
- Health checks are independent of the separate **Run Diagnostics**, storage benchmark and remote **Test destination** operations. Those can write test files. Packaging itself still writes archives and application records. Keep the application profile outside evidence folders and leave source deletion off.

### Review drives from the command line

The following commands print JSON to standard output. The second command examines just the two paths. The third also omits history and returns exit code 2 if any drive lacks a healthy rating.

```sh
python src/forensicpack.py drive-health
python src/forensicpack.py drive-health --source ./intake --output ./delivery
python src/forensicpack.py drive-health --source ./intake --output ./delivery --current-only --strict
```

For `pack`, the default `--drive-health-policy stop-on-critical` checks both roles even with `--no-preflight` (space estimate only). Use `require-healthy` to stop on a warning or unknown verdict as well. An explicit `warn` policy allows a source-retaining run after critical alerts. A warning or critical alert always blocks a request to delete originals. Recovery checks again and retains a stricter policy, but never carries a warning-only override forward. A successful archive hash or content verification does not clear a drive alert.

## Select an archive format

| Format | Considerations |
| --- | --- |
| ZIP | Supports Smart and Adaptive ZIP compression. Member readback checks content without unpacking the entire archive to disk. |
| TAR.GZ, TAR.BZ2, TAR.ZST | Streamed member checks. TAR.ZST requires the Zstandard codec. |
| 7z | Supports passwords and split volumes. Normal desktop creation uses external 7-Zip. The Windows release excludes `7z.exe`. Protected scheduled jobs use the bundled Python 7z library. |

For ordinary 7z verification, **Verification temporary folder** or `--verify-temp-dir` selects existing scratch storage outside the source and destination. Leave it blank for the system temporary folder. Allow space for the inventoried contents plus the larger of 10% or 64 MiB. The application tracks reservations within one process. Other processes can still consume the space. A crash can leave extracted files behind. Treat the scratch area as sensitive.

Native 7z creation uses an explicit file list. Newline, carriage return and NUL cannot safely represent a name there. For single-volume 7z, `pack --stream-7z` supports member hashing without extracting to disk. It requires `py7zr`, member verification and source retention. Keep all parts of a split archive together. Use `--ask-password` for encrypted archives to keep the password out of process arguments.

## Find the records

For a normal packaging session, the destination contains the deliverable archive or split volumes. ForensicPack keeps the supporting records under the application data root. On Windows this defaults to `%LOCALAPPDATA%\ForensicPack`. An isolated profile can use `FORENSICPACK_APPDATA`. Set it before launching. Keep it outside intake and output folders.

| Location under the application data root | What to retain |
| --- | --- |
| `history.db` | Searchable run history, verification events and local workflow records |
| `forensicpack_state.db` | Default resume state, unless a custom database is configured |
| `Cases\<destination>-<identifier>\Runs\<run-id>` | Original attempt log, manifests, checksums and other enabled sidecars |
| `Cases\<destination>-<identifier>\History` | Preserved older metadata when applicable |
| `Cases\<destination>-<identifier>` | Session reports and compatibility copies of the latest completed records |

The workspace identifier uses the resolved destination path. For a failed attempt follow the audit path in the report. The latest completed copy may describe a different attempt. Historical metadata cannot recover archive bytes replaced by a rebuild.

Case names, source paths and reports can remain readable even with encrypted archives. Restrict application data, credentials, external trust files and backups to the intended accounts. Preserve independently trusted keys or manifest digests for the recipient. See [scheduled packaging](TRANSFERS_AND_SCHEDULING.md) for password files, signing keys and saved connection settings.

## Choose the right check

| Check | What it establishes |
| --- | --- |
| Package member verification | Compares the SHA-256 of each archived member to the source inventory. Review omissions and warnings separately. |
| `verify` | Tests archive structure and checks available checksum sidecars. A structural pass alone cannot confirm every source file was included. |
| `reverify` | Uses an indexed run to check retained records, archive volumes, structure and member content at the selected location. Original source files are unnecessary. |
| `transfer-verify` | Copies data and compares the transferred bytes using the selected hash. |
| `verify-records` | Checks the exported inventory and optionally the supplied archive volumes. Authenticate signatures or digests separately. |
| `check-release` | Checks the software download using the signed checksum and an independently trusted release key. |

In **Job history**, find the original run and choose **Reverify**. Select the current archive folder. Reverification creates a separate result and preserves the original outcome. Imported historical runs still need verification. An interrupted run can remain incomplete.

**Export Records** produces a checked ZIP of the retained documentation. It excludes archive evidence. Session reports can name other items processed together. Review the contents before sharing. Use a new filename for each export.

## Command-line trial

Run these examples from the repository root after [setting up the source environment](DEVELOPMENT.md). Use a disposable input directory containing a case subfolder, a new output directory and a separate delivery folder. Replace `RUN_ID` with the value returned by history. The copy keeps the source folder name, so the delivered archives are in `Delivery/Output`. Use fresh trial folders on repeat runs.

```sh
python src/forensicpack.py pack --source Input --output Output --format zip --hash SHA256 --scan-errors strict --strict-result --report-json --examiner "Training" --case-id DEMO-001 --evidence-id ITEM-1
python src/forensicpack.py verify --input Output --hash SHA256 --report-json
python src/forensicpack.py transfer-verify --source Output --destination Delivery --hash SHA256 --report transfer-report.json
python src/forensicpack.py history --query DEMO-001
python src/forensicpack.py reverify --run RUN_ID --archive-dir Delivery/Output
python src/forensicpack.py export-records --run RUN_ID --output verification-records.zip
python src/forensicpack.py verify-records --input verification-records.zip --archive-dir Delivery/Output
```

The strict packaging example requires member checks, archive hashes and retained sources. Review any nonzero exit status. Use `history --import-existing` for retained prior runs. Repeat `--run` when exporting multiple records.

## Same-folder output, resume and deletion

When a populated folder is both source and destination, ForensicPack excludes recognized generated items. These include prior archives associated with sibling sources, split volumes, manifests, audit logs, reports, checksum sidecars, partial files and legacy `_ForensicPack_Metadata` folders. A standalone archive or unrelated PEM, SIG or JSON file can itself be evidence. Review the planned inventory before continuing.

**Resume** rechecks the manifest digest, expected path, complete volume set, archive hashes and current source hashes. Changed inputs, incomplete records or an old job without the required digest can require rebuilding. **Skip Existing** cannot override these checks. Allow time for a full readback.

**Delete Source** is an optional advanced operation. A complete scan, verified member hashes, a warning-free result and a fresh source check are required. A file can still change after inspection. Keep source deletion off while validating the workflow. After interruption, inspect the audit and source retirement records before taking further action.

For remote copies, use the [transfer recovery procedure](TRANSFERS_AND_SCHEDULING.md#review-an-interrupted-upload). Test restores and media handling with the [acceptance matrix](VALIDATION.md).
