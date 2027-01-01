# Changelog

## 2.6.0 — 01-Jan-2027 — Drive Health Center and desktop redesign

- Check source and destination health before packaging. Show available SMART data, wear, temperature and history. Preserve unknown readings and stop on critical findings by default.
- Add read-only drive checks to the desktop and CLI. Include health findings in session reports.
- Separate initial verification from later rechecks. Improve dashboard search, paging, history and compact layouts.
- Show paths, warnings and the action on originals before packaging. Honor Skip and Cancel during verification.
- Credit [github.com/w617](https://github.com/w617) on the dashboard and in Settings. Include the MIT license offline.

## 2.5.0 — 31-Dec-2026 — Managed delivery and protected scheduled packaging

- Add desktop Transfers and Scheduler views, evidence browsing, custody and performance displays, and conditional editing of optional settings.
- Add managed SFTP, S3, explicit and implicit FTPS and approved plaintext FTP profiles. Bundle the pinned transfer engine.
- Add separate list-only and synthetic destination checks, SHA-256 readback, cleanup reporting, local history and stale-profile detection.
- Add watched-folder encryption, signing, scheduling review, interrupted delivery checkpoints, verification and recovery.
- Include standard-user and administrator Windows launchers and a standalone verifier. Generate Windows version properties from the packaged release number.
- Preserve offline packaging and verification. Existing schedules remain unchanged.

## 2.4.0 — 29-Dec-2026 — Integrity hardening, portable recovery and managed lab

### Forensic integrity
- Export a pinned chunk map (chunk-export) and recover verified archive volumes on a fresh workstation without sender history (chunk-recover), from an offline chunk folder or a trusted remote profile. Optionally verify the manifest, its signature, pinned certificate chain and offline CRLs, and every member before publishing.
- Verify numbered 7z sets without a combined archive: contiguous sequence, exact volume inventory and digests on both sides; gapped, missing, extra or altered volumes are refused.
- Sign retained manifests with an optional PKCS#11 RSA token; bind recovery signatures to retained bytes and validate NTFS companion metadata.
- NTFS companions preserve creation and last-write FILETIME ticks and in-tree hard links; restore builds links between new staged copies and verifies times and link identity before publishing. Windows Python 3.10/3.11 fall back to st_ctime_ns for creation time.
- macOS packaged verifier translates the fixed /var and /tmp system aliases to /private before destination symlink checks.

### Managed lab (optional, offline first)
- Administrator succession: reserve, rotate-admin and recover-admin with a pre-enrolled offline recovery key and replayed signature checks.
- Signed workstation integrity assignments (24-hour validity, station acceptance proof, signed receipts) and an opt-in mutually authenticated TLS lab server with fleet view.
- Administrator-signed policy/audit snapshot export and offline replay (lab-snapshot / lab-verify-snapshot). --station-keys reverifies workstation report, receipt and assignment signatures against separately supplied keys; rotated station keys are supported.
- Windows directory roles preview for SID-based GPO enforcement; optional Windows LabRoles policy on managed hosts.

### Storage automation
- Case-based tiering to labelled hot/warm/cold roots with verified placement, media-label and free-space checks, and failure pauses. No automatic removal, including after retention expiry.
- Mounted replica inventory, scheduled independent scrubs and restore of verified copies; destination isolation for storage tests.
- Verify existing SFTP and S3 replicas without re-upload, resume interrupted uploads with pinned profiles and per-volume readback, and checkpoint optional remote transfers at 64 MiB boundaries.
- Robotic tape library adapter (external mtx): status, barcode-checked load and reconciliation with a movement journal and no automatic retry.
- Desktop storage health: replica health table, alerts-only filter, capacity readout, three-step chunk recovery wizard and storage activity shortcuts.

### Desktop, scheduling and packaging
- UTC calendar and date-based scheduling; focused Operations forms, masked token PIN and encrypted delivery prompts.
- Native Debian .deb and tarball builds with signed checksum verification; optional per-user native scheduler plan/status/register; native build acceptance in CI.
- CI development builds for Windows, Linux and macOS include the standalone recipient verifier.

## 2.3.5 — 09-Dec-2026 — Intelligent live performance

- Preserve configured job/hash maxima and conservative volume-based job limits; serialize 7z extraction-verification packaging. Bound aggregate file hashing across jobs and 7z creation threads at launch.
- Monitor system CPU, memory and disk rates, free destination/scratch capacity and active workers. Low memory, low headroom or stale telemetry throttles new jobs and hashes.
- Optional Windows idle-triggered Turbo with configurable inactivity threshold and automatic Balanced return. Manual mode disables auto-switching.
- Cooperative cancellation waits for owned workers and subprocesses; remove broad destination glob-deletion and retain unrelated partial files.
- Add Quiet / Balanced / Turbo controls during normal packaging and multi-source intake runs, dynamically limiting new jobs and concurrent source hashes without interrupting active work.
- Apply below-normal / normal / above-normal priority to the application and owned 7-Zip child processes; restore original application priority when the run completes.
- Optional Windows system wake request scoped to packaging, cleared at completion; display may sleep.
- Keep archive settings, integrity checks and retirement policies unchanged. Multi-source intake remains sequential.

## 2.3.4 — 09-Dec-2026 — Integrated evidence browser

- Single administrator executable retained; built-in read-only file browser supports internal multi-item drag-and-drop into the evidence queue and single-folder drop onto Destination.
- List visible drives, navigate accessible absolute folder or UNC paths, and show bounded immediate directory listings off the Tk thread. No automatic processing, file movement, deletion or security bypass.
- Keep Browse and keyboard-accessible Add/Set destination controls; remove dedicated filepath clipboard Paste buttons. Block intake when Verify or Dry Run mode is selected.

## 2.3.3 — 09-Dec-2026

### Multi-source evidence intake

- Dedicated multi-location queue with native TkDnD file/folder drops when running from non-elevated source, browse controls, duplicate/overlap checks, per-item archive presets, reordering, saved queue files and background size/preflight checks.
- Sequential explicit-item packaging using the existing engine with strict scan and SHA-256 verification, source retention, no overwrite/resume and private per-item reports plus aggregate queue report. Windows package bundles TkDnD runtime.

### Native Windows administrator launcher

- Ship one application executable, ForensicPack.exe, with a native requireAdministrator manifest. Retain the accompanying portable runtime folder.
- Verify the sole launcher and its privilege manifest at build time using hardened XML parsing. Smoke-test the administrator executable on an elevated CI runner; fail rather than silently bypass UAC or skip launch validation.
- Explorer drag-and-drop is disabled in the elevated application. Browse and paste remain available.

### File-lock diagnostics

- Read-only Windows Restart Manager process inspection in Job History and Source Recovery. No forced handle closing, process termination or permission changes.
- Show elevation status and block relaunch while packaging is active.

### Source retirement and lab performance safety

- Serialize destructive source cleanup, record exact per-file removal intents/outcomes in an independent durable journal, and halt further retirement after a failure while packaging continues. Delete only inventoried regular files; remove directories only when empty. Preserve unexpected entries, links, recorded alternate streams and multiple hard links. Exclusive source access remains required.
- Distinguish partial removal from retained-source warnings; record failed path, counts, error and journal in job history and reports. Read-only Source Recovery in Job History; no automatic deletion retry or ACL changes.
- Exclude previous .forensicpack-retired-* folders from normal generated-output-filtered intake.
- Smart ZIP uses fast deflate level 1 for other files; trade-off is potentially larger archives. Report storage savings and archive creation share of runtime.
- Label item-count session ETA as rough, suppress early or failed-job-biased estimates, and show finish date for multi-day jobs.

### Contextual help

- Centralized offline help topics, hover/focus tooltips and keyboard-accessible information buttons.
- Searchable Help Center accessible from the title bar or F1, with selected preset/format/compression descriptions.
- Preset preview before applying settings; corrected explanations of resume, dry run, archive hash policy, metadata and source deletion.
- Contextual help for Job History, verification, replication, performance, hashing and scratch benchmarking.

## 2.3.2 — 08-Dec-2026 — Lab workflow improvements

- Per-job completed-phase timings and throughput in TXT, CSV and JSON session reports, with slowest measured phase (not a hardware diagnosis).
- Verification & Performance Details in Job History shows original result, independent check history, phase metrics and replication records.
- Opt-in synthetic scratch storage benchmark with bounded temporary files and application-data JSON reports; cached read limitations are explicit.
- Manifest-anchored archive replication to one or more destinations, including split volumes, independent destination SHA256 readback, unique delivery folders, cancellation and separate application-data reports. Copies are archive-only; original source evidence is not re-examined.

- Select failed/cancelled packaging jobs from the completion dialog, leaving successful, warning and skipped jobs unselected. Retry preparation disables source deletion, skip-existing and resume; normal preflight remains required.
- Report links receive the exact generated report path from the engine, avoiding stale archive-directory searches. Output writability probes use unique temporary files.

- Smart ZIP (mixed) stores likely already-compressed formats and deflates other files, logs selection counts and bytes, and uses the same full evidence verification as other ZIP modes. Extension selection is heuristic, not file type identification.
- Destination preflight logs source estimate, available bytes, conservative requirement and headroom; 7z scratch sizing reuses the same size scan.

- Large Evidence ZIP (Store) preset for already-compressed containers, with SHA256, source retention, one source-hash worker and conservative automatic concurrency.
- Automatic job concurrency respects the requested cap and uses one worker on shared or unknown volumes, at most two otherwise. Volume identity is not physical disk topology.
- Current-phase ETA instead of extrapolating from the entire job duration, plus live average byte throughput on source hashing, ZIP readback, compression and final archive hashing where byte counts are available.
- ZIP member verification reports bytes rather than file counts; queue warning details and corrected phase labels.


## 2.3.1 — Archive performance and integrity

- Hash finalized archive volumes once per packaging attempt; reuse SHA256 in the manifest and checksum sidecar. Check volume identity, size and timestamps before and after finalization.
- Combine ZIP CRC and member SHA256 checks in one streaming pass when member verification is enabled; reject duplicate member names, check embedded files and preserve cancellation.
- Add cancellable standalone ZIP CRC verification, archive-hash progress, per-phase timing, average archive throughput and explicit job warning logs.
- Preserve source deletion safeguards and independent reverification. File metadata snapshots detect common concurrent changes but are not a substitute for exclusive access to evidence.
- Hardware performance and Windows release validation remain required.


## 2.3.0 — 30-Sep-2026

### Added

- **Exact-inventory 7z creation:** explicit UTF-8 list files, disabled recursion and
  wildcard interpretation, literal filenames, and rejection of filenames that
  cannot be represented safely. Excluded and post-scan files stay outside the archive.
- **Configurable verification storage:** GUI/CLI scratch folder selection,
  preflight capacity checks, per-device reservations within one process, extraction
  and member-verification phases, and cancellation with subprocess reaping and cleanup.
- **Job History & Verification:** persistent per-run index; search, status filters,
  pagination, case/evidence IDs, original outcomes, Open Log, Open Report, and
  import of retained v2.2.2 records. Reports include Run ID.
- **Independent reverification:** retained metadata/audit validation, archive-volume
  hashes, structural tests, and member SHA-256 comparisons at a relocated archive
  folder. Timestamped outcomes leave original packaging records unchanged.
- **Portable records:** multi-run ZIP export with manifests, audit logs, checksums,
  available signatures/certificates, session reports, and reverification reports;
  SHA-256 bundle inventory and recipient-side verification without a history index.
- CLI commands `history`, `reverify`, `export-records`, and `verify-records`;
  `pack --verify-temp-dir` and secure interactive password entry for reverification.

### Reliability and documentation

- Quiet 7-Zip processes remain cancellable; cancelled processes are killed and reaped.
- GUI exit requests cancellation and waits for active packaging/history cleanup.
- Added regression tests for disk-full/disconnected-drive/I/O failures, partial-output
  cleanup, long paths, exact inventory, scratch reservations, history and exports.
- Expanded README with storage sizing, scope of reverification, history import,
  portable-record sharing considerations, and CLI examples.

### Operational notes

- Scratch reservation is inventoried bytes plus max(10%, 64 MiB), coordinated only
  within a single application process. External disk consumers can still exhaust space.
- Reverification compares archives against retained records; it does not re-examine
  the original source or change the original outcome. History retains documentation,
  not overwritten evidence bytes. Imported history is explicitly not reverified.
- Export bundles contain no evidence archives. Session reports may describe other
  cases from the same session. Hash checks establish consistency, not independent
  authenticity; included signature files are not automatically signature-validated.
- Existing v2.2.2 integrity safeguards and archive-only delivery behavior remain.

### Validation

- Local Python 3.12: **125 passed, 20 skipped, 6 existing expected failures**;
  **73.47% coverage**. Skips are display-dependent GUI tests and the opt-in large test.
- Separately passed a real 128 MiB multi-volume 7z round trip and historical
  reverification, with native 7-Zip 26.03.
- Ruff and the configured Bandit security checks pass. Windows/Linux matrix tests,
  Windows GUI tests, packaging, and executable launch are checked by GitHub Actions.
- Injected I/O failures validate application handling; physical disconnection and
  power-loss behavior still require hardware validation.

## 2.2.2 — 30-Sep-2026

### Fixed

1. **Retain source evidence when packaging is incomplete.** Source deletion now
   requires a complete inventory, archived-member SHA-256 verification covering
   every source file, and no unresolved packaging warnings. A fresh inventory
   and SHA-256 readback must also match before deletion is authorized. Disabled
   verification, scan omissions, and changed source files retain the source and
   produce an explicit warning. The audit records the deletion eligibility check.
2. **Remove recursive 7-Zip execution.** Archive creation and structural checking
   receive their runner explicitly rather than replacing the runner globally.
   Passwords are supplied to structural verification. Embedded manifests are
   included in the initial create operation so encrypted and split archives do
   not require a second archive update.
3. **Revalidate resume candidates.** Only completed, warning-free jobs qualify.
   Resume verifies the saved JSON manifest against its digest in SQLite, checks
   the expected archive destination and complete volume set, hashes every archive
   volume, and compares a fresh source inventory and SHA-256 values with the saved
   manifest. Missing, corrupt, changed, incomplete, or legacy records rebuild
   rather than being silently skipped. Resume no longer disables unrelated-output
   collision protection, and enabling Skip Existing cannot bypass resume checks.
4. **Preserve per-run audit history and metadata.** Each packaging attempt gets a
   unique `Runs/<run-id>` workspace containing its audit log and generated
   metadata. Reports and SQLite records point to the original run files. Latest
   successful metadata copies remain in the destination's application-data
   workspace for compatibility. Existing legacy metadata is copied into
   `History/<identifier>` before replacement. AuditLogger refuses an existing log
   path rather than truncating it, and report names include microseconds.
5. **Fail closed on invalid or incomplete member verification.** Invalid 7-Zip
   signatures no longer use a production test-fixture bypass. Missing source
   hashes, duplicate inventory names, and zero/partial member checks cannot be
   reported as a complete verification pass. Synthetic archive fixtures now
   substitute a verifier explicitly within their orchestration tests.

### Release maintenance

- Updated `cryptography` from 48.0.1 to 50.0.1 to resolve dependency-audit findings.
- Bundled the release-version file in Windows builds and verify its contents
  before release packaging. Build scripts now stop on failed dependency installs,
  tests, or PyInstaller execution.

### Compatibility and operational notes

- Delivery folders continue to contain archives only. Run records remain under
  `%LOCALAPPDATA%\ForensicPack\Cases\<destination-name>-<identifier>` on Windows.
- Existing SQLite databases acquire two manifest-validation columns automatically.
  Old jobs without the saved manifest digest require a rebuild before safe resume.
- Resume now reads source and archive bytes for validation; large cases take longer
  than the previous database-only skip. Ordinary packaging adds this source
  readback only when source deletion is requested.
- Historical records preserve what was recorded at the time. They do not preserve
  overwritten archive bytes; a historical checksum can legitimately differ from
  a subsequently rebuilt archive at the same destination.
- Source validation is a point-in-time check, not a filesystem snapshot or lock.
  Packaging remains intended for stable evidence sources.

### Validation

- Added targeted regression coverage for incomplete scans; deletion with disabled
  verification; source additions and changes before cleanup; safe deletion after
  full verification; changed, missing, corrupt, and legacy resume inputs; split
  volume completeness and hashes; collision protection; retained audit history;
  legacy metadata preservation; invalid archive signatures; zero-member checks;
  and nonrecursive 7-Zip execution.
- Native 7-Zip integration coverage exercises plain, encrypted, and split archive
  creation, structural checking, member-hash comparison, and package checksums.
- Full local Python 3.12 suite: **102 passed, 17 skipped, 6 expected failures**.
  The skipped tests require a graphical Tk environment. Existing expected failures
  cover prior metadata-layout and symlink-policy expectations. Ruff checks pass.
- Windows executable validation uses the GitHub Actions build and smoke-launch jobs.
  Release assets include the Windows package, SHA-256 checksum, and CycloneDX SBOM.

## 2.2.1 — 29-Jul-2026

- Fixed checksum paths when archives and application metadata are on different
  Windows drives.
- Recognized prior ForensicPack outputs during rebuild while retaining protection
  against overwriting unrelated archives.

## 2.2.0 — 14-Jul-2026

- Moved generated metadata and resume state to private application data.
- Kept delivery destinations archive-only and simplified the examiner interface.
