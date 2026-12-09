# ForensicPack v2.3.3

A usability, evidence-retirement safety and Windows administration update.

## New features

- **One Windows launcher:** ForensicPack.exe requests administrator privileges via native Windows UAC. The portable runtime folder remains required. The alternate standard executable is not shipped.
- **Multi-source evidence queue:** browse for files and folders from different locations, reorder items, choose per-item archive presets, save/load queue definitions, review estimated size and storage capacity, and run sequential packaging. Queue mode requires SHA-256 member verification, strict scanning, source retention and a fresh archive destination. Saved queues contain source paths; they do not store passwords.
- **Source retirement:** serialize cleanup, revalidate verified source content and archive identity, record per-file removal intents and outcomes in a separate journal, report partial removal accurately, and halt later retirement in the same session after a cleanup failure. Unexpected files are not recursively deleted.
- **Source Recovery and Inspect File Lock:** review retirement records, exact failed paths and read-only permission hints; Windows Restart Manager reports available file-use information. No automatic process termination, ACL modification, foreign handle closure or deletion retries.
- **Offline Help Center:** F1, contextual information buttons, hover/focus explanations and preset previews.
- **Faster Smart ZIP:** store likely compressed files and use level-1 deflate for other files. Compression ratios may be lower; no workstation speedup is asserted.
- **Reporting:** source-retirement status, counts, journal and failed path; storage saved percentage and archive creation share of job time; rough session ETA and finish date.

## Validation and limitations

The functional commit passed Windows/Linux Python 3.10–3.13 regression jobs, CLI smoke tests, coverage, static security scan, dependency audit and Windows packaged executable build/administrator startup smoke test. The Windows build recorded 176 passed tests, 2 skipped and 7 expected failures. Advisory MyPy analysis still reported 14 errors and is not a clean type check. The release workflow performs a separate build.

Ordinary Explorer drag-and-drop is disabled in elevated mode; use Browse Files, Add Folder or path paste. Elevation does not bypass exclusive file-sharing locks, and Restart Manager may not identify every holder. Close the relevant application normally and recheck. Do not alter security settings or forcibly release evidence handles.

Source retirement is destructive and requires exclusive access to the source. Metadata checks cannot eliminate concurrent filesystem races. A retirement halt applies to the current session, not a persistent global hold. Read-only recovery is not automatic rollback. ForensicPack archives are not bit-for-bit disk images. Keep source deletion disabled until your lab validates the workflow on disposable test data. Physical-media, long-duration and real-world lock/recovery testing remain outstanding.

## Upgrade

Extract the full Windows ZIP into a new directory and launch ForensicPack.exe. Preserve the accompanying runtime files, existing archives, evidence and application-data records. Confirm any UAC request through the normal Windows prompt. Verify the release ZIP against the supplied SHA-256 checksum.

## Release assets

- ForensicPack-v2.3.3-windows.zip
- ForensicPack-v2.3.3-windows.zip.sha256
- ForensicPack-v2.3.3-sbom.cdx.json
