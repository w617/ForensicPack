# Filesystems and exceptions

Development branch · [Desktop](../README.md) · [Direct transfer](DIRECT_TRANSFER.md)

## Filesystems

Open **Filesystems**, choose the evidence and destination, then select **Scan**. A scan reads filesystem information and names. It does not create a test file on either volume. Use a write blocker or a verified read-only mount when access times must remain unchanged.

![Filesystem Compatibility Center with synthetic evidence on Linux](images/filesystem-compatibility.png)

| Finding | What to do |
| :-- | :-- |
| Same filename in different folders | Keep the folder paths. Both files are included, even if the hashes match. |
| Case, Unicode, file versus folder, or reserved-name conflict | Review **Name mapping**. Normal packaging blocks the affected job. |
| Long path | Check the restore location. The report flags projected paths from 240 UTF-16 units. |
| FAT32 size limit | Choose 7z with 3 GiB volumes or a destination that supports larger files. The program never changes the split setting for you. |
| Unknown filesystem or unsupported name lookup | Check the mounted volume and driver. Unknown does not establish compatibility. |
| Unreadable item, link or reparse point | Review the exact path. Resolve access outside the source and repeat the scan. No mapped export is possible from an incomplete inventory. |

**Short names** shows the enumerated long name and the actual 8.3 alias when Windows exposes one. An absent alias, unavailable lookup and failed lookup have different statuses. A tilde in a filename does not prove it is an alias. The host assigns aliases on restore. Compare any changes reported during restoration.

### Packaging

Regular packaging checks selected names, inventory, filesystem limits and projected paths. The default scan is strict. Missing selections and ambiguous names stop work. A separate destination keeps files such as `notes.sha256`, `manifest.json` or a ZIP beside a same-named folder in scope. Same-folder jobs can conflict with old outputs. Use a separate destination on a working volume. Review all exclusion records, including any retained retirement workspace.

A rebuild preserves a recognized older archive set in `.fp-preserved-<new-run-id>` beside the new archive. Find it in **Previous archive directory** in the new session report. Use the original manifest to verify the older volumes. The old files may already have been damaged. Unrecognized existing outputs and pending publication leases block replacement. Budget space for both generations.

**Skip existing** requests a structure check only. A skipped job is recorded separately. **Resume** rechecks the recorded package and the source. The command-line option `--scan-errors best-effort` explicitly permits partial inventory. Recorded omissions produce a partial result, a nonzero exit and block source retirement. Standard archives inventory empty directories in the manifest and flag them for review. Use the mapped ZIP workflow if you need explicit empty directory entries.

### Preserve original names and metadata

1. Review **Name mapping** and approve the proposed ZIP only after checking the original and mapped paths. Exporting the plan alone makes no changes.
2. Choose a separate parent folder. The mapped ZIP is an unencrypted logical copy. Keep `mapped.zip` and `index.json` together. Save the displayed index SHA-256 separately in the case record.
3. Use **Preservation** to verify the mapped ZIP against that digest. Restore only into a new folder on a filesystem capable of representing the exact originals. A spelling change or collision stops publication.
4. Use **Capture metadata** for a separate verified companion. Save its own index SHA-256 independently. Keep it with the evidence under the same access restrictions. It may contain sensitive alternate streams and resource forks.

The companion records primary file hashes. Keep the actual primary files or their verified archive. Windows capture requires NTFS and includes named data streams, owner, group and DACL. POSIX capture records host-visible extended attributes, including exposed ACL attributes and macOS resource forks where available. A mount or driver can hide metadata. Restoration of a mapped ZIP restores logical filenames and bytes only. It does not apply permissions, hard-link topology, timestamps or alternate streams. Neither workflow is a disk image.

## Exceptions

Open **Exceptions** to search by path, job, transfer, phase or error code. Filter by severity or status. Select a row for its action, OS code and details. Export matching rows to a new JSON or CSV file. Acknowledgment records the review time and leaves the original event in history.

![Error and Exception Center with synthetic records on Linux](images/error-and-exception.png)

- **Retry file** is available for recorded read errors with a usable file identity. It checks the same original file, writes a separate SHA-256 verified ZIP and keeps the failed job. A changed file requires a fresh review.
- **Pending** can indicate an active transfer or a process that stopped before recording its outcome. **Unconfirmed** means the other endpoint may already have the package. Compare transfer IDs and receipts on both computers before another attempt.
- If local history is unavailable, review the on-screen error and job audit. Transfer attempts require a saved start record. Exception history is an operational log. Preserve the package manifest and separate custody records.

## Command line

Run from the repository root. Replace example paths and the independently recorded digest. Output folders for preservation and retry must be new. Inspect a review report even when the command exits nonzero.

```sh
python src/forensicpack.py fs-review --source evidence --destination delivery --report review.json
python src/forensicpack.py metadata-capture --source evidence --output companion
python src/forensicpack.py metadata-verify --input companion --index-sha256 DIGEST
python src/forensicpack.py mapped-verify --input mapped-copy --index-sha256 DIGEST
python src/forensicpack.py mapped-restore --input mapped-copy --index-sha256 DIGEST --output restored
python src/forensicpack.py exceptions-export --search "Source hashing" --output errors.json
python src/forensicpack.py retry-file --event-id EVENT_ID --output retry
```
