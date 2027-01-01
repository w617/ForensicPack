# ForensicPack v2.5.0

This release adds managed transfers and scheduled packaging to the desktop. Local packaging, verification and recovery remain available offline. Opening Transfers or Scheduler starts no remote operation.

## Windows installation

Download `ForensicPack-v2.5.0-windows.zip` and the adjacent SHA-256 file. Check the digest before extraction. If a detached signature is supplied, verify it against an independently trusted copy of the release public key. A release checksum signature covers the ZIP digest and filename. It does not provide Windows Authenticode signing.

Extract the complete ZIP to a new folder. Keep the previous installation, case history, credentials, manifests and receipts until you have tested recovery.

| Task | Executable |
| --- | --- |
| Standard-user desktop and scheduled jobs | `Portable\ForensicPackPortable.exe` |
| Administrator desktop | `ForensicPack.exe` alongside `_internal` |
| Independent recipient verification | `ForensicPackVerifier\ForensicPackVerifier.exe` alongside its runtime folder |

Use a stable path for the portable executable. Review any existing scheduled task before changing its target. Installing the files does not register a task or start unattended uploads.

## Changes since v2.4.0

- The desktop brings packaging, evidence browsing, custody events, verification, transfer history and scheduled jobs into one workspace. Generated details are read-only. Optional form fields activate when their settings apply.
- Save SFTP, S3, explicit or implicit FTPS and FTP destinations. Plain FTP exposes credentials and contents and requires explicit approval. Use a protected protocol whenever available.
- **Test connection** checks listing access. **Test destination** asks before uploading 16 KiB of synthetic data, compares the downloaded SHA-256 and reports cleanup separately. **View result** shows the tested path, digests and UTC time. Scheduler displays the latest result for that profile.
- Watch folders can produce encrypted 7z archives and signed manifests with separate credentials. Review capacity, protection and transfer settings before enabling a job. Scheduled reports link to interrupted deliveries for verification and recovery.
- The Windows package includes the transfer engine and a standalone verifier. The application and Windows file properties report the same release number.

## Before operational use

Test a disposable case under the intended scheduler account and restore it independently. A successful destination check does not establish storage capacity or permanent erasure. Retention policies, versioning or an interrupted process may leave test data behind. Keep external credentials, application history and readable metadata protected.

See the [transfer and scheduling guide](https://github.com/w617/ForensicPack/blob/v2.5.0/docs/TRANSFERS_AND_SCHEDULING.md) for setup, recovery and cleanup instructions.
