# ForensicPack v2.6.0

Developed by [github.com/w617](https://github.com/w617) · [MIT License](https://github.com/w617/ForensicPack/blob/v2.6.0/LICENSE.txt)

## What's new

- **Drive Health Center** checks source and destination drives before packaging. Review available SMART data, wear, temperature and previous readings. Critical findings stop packaging by default. Unknown readings stay visible.
- **Dashboard** separates the original verification result from later rechecks. Filter runs as you type, open a result in history or expand the system charts.
- **Packaging** shows paths, drive warnings and the action on originals before you start. Skip and Cancel now work during verification.
- **Settings** includes light and dark themes, the developer and repository links, and the complete MIT license offline.

## Windows installation

1. Download `ForensicPack-v2.6.0-windows.zip` and its matching checksum and signature. [Verify the download](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/RELEASE_ARTIFACT_POLICY.md#verify-a-download) with a previously trusted release key.
2. Extract the complete ZIP into a new folder. Keep your existing installation, history, credentials and receipts until you have tested recovery.
3. Start `Portable\ForensicPackPortable.exe` for standard use. Keep its path stable for scheduled jobs.

| Other tasks | Executable |
| --- | --- |
| Administrator desktop | `ForensicPack.exe` with its adjacent `_internal` folder |
| Independent verification | `ForensicPackVerifier\ForensicPackVerifier.exe` with its runtime folder |

The detached signature covers the ZIP checksum and filename. Windows Authenticode signing is separate.

## Before using evidence

Test packaging and independent recovery on disposable data. Drive checks use read-only queries. Write blockers, bridges and remote storage can hide health data. Continue to use validated write protection. See [Drive Health Center](https://github.com/w617/ForensicPack/blob/v2.6.0/docs/OPERATOR_GUIDE.md#drive-health-center) for thresholds and limitations.
