# ForensicPack

Developed by [github.com/w617](https://github.com/w617) · [MIT License](LICENSE.txt)

ForensicPack creates and verifies logical evidence archives. It records source hashes, compares archive members with the inventory, and keeps reports and custody records separate from the delivery folder. Packaging, verification and recovery work offline.

[Download the latest public release](https://github.com/w617/ForensicPack/releases/latest) · [Release notes](RELEASE_NOTES.md) · [Changelog](CHANGELOG.md) · [Build history](https://github.com/w617/ForensicPack/actions/workflows/development-portable.yml)

## Install on Windows

This branch includes development changes since **v2.5.0**. Check the version on the release page before downloading. The Windows ZIP contains the application. GitHub's source archives contain the code.

1. Download the Windows ZIP and its matching `.sha256` file. For a signed release, also download the adjacent `.sha256.sig` file.
2. [Verify the download](docs/RELEASE_ARTIFACT_POLICY.md#verify-a-download) with an independently trusted key before running it.
3. Extract the entire ZIP into a new folder. Keep your previous installation, credentials, case history and receipts until you have tested recovery.

| In the v2.5.0 ZIP | Use |
| --- | --- |
| `Portable\ForensicPackPortable.exe` | Standard-user desktop and per-user scheduling. Keep the executable at a stable path. |
| `ForensicPack.exe` | Administrator desktop. Keep the adjacent `_internal` folder. |
| `ForensicPackVerifier\ForensicPackVerifier.exe` | Independent recipient verification. Keep its runtime folder with it. |

## First package

Use a disposable source with known contents for the first run. Open **Packaging**, select the source and an empty destination, choose ZIP with member verification, and leave source deletion off. Review the result, any scan warnings and the content verification status. In **Job history**, reverify the archive against the retained record.

The archive goes to the selected destination. On Windows, application records normally go under `%LOCALAPPDATA%\ForensicPack`. Use **Packaging → Metadata** to find the records for that destination. Protect those records separately. They may contain readable case details and are needed for later checks.

## Workflows

| Task | Guide |
| --- | --- |
| Review drive condition, SMART readings and automatic packaging checks in development builds | [Drive Health Center](docs/OPERATOR_GUIDE.md#drive-health-center) |
| Choose archive settings, use the CLI, handle split volumes or reverify a moved package | [Packaging and verification](docs/OPERATOR_GUIDE.md) |
| Set up SFTP, S3, FTPS or FTP and test readback with generated data | [Transfers and destination tests](docs/TRANSFERS_AND_SCHEDULING.md) |
| Schedule protected packages, start a runner or recover an interrupted upload | [Scheduling and recovery](docs/TRANSFERS_AND_SCHEDULING.md#schedule-packaging) |
| Evaluate a build on synthetic evidence and record the results | [Acceptance and validation](docs/VALIDATION.md) |
| Configure optional lab coordination | [Lab network](docs/LAB_NETWORK.md) |

**Test connection** lists a remote location. **Test destination** asks before writing a 16 KiB synthetic file, compares the downloaded SHA-256 and reports cleanup separately. Opening Transfers or Scheduler starts no upload. Plain FTP exposes passwords and data. Prefer a protected protocol.

ForensicPack handles logical files. Archives have format-specific metadata limits and cannot substitute for a physical disk image. Validate the intended format, recovery path and storage environment before operational use.

## Run from source

Use Python 3.10 or later with Tk. From the repository root in a fresh virtual environment, install the development dependencies and run the built-in synthetic checks.

```sh
python -m pip install -r src/requirements-dev.txt -r src/requirements-codecs.txt
python src/forensicpack.py validate-installation
python src/forensicpack.py gui
```

For command-line use, run `python src/forensicpack.py --help`. See the [developer guide](docs/DEVELOPMENT.md) for optional dependencies, offline builds, tests and Windows packaging.

[Architecture](docs/ARCHITECTURE.md) · [Implementation progress](FORENSICPACK_PROGRESS.md) · [Release process](docs/RELEASE_ARTIFACT_POLICY.md)
