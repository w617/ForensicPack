# Development and builds

Run the commands below from the repository root. Use a virtual environment and a disposable application profile for testing. Python 3.10 and later are supported by the source. The standard CI matrix covers 3.10 through 3.13. The desktop needs Tk and a display.

## Set up locally

```sh
python -m pip install -r src/requirements-dev.txt -r src/requirements-codecs.txt
python src/forensicpack.py validate-installation
python src/forensicpack.py gui
```

| Component | When needed |
| --- | --- |
| [Development requirements](../src/requirements-dev.txt) | Source tests, PyInstaller, reporting and the Python 7z reader |
| [Codec requirements](../src/requirements-codecs.txt) | Zstandard and BLAKE3 |
| [Token requirements](../src/requirements-token.txt) | PKCS#11 support and the full native packaging workflow |
| External 7-Zip | Normal native 7z creation and the native archive tests |
| rclone | Saved remote destinations. Source runs use a trusted executable on PATH. Native packages use their bundled copy. |
| GnuPG | Verifying the pinned rclone distribution on the build host |

Install token support with `python -m pip install -r src/requirements-token.txt` when needed. Token operation also requires the appropriate hardware and driver. Local packaging and verification work without a configured destination or running scheduler.

## Run checks

```sh
python -m pytest -q -rs src
python -m ruff check .
```

Use an interactive display for desktop tests. A missing dependency, display, platform or opt-in environment variable can cause a skip. Record skipped tests with the results. Native 7z tests need an installed 7-Zip executable. To include the 128 MiB split-archive test on a disposable drive, run the following in PowerShell.

```powershell
$env:FORENSICPACK_LARGE_TESTS = "1"
python -m pytest -q src/test_verification_center.py -k large_native
Remove-Item Env:FORENSICPACK_LARGE_TESTS
```

The [main CI workflow](../.github/workflows/ci.yml) runs the platform matrix, lint, type analysis, dependency and static checks, coverage and a packaged Windows launch. The [portable workflow](../.github/workflows/development-portable.yml) builds Windows, Linux and macOS packages. It includes display tests, independent recipient verification, damaged-data rejection and isolated protocol checks. See the [acceptance matrix](VALIDATION.md) for real-device qualification.

## Build Windows executables

Use PowerShell on a Windows build machine. The script recreates `src/.venv-build`, `src/build` and `src/dist`. Keep credentials, case material and anything you need to retain outside these directories.

```powershell
.\src\scripts\build_windows.ps1 -IncludePortable
```

| Build output under `src/dist` | Purpose |
| --- | --- |
| `ForensicPack/ForensicPack.exe` | Administrator desktop with its runtime folder |
| `ForensicPackPortable.exe` | Standard-user executable for desktop use and per-user scheduling |
| `ForensicPackVerifier/ForensicPackVerifier.exe` | Recipient verifier with its runtime folder |

Omitting `-IncludePortable` builds the administrator desktop alone. The release workflow assembles the final ZIP, placing the portable executable in a `Portable` subfolder. Keep [ForensicPack.spec](../src/ForensicPack.spec) under version control. The other two specs are generated at build time.

For an offline build, stage the required Python packages locally and point `FORENSICPACK_RCLONE_RELEASE_DIR` at the pinned platform ZIP and original signed `SHA256SUMS`. See [transfer engine setup](TRANSFERS_AND_SCHEDULING.md#build-and-deployment-checks), [code signing](CODE_SIGNING.md) and the [release process](RELEASE_ARTIFACT_POLICY.md).
