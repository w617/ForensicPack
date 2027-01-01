# Releases and download verification

[GitHub Releases](https://github.com/w617/ForensicPack/releases) is the distribution channel for published Windows builds. [Latest](https://github.com/w617/ForensicPack/releases/latest) points to the current public release. The version in a development branch can be newer. A draft is visible to repository collaborators with write access. A workflow artifact is a build output and can expire.

## Verify a download

1. Obtain the Windows ZIP, the matching `.zip.sha256` file and, when supplied, the matching `.zip.sha256.sig` file. Preserve the exact filenames and put them in the same directory. The CycloneDX file describes the Python build environment.
2. Compare the ZIP digest and filename against the SHA-256 sidecar. In the PowerShell example, substitute the exact release filename.
3. Verify a signed checksum with an independently trusted release key and a previously trusted verifier. The key supplied next to a download is a reference. An untrusted bundle cannot authenticate itself.
4. Stop on a mismatch or unexpected signature status. Extract the complete verified ZIP into a new directory. Follow the release-specific installation instructions.

```powershell
$archive = "ForensicPack-v2.6.0-windows.zip"
$expected = (Get-Content -LiteralPath "$archive.sha256" -Raw).Trim()
$actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
if ($expected -ne "$actual  $archive") { throw "Archive digest or filename mismatch" }
& "C:\Trusted\ForensicPackVerifier.exe" check-release --archive $archive --trusted-public-key "C:\Trusted\release-signing.pem"
if ($LASTEXITCODE -ne 0) { throw "Release signature verification failed" }
```

The signature covers the exact bytes of the checksum file. A matching checksum alone cannot authenticate a publisher. Windows Authenticode and macOS signing or notarization are separate [qualification steps](CODE_SIGNING.md).

## Maintainer workflow

- Track source, tests, build recipes, licenses and public keys in Git. Keep compiled runtimes, CI bundles, generated checksum lists, private credentials and case data out of the source tree. Preserve prior builds through their releases and Git history.
- Use [release_version.txt](../src/release_version.txt) for the application version. Keep the [fallback](../src/app_metadata.py), [release notes](../RELEASE_NOTES.md) and [changelog](../CHANGELOG.md) aligned. The [Windows version generator](../src/scripts/windows_version.py) reads the same version for all three executables.
- Run the [source and native checks](DEVELOPMENT.md). The [Windows workflow](../.github/workflows/release-windows.yml) on a matching `release/vX.Y.Z` branch stages a draft when a push changes the release version or release notes. Check the target commit, filenames, checksums, signature status, SBOM and extracted launchers before publishing.
- Integrating code or release metadata into `main` does not publish a release. Publication is restricted to matching version tags; a manual run on a matching version branch stages a draft. Confirm the intended target and avoid rerunning an already published tag. Keep release maintenance separate from unrelated integration work.

The [validation guide](VALIDATION.md) covers qualification on representative systems and media.
