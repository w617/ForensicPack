# Windows Code Signing

ForensicPack intentionally does not store signing certificates, private keys, certificate passwords, or signing-service credentials in the repository.

The Windows build script accepts an approved external signing hook:

```powershell
.\src\scripts\build_windows.ps1 -SigningScript C:\SecureBuild\Sign-ForensicPack.ps1
```

The hook receives the absolute path to `ForensicPack.exe` as its first argument. It should:

1. Sign the executable with the agency or publisher certificate.
2. Use SHA-256 for the file digest.
3. Apply an RFC 3161 trusted timestamp.
4. Verify the completed signature.
5. Return a nonzero exit code if signing or verification fails.

Example hook structure:

```powershell
param([Parameter(Mandatory=$true)][string]$ExecutablePath)

$signTool = "C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe"
$certificatePath = $env:FORENSICPACK_SIGNING_CERT_PATH
$certificatePassword = $env:FORENSICPACK_SIGNING_CERT_PASSWORD

& $signTool sign /fd SHA256 /td SHA256 /tr "https://timestamp.digicert.com" `
    /f $certificatePath /p $certificatePassword $ExecutablePath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $signTool verify /pa /v $ExecutablePath
exit $LASTEXITCODE
```

Store certificate material in a protected secret store, hardware token, managed signing service, or secured CI runner. Do not add it to Git, build artifacts, logs, or issue attachments.

## Native qualification and signed bundle checksums

Use a clean build directory containing only the intended binaries, dependencies and public notices. Never put signing keys, profiles or case data there. Development CI does not sign, install or notarize automatically.

* Windows operators can run `python scripts/qualify_native.py dist --signtool ABSOLUTE_PATH --thumbprint CERT_THUMBPRINT` from src to verify the three launchers. Only `--sign-with-timestamp HTTPS_URL` requests signing. SignTool selects the certificate by thumbprint. File and timestamp digests use SHA-256. Use a trusted Windows SDK and a provisioned signing certificate.
* On macOS build both PyInstaller targets with an approved Developer ID and hardened runtime. Use `python scripts/qualify_native.py dist --team TEAM_ID` to check identity, signatures, stapling and Gatekeeper. Adding `--submit-with-profile KEYCHAIN_PROFILE` explicitly uploads the clean dist directory to Apple, waits for acceptance and staples the app. Use an authorized account and a dedicated staging folder. Never submit evidence. The verifier remains a standalone binary and its notarization is separate from app stapling.
* After native qualification, run check_native.py and package_native.py as in the development workflow. On Debian-compatible Linux the package builder also emits a development .deb when dpkg-deb is available. It exercises an unprivileged extraction, including both launchers and a synthetic case round trip. It does not install software.
* On a trusted release workstation, use `sign-release --archive BUNDLE --signing-key PRIVATE_PEM --trusted-public-key PUBLIC_PEM` to sign the adjacent SHA-256 file. This requires the original bundle name and creates a new .sha256.sig. Verify all three files with an independently installed ForensicPackVerifier using `check-release --archive BUNDLE --trusted-public-key PUBLIC_PEM` before opening the downloaded software. A verifier inside an untrusted download cannot establish trust in its own release.

The Windows release workflow signs the published ZIP checksum automatically when the repository secret `RELEASE_SIGNING_KEY_B64` is configured (base64 of a PKCS#8 EC private key). The matching public key is committed at `release-keys/release-signing.pem` and published with each release as `release-signing.pem`. Recipients should obtain that public key through an independent channel and verify the downloaded archive before opening it:

```powershell
ForensicPackVerifier.exe check-release --archive ForensicPack-vX.Y.Z-windows.zip --trusted-public-key release-signing.pem
```

The check reads the adjacent `.sha256` and `.sha256.sig`, requires the archive digest to equal the checksum line, and reports the signer fingerprint. The release checksum file uses the `HASH  name` (two-space) form required by `release_integrity`. Rotate the key pair by replacing the secret, committing the new public key and recording the change in the release notes.

## Per-user scheduler

Review `scheduler-service plan` from a stable native installation first. `status` queries the OS. `register --apply` is an explicit local administrative action and can activate due jobs immediately. The default user profile is required. Registration refuses existing definitions. Windows uses an interactive logon task for the portable executable, Linux a systemd user service, and macOS a user LaunchAgent. If registration fails, inspect the retained definition and the OS scheduler before retrying. Pause individual schedules before maintenance and wait for running work to finish. The application does not terminate active jobs to upgrade itself.
