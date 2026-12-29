# ForensicPack v2.4.0

Integrity hardening, portable recovery, optional managed lab and unattended storage automation.

## What's new

### Forensic integrity and portable recovery
- **Chunk map export and recovery:** chunk-export pins the verified chunk map; chunk-recover restores verified archive volumes on a fresh workstation from the offline chunk folder or a trusted remote profile, without sender history. Optional --manifest verifies the manifest, its signature, pinned certificate chain and offline CRLs, and every member before publishing. Acceptance requires matching chunk and volume hashes and no replacement of an existing output.
- **Multi-volume sets:** numbered 7z sets are verified volume by volume with no temporary combined archive. A contiguous sequence, exact volume inventory and matching digests are required; gapped, missing, extra or altered volumes are refused.
- **Signed retained manifests:** optional PKCS#11 RSA token signing; recovery signatures bind to retained bytes; pinned certificate chains and offline CRLs are validated offline.
- **NTFS companions:** creation and last-write FILETIME ticks and in-tree hard links are captured and restored; links are built between new staged copies and verified before publishing. Windows Python 3.10/3.11 use st_ctime_ns for creation time.
- **macOS:** the packaged verifier translates the fixed /var and /tmp system aliases to /private before destination symlink checks; other targets and nested links remain rejected.

### Optional managed lab (offline first)
- **Administrator succession:** reserve, rotate-admin and recover-admin use a pre-enrolled offline recovery key. Historical signers are replayed before any change commits; stale heads, retired keys and missing successor proof are refused.
- **Signed workstation assignments:** 24-hour administrator-signed scrub requests require station acceptance proof and return signed receipts bound to the assignment bytes.
- **Mutual-TLS lab server:** opt-in lab-serve and lab-sync with a fleet view of contacts, reported packages and the last 500 jobs; scheduled check-in pauses on profile or key changes. No network access is added to offline workflows.
- **Signed policy and audit snapshot:** lab-snapshot exports signed policy history and optionally sensitive fleet audit records; lab-verify-snapshot replays them in memory. --station-keys independently reverifies workstation report, receipt and assignment signatures against separately supplied STATION.pem keys, including rotated station keys.
- **Windows directory roles:** lab-directory previews SID-based GPO role mappings without changing the registry; optional LabRoles policy is enforced when deployed.

### Storage automation
- **Case-based tiering:** scheduled hot/warm/cold copies for current and future verified packages of one case, with media-label and free-space checks and pauses on errors. No automatic removal, including after retention expiry.
- **Replicas and scrubs:** mounted replica inventory, scheduled independent scrubs and restore of verified copies; destination isolation for storage tests.
- **SFTP and S3:** verify existing replicas without re-upload, resume interrupted uploads with pinned profiles and per-volume readback, and checkpoint optional remote transfers at 64 MiB boundaries.
- **Tape library:** external mtx adapter for status, barcode-checked load and reconciliation, with a movement journal and no automatic retry after interruption.
- **Desktop storage health:** replica health table, alerts-only filter, on-request capacity readout, three-step chunk recovery wizard and storage activity shortcuts.

### Desktop, scheduling and packaging
- UTC calendar and date-based scheduling; focused Operations forms; masked token PIN and encrypted delivery prompts.
- Native Debian .deb and tarball builds with signed checksum verification; optional per-user native scheduler plan/status/register; native build acceptance in CI.
- Development CI builds for Windows, Linux and macOS include the standalone recipient verifier.

## Validation

The development branch passed the full local Windows regression on Python 3.11 (390 passed, 22 skipped) and GitHub CI on Windows (410 passed, 10 skipped), macOS (408 passed, 12 skipped) and Linux (372 passed, 48 skipped; Tk GUI tests skip without a display). CI covered native archive round trips and tamper detection on each platform. Ruff critical checks passed.

The Windows release workflow reruns the regression, builds ForensicPack.exe with the administrator manifest, smoke-launches it on an elevated runner, and publishes the ZIP, SHA-256 and CycloneDX SBOM.

## Operational limitations

- Volume identity is a conservative heuristic, not physical disk topology; live storage, NAS, tape and tape-changer behaviour still needs validation on real hardware.
- Managed-lab network operation, live SFTP/S3 providers, Windows domain group policy and PKCS#11 hardware tokens remain to be validated end to end.
- NTFS restoration does not promise SACL, sparse layout, access or metadata change times, links outside the selected tree or an exact filesystem image; owner/group/DACL application requires a matching live reference and sufficient rights.
- macOS and Linux desktop builds are development artifacts; Windows signing, macOS signing/notarization and clean-machine upgrade testing remain external.
- Keep source deletion disabled until validated with disposable test evidence.
