# Examiner acceptance and validation

This guide is for development builds and synthetic evidence. It describes a reproducible acceptance procedure, not accreditation or a claim of fitness for any particular investigation. The examiner's laboratory determines approval criteria and authorizes use. Do not run write benchmarks, fault injection, restore, retirement or media-control tests on original evidence media.

## Record the environment

Record the exact Git commit and bundle SHA-256, operating system/build, filesystem type, CPU, memory, disk and network topology, codec versions, available capacity, examiner, date/time and any skipped tests. Retain independently obtained hashes and the test dataset. Use a separate disposable application profile, synthetic source, archive destination, scratch directory and recovery destination. Keep trust keys separate from transferred evidence and record how the public key was obtained.

## Automated repeatable baseline

From the source checkout, on an isolated development workstation:

```text
python -m pip install -r src/requirements-dev.txt -r src/requirements-codecs.txt -r src/requirements-token.txt
python -m pytest -q -rs src
python src/forensicpack.py validate-installation
```

Enable `FORENSICPACK_LARGE_TESTS=1` in the test environment only when native 7-Zip and adequate disposable scratch space are available. A meaningful GUI run requires a working interactive display. Record each skip and do not treat an unexecuted check as a pass.

For a shipped development app, invoke the Validation tab in Operations center or run its executable with `validate-installation`. The command creates fixed synthetic fixture bytes, runs the normal packaging engine, generates a disposable ECDSA key, checks member hashes independently via Python's ZIP reader, disconnects the source and sender profile, verifies a recipient copy and a separately pinned public key, then checks altered signature, manifest and archive rejection and source preservation. The temporary fixture and signing key are removed; a unique JSON report is retained under the original profile's Validation directory. The report contains fixed fixture SHA-256 values, platform, measured elapsed time, individual pass/fail checks and limitations. Acceptance requires exit zero and exactly eight passing checks. Keep the report with the build digest and the independent test record.

## Additional acceptance matrix

| Test | Procedure on disposable fixtures | Required observation |
| --- | --- | --- |
| Independent recipient | Transfer only the archive volumes, external manifest and independently conveyed manifest digest or public key and signature to an offline recipient. Run `verify-delivery` or the portable verifier. Independently compare source and extracted member SHA-256 using OS tools. | Every required volume and member matches. Wrong key, wrong password, changed manifest, wrong order, missing or extra split part and damaged volume fail. |
| Formats and scale | Test empty files, Unicode names, duplicate names in separate directories, large incompressible content, mixed file signatures and a multi-terabyte synthetic corpus when capacity permits. Exercise ZIP, TAR and supported encrypted/split formats separately. | No silently omitted files; independent member and archive hashes agree. Record elapsed time, memory, disk and failure conditions. |
| NTFS | On disposable NTFS media, create ADS, multiple owners/groups/DACLs, hard links, sparse and compressed files and independently record metadata. Capture, verify and restore into a new directory. Compare streams, access/creation/write times, logical size, descriptors and attribute observations with Windows tools. | Document exactly which metadata was preserved or observed. Missing privilege or unsupported metadata must be identified. No silent completeness claim. |
| Fault recovery | Terminate an isolated process during each publication phase and restart. Exhaust a disposable destination, disconnect a test mount, damage copied archive and parity data. Use the inspection/recovery tools and PAR2 on copies. | No overwrite or removal of originals; incomplete outputs are recognizable, recovery is verified before publication, uncorrectable damage requires review. |
| Retention and storage | Set a synthetic hold, attempt replication and benchmarking into the held source, forecast tiers and exercise storage migration on separately identified media. Run scheduled integrity checks and inspect reports. | Protected source receives no writes. Insufficient capacity, unavailable media, mixed results and stale checks are distinguishable. Expiration is never deletion authorization. |
| Remote storage and tape | Use isolated SFTP/S3 endpoints and a scratch NAS; test loss of connectivity, credential errors, changed remote content and recovery. For tape use a labeled disposable cartridge with exclusive physical control and independently check readback. | Verify copied bytes; report partial/error status accurately. Record real hardware models and firmware separately from emulator results. |
| Signed lab and identity | Enroll disposable station and administrator keys, verify signed assignments and receipts on another profile, rotate and revoke keys, interrupt a job and recontact. Test TLS trust, stale pin and replay rejection. Use separately provisioned hardware tokens where required. | Only authorized signed results accepted; interrupted job cannot repeat silently; declaration of a policy pin is distinguished from enforced policy. |
| Drive health | Use disposable SATA, NVMe and USB media with independently recorded drive identities and readings. Repeat with an approved write blocker, missing smartctl, denied access, a network path and a missing destination. Use synthetic failure flags for stop tests. | Confirm role mapping, unknowns and absence of device writes with independent monitoring. Check that Cancel and critical stops leave no new archive. Verify that replacement disks cannot inherit another serial’s history. Record OS, controller, blocker and firmware versions. |
| Desktop | Use a clean native Windows, macOS and Linux workstation. At ordinary and increased scaling, exercise intake, dashboard, operations, history, signed custody, recovery and verification using keyboard and mouse. | No unreachable controls or hidden errors. Offline packaging and verification work without optional lab service. |
| Distribution | Validate every development package checksum before launch. On each native target, run the full shipped synthetic validation suite. Verify the installer/application with the laboratory's approved trust procedure where applicable. | The expected build is launched, all eight automated checks pass, and native code-signing/notarization status is independently recorded. |

## Acceptance record

For each row retain the workstation identity, build and fixture digest, independent comparison method, exact options, expected and actual result, console output or screenshots, review decision and responsible examiner. Record unresolved differences and retest after any correction. The evidence health tab reflects recorded history; a current label cannot establish that a package is accessible now or that a signer is trusted. Performance measurements and sampling estimates depend on content, OS cache and device characteristics. Do not extrapolate a short synthetic result into a multi-terabyte performance guarantee.

See [the development progress tracker](../FORENSICPACK_PROGRESS.md) for implemented milestones, automated results, known skips and real-device validation gates.
