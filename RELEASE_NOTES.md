# ForensicPack v2.3.1

Performance and integrity update for large forensic evidence archives.

## What's new

- One archive hashing pass per finalized volume, with SHA-256 reused in the JSON manifest and checksum sidecar.
- ZIP CRC and archived-member SHA-256 verification combined into one streaming pass when member verification is enabled.
- Cancellable standalone ZIP integrity checks and duplicate ZIP member detection during member verification.
- Archive volume identity, size and timestamp checks during finalization.
- Phase timing, archive creation and hashing throughput, archive hashing progress, and explicit warning messages.
- Regression coverage for duplicate ZIP members, archive mutation and digest reuse.

Under typical SHA-256 ZIP settings with member verification enabled, the packaging pipeline avoids up to three full data read passes. Actual speed depends on compression, file sizes and storage hardware.

## Validation and limitations

The implementation passed the PR's Windows/Linux Python 3.10–3.13 test matrix, quality and security checks, coverage, Windows packaged executable job and CLI smoke tests. Large-volume hardware benchmarking remains outstanding. File metadata checks detect common concurrent changes but do not replace exclusive access to evidence. ZIP archives do not preserve every filesystem attribute and are not forensic disk images.

## Upgrade

- Extract the entire Windows ZIP into a new folder, keeping the EXE and `_internal` together.
- Retain previous evidence archives, original manifests and application data.
- Keep source deletion disabled until independent verification is complete, particularly when upgrading from v2.2.1.
- Install 7-Zip separately if using 7z. The v2.3.0 history and reverification features remain available.

## Downloads

- `ForensicPack-v2.3.1-windows.zip` — application and runtime.
- `ForensicPack-v2.3.1-windows.zip.sha256` — SHA-256 checksum.
- `ForensicPack-v2.3.1-sbom.cdx.json` — CycloneDX software bill of materials.
