# ForensicPack v2.3.2

Lab workflow, large-archive performance and verification improvements. Includes the v2.3.1 single-pass archive hashing and combined ZIP CRC/member verification improvements.

## What's new

- **Smart ZIP (mixed):** stores likely already-compressed files and deflates other files using extension-based selection. Full member verification remains available.
- **Large Evidence ZIP (Store):** a preset with SHA-256, source retention and conservative automatic concurrency.
- **Automatic concurrency:** one worker on shared or unknown storage volumes; up to two on separate detected volumes, within the requested cap. Manual threading remains available.
- **Live progress:** byte-based ZIP verification, average throughput and current-phase ETA.
- **Preflight:** source-size estimate, destination free space, conservative required capacity and headroom; 7z scratch requirements.
- **Retry selection:** select failed/cancelled jobs from the completion window without automatically selecting successful, warning or skipped items. Normal preflight remains required.
- **Report access:** open the current session's exact report path in application data.
- **Performance reporting:** completed-phase timing, throughput and slowest measured phase in TXT, CSV and JSON reports.
- **Job History:** Verification & Performance Details, independent verification history and replication report locations.
- **Scratch benchmark:** bounded 1–512 MiB synthetic write, read and SHA-256 read tests with separate JSON reports.
- **Verified replication:** copy retained archive volumes into unique delivery folders at one or more destinations, read back and compare SHA-256 against the retained manifest. Replication reports remain in application data.
- **CLI:** new benchmark and replicate commands.

## Validation

The functional update passed the Windows/Linux Python 3.10–3.13 matrix, quality/security checks, coverage, Windows packaged executable and CLI smoke tests. Release publication is performed by the separate Windows release workflow.

## Operational limitations

Compression selection is a performance heuristic, not forensic file-type identification. Volume identifiers do not establish physical disk topology. Synthetic reads may reflect OS caching. Phase timing alone does not diagnose hardware bottlenecks. Large-volume workstation and physical-media validation remain outstanding.

Use scratch storage only for benchmarks. Replication compares archived bytes with retained hashes, not original evidence. ZIP is not a bit-for-bit filesystem image. Maintain exclusive access to evidence, keep independent verification records and avoid automatic source deletion until your lab validation is complete.

## Upgrade

Extract the entire Windows ZIP into a new folder. Keep the executable and its runtime dependencies together. Preserve existing evidence, archives and application data.

## Release assets

- ForensicPack-v2.3.2-windows.zip
- ForensicPack-v2.3.2-windows.zip.sha256
- ForensicPack-v2.3.2-sbom.cdx.json
