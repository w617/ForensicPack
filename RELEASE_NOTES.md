# ForensicPack v2.3.5

Intelligent live performance controls, overnight processing, and safer cancellation.

## What's new

- **Live performance:** Quiet, Balanced and Turbo can be selected while packaging is running. Worker limits change for new work without interrupting existing jobs. Windows process priority changes for the application and its owned archive subprocesses; the application restores its original priority at completion.
- **Storage-aware limits:** All modes respect configured maxima and conservative volume-based concurrency (one job on shared or unknown devices, at most two otherwise). 7z packaging with extraction-based member verification is sequential.
- **Global hashing budget:** Bound concurrent file hashing across jobs to available logical CPUs, configured per-job maxima and an aggregate cap of eight. Turbo uses the permitted budget; Balanced reduces the aggregate budget; Quiet uses one worker. 7z creation and member-extraction thread counts are bounded at launch.
- **Resource dashboard:** System-wide CPU and memory utilization, disk read/write rates, active job and hash worker counts, destination free space and scratch headroom where applicable. Low memory, low free space, unavailable or stale telemetry limits new concurrency to one.
- **Automatic overnight mode:** Optional Auto Turbo after 1–120 minutes of Windows session inactivity; return to Balanced upon activity. Manual mode selection disables automatic switching.
- **Keep PC awake:** Optional system wake request during packaging, cleared on completion; display sleep is not prevented.
- **Safer cancellation:** Cooperative cancellation allows workers and owned subprocesses to release files before job-scoped cleanup. Broad deletion of partial files is removed. Existing same-name partial archives are preserved for operator review.
- Retains the v2.3.4 internal evidence browser, single administrator executable, strict intake verification and source retention. Existing compression, hash algorithms, verification and retirement policies are not relaxed for performance.

## Validation

The functional PR passed Windows/Linux Python 3.10–3.13 regression jobs, coverage, CLI smoke tests, static security scan, dependency audit, and Windows packaged administrator executable startup. The Windows build recorded 195 passed tests, 2 skipped and 7 expected failures. Advisory MyPy analysis still reports 14 errors; this is not a clean type check. The release workflow independently rebuilds the Windows package.

## Operational limitations

Volume identity is a conservative heuristic, not physical disk topology. System disk rates are not exclusive ForensicPack throughput. Resource throttling affects new work and cannot guarantee capacity or thermal safety; existing preflight and scratch reservations remain necessary. Existing 7z child thread counts cannot be changed mid-process. Turbo cannot guarantee faster single-file compression. Standalone Verify mode is unchanged and the multi-source intake queue remains sequential. System sleep policies or manual sleep can override wake requests. No real-time priority, overclocking or power-plan changes.

Actual workstation overnight performance, resource monitoring, idle transitions, and elevated desktop interaction require local validation. Keep automatic source deletion disabled until validated with disposable test evidence. Maintain exclusive access to evidence and destination; retained partials require operator review.

## Upgrade

Extract the entire Windows ZIP into a new directory and launch **ForensicPack.exe**. Keep the runtime files together and preserve existing archives, evidence and application-data records. Verify the ZIP against the supplied SHA-256 checksum.

## Release assets

- ForensicPack-v2.3.5-windows.zip
- ForensicPack-v2.3.5-windows.zip.sha256
- ForensicPack-v2.3.5-sbom.cdx.json
