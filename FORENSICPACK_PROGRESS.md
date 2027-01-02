# ForensicPack — audit and implementation progress

**Audit date:** 2026-12-27  
**Baseline:** v2.3.5, commit [276a0618d3efd9142f5e041a8a64acf45935d13f](https://github.com/w617/ForensicPack/commit/276a0618d3efd9142f5e041a8a64acf45935d13f)  
**Current source** — v2.6.0 on `dev/forensicpack-integrity`. The original audit below describes v2.3.5. The M3 series identifies roadmap milestones. Published version numbers come from [GitHub Releases](https://github.com/w617/ForensicPack/releases).

[Release verification](#v260-release-verification) · [Repository cleanup](#m312--repository-cleanup) · [Operator guide](docs/OPERATOR_GUIDE.md) · [Development](docs/DEVELOPMENT.md)

**Owner:** ForensicPack maintainers  
**Mission:** A fast, offline-first, verifiable logical evidence packaging, delivery and archival platform; not an acquisition, analysis, or physical imaging product.

## 1. Audit scope and confidence

Read the pinned GitHub source via the connector: 76 accessible files in the first source/document/test batch, plus version modules, CI and code-signing guidance. Reviewed discovered first-party Python engine, archive, inventory, verification, retirement, transfer, GUI, persistence, reporting, performance and CLI modules; test definitions and release notes. Source references below are paths and baseline line ranges, not claims about future versions. Code-search discovery is not equivalent to a complete Git tree enumeration; bundled binaries, generated runtime assets, unindexed files and dependency implementations were not exhaustively audited. Direct clone was blocked by the environment's TLS/network configuration; local pytest and 7-Zip were unavailable. No certificate verification bypass, test installation, source execution or production evidence use was attempted. This is a static review and roadmap, not a penetration test or forensic tool-validation certificate. Findings marked confirmed refer to inspected code behavior; exploitability and platform-specific behavior require the specified tests.

GitHub reported successful push workflows at the pinned commit:
- [CI #94](https://github.com/w617/ForensicPack/actions/runs/48384533031)
- [Smoke CLI #91](https://github.com/w617/ForensicPack/actions/runs/48384532826)
- [Release Windows EXE #27](https://github.com/w617/ForensicPack/actions/runs/48384532858)

These are historical workflow conclusions, not locally reproduced results. CI defines Windows/Ubuntu Python 3.10–3.13, Ruff, nonblocking mypy, Bandit, pip-audit, coverage, Windows packaged startup, and a native split-volume round trip. Do not infer a universal pass for every filesystem or skipped test.

## 2. Architecture as implemented

| Layer | Current implementation | Upgrade boundary |
|---|---|---|
| Entry points | src/forensicpack.py, cli.py, gui.py; CLI pack/verify/history/reverify/export-records/verify-records/benchmark/replicate/transfer-verify | Preserve command compatibility, explicit verification scopes and machine-readable results |
| Presentation | Tk GUI; gui_components/app.py (~2,354 lines), ui_refresh.py dynamically adapts app, panels/history/intake/evidence browser/help/performance; gui_state.py | Extract presenter/controller and job service before UI modernization; keep accessible offline workflows |
| Public facade | engine.py wraps core_v2, reassigns core function globals; older core.py exists | Identify legacy imports/tests; dependency-inject adapters instead of module monkey patches and process-global executable configuration |
| Orchestration | core_v2.py: validate, classify, collision/preflight, inventory/hash, create, structure/member verify, publish, container hash, sidecars, optional retirement, state/history/report | Versioned state machine, per-run staging and destination lease; explicit recovery and commit protocol |
| Inventory | forensic_inventory.py + hashing.py/models.py; path/size/time/mode/inode/device/link count, xattr names, strict/best-effort issues | Explicit capability/coverage matrix and metadata channels; stable source identity |
| Archive | archivers.py: ZIP/Smart ZIP, TAR.GZ/BZ2, external 7z; exact UTF-8 listing, split/encryption for 7z | Registry for format capabilities, creation/readback/restore, backend version and deterministic name policy |
| Verification | content_verification.py streams ZIP; TAR lookup/readback; 7z full extraction; verification_space.py reservations; package_validation.py source/manifest resume checks | Single trusted member inventory, strict parser, bounded streaming where supported, safe fallback |
| Provenance | sidecars.py JSON v1/text/checksum, optional RSA/ECDSA PEM signature; audit.py hash chain; reporting.py TXT/CSV/JSON/PDF | Manifest v2 with migration/readers; signed external trust anchors and distinct delivery/retirement events |
| State | state_db.py SQLite WAL and history.py run index; local appdata metadata directories | Transactional durable checkpoints, immutable archive versions, record backup/export and migration |
| Delivery | transfer.py legacy general copy; lab_tools.py manifest-anchored replication; verification_center.py history reverify and bundle export/verify | One safe transfer service, offline recipient verifier, optional transport adapters |
| Performance | performance.py Quiet/Balanced/Turbo, idle/keep-awake, global hashing limits; safety.py volume heuristics; benchmark and phase telemetry | Physical topology adapter where observable; measured resource bounds, streaming and bounded queue controls |
| Windows release | PyInstaller spec/build script, admin launcher/UAC; external 7z requirement; MIT project | Signed pinned offline bundles; non-admin default with narrow privileged helper; optional native OS builds |

Current data flow:

    source (stable, ideally write-blocked) -> inventory + source SHA-256
      -> run-owned partial archive -> structural + full member comparison
      -> published archive volume(s) -> volume SHA-256 -> retained manifests/audit/history
      -> optional guarded source retirement OR verified replication/portable records

Target data flow: source snapshot/identity -> immutable inventory -> isolated staging -> validated exact members/metadata and volume hashes -> durable package commit -> catalog -> optional transport/restore/retention with separate authorized events. Never make a remote service necessary for local work.

## 3. Feature reconciliation (all proposals)

Legend: **E** implemented in baseline; **P** partial/limited; **G** gap (not observed in reviewed paths). An existing feature is not a new implementation task; improve only where justified.

| Proposed capability | State | Evidence / remaining gap | Milestone |
|---|---|---|---|
| Bulk drag/drop, queue, presets, launcher, help | E/P | intake/evidence_browser/gui_state; in-app drag/drop in elevated UI, not Explorer; one launcher plus runtime folder, not self-contained single file | M2 |
| Quiet/Balanced/Turbo, resource/idle controls, CPU/RAM/disk dashboard, ETA, scratch benchmark | E/P | performance.py; volume heuristics and system-wide rates, not physical disk or thermal guarantees | M3 |
| MD5/SHA1/SHA256/SHA512, BLAKE3 | E/G | utils.py HASH_NAMES; BLAKE3 supplemental digest absent | M3 |
| Post-compression file hashes and structural checks | E/P | content_verification.py; strict exact-member gaps below | M1 |
| Evidence manifest, case/exhibit/examiner, text/JSON/PDF/CSV | E | sidecars.py, cli.py, reporting.py; richer lineage/validation scope needed | M1/M4 |
| Chain of custody, digital signatures, tamper-evident audit | P | local hash chain/optional PEM signing; independent trust validation and signed receipt missing | M4 |
| Split archives/encryption | E/P | 7z only; no generic promise across formats; passwords passed to external 7z | M1/M3 |
| Repair/recovery records | G | detect corruption; no PAR2 recovery workflow | M5 |
| Timestamp preservation / NTFS ADS, ACL, xattrs, hardlinks, sparse, resource forks | P | inventory records limited metadata; names of xattrs mislabeled as ADS; not complete restore semantics | M4 |
| Standalone verification with no installation | P | CLI verify-records checks exported records and optional volume hashes; reverify requires indexed run for content verification | M2 |
| Intelligent compression / adaptive type recognition for mobile, AXIOM, E01, RAW, video, encrypted files | P | Smart ZIP suffix-based store/fast deflate; no signature/entropy sampling or accurate ratio model | M3 |
| Zstd, LZ4, LZMA2, ZIP, 7z | P | ZIP/7z/TAR.GZ/BZ2; 7z backend handles its method, not configurable per format; native Zstd/LZ4 not found | M3 |
| Parallel disks / auto throttling / pause / interrupted recovery | P | live caps, cooperative cancel, resume completed jobs after revalidation; no partial compression checkpoint or true pause | M1/M3 |
| NAS/SMB integration | P | UNC paths and filesystems; no catalog, authenticated adapter, storage policy or network-aware retry | M5 |
| SFTP/S3-compatible transfer, chunk hashes, resumable transfer, scheduling, failed retries | P/G | replication with verified local destinations, failed packaging retry; transfer lacks durable chunk resume or remote adapters | M1/M5 |
| Multi-destination verified replication and recipient receipts | P | lab_tools.py uses staged verified copy; no cryptographically signed independent receipt | M4/M5 |
| Duplicate file/block detection, savings, cross-case reconstruction | G | no content store/catalog; dedup must be isolated and never delete source | M6 |
| Storage tiers, capacity forecasting, automated scrubbing, tape | G | telemetry/benchmarks only; no storage lifecycle or tape catalog | M6/M7 |
| Legal holds, retention, quarantine | G | journaled optional retirement is not agency policy/legal hold | M4/M7 |
| Bundled offline backend dependencies | P | Windows runtime bundle, 7z external; no verified single offline distribution for all adapters | M2 |
| RBAC, encryption/key management, configurable policies | P/G | local OS identity/UAC, password protection in 7z and optional sign key; no app policy/RBAC/key custody | M2/M4/M8 |
| Watch folders, scheduled/overnight processing, case workflows, automatic destination selection | P | keep-awake, queues/CLI; no stable-file intake scheduler or policy engine | M7 |
| PowerShell/API integration | P | CLI scriptable; no authenticated local API; preserve CLI | M7/M8 |
| Enterprise GUI, cases/reports/analytics | P | existing queue/history/performance/UI; no normalized case catalog or storage dashboard | M2/M7 |
| Cross-platform USB use | P | Python and CI on Linux/Windows; Windows packaged GUI; no verified macOS/Linux portable releases | M8 |
| Multi-workstation central lab management | G | local SQLite only; offline independence must survive controller loss | M8 |

## 4. Priority findings and remediation requirements

These are static findings/risk candidates, not verified incidents. All P0 items are release blockers for new forensic workflows. Do not silently weaken existing validation.

| ID | Priority | Code evidence and issue | Required remediation / regression |
|---|---|---|---|
| F01 | P0 | core_v2.py:286–289,343–352,379–398; utils.py:229–246. A common partial filename is checked then claimed without durable exclusive ownership; replacement occurs before volume hashing/sidecar commit, with split parts renamed individually. Existing job collision checks and cleanup ownership reduce but do not eliminate cross-process races, partial publication, or loss of previous archive bytes on allowed rebuild. | Unique per-attempt staging with exclusive lease, no-replace default, exact volume set, fsync/atomic commit marker or directory publication; retain previous revision. Crash/kill at each transition, two processes, split-volume partial failure, pre-existing unrelated partial, disconnected destination, stale lease. No orphan may be represented as verified. |
| F02 | P0 | content_verification.py:41–80,104–142. ZIP rejects duplicate names, but TAR builds a dict keyed by names (duplicates collapse); nonregular entries omitted from comparison. Unexpected name exemption matches any suffix manifest.txt rather than exact generated entry. | Normalize names once without silent collisions; reject duplicate/casefold/platform aliases, traversal, unexpected types and entries. Record exact generated manifest path and hash; test malicious duplicates, extra manifest-like files, paths/links/special types. |
| F03 | P0 | content_verification.py:145–198. 7z extracts untrusted archive contents before validating expected resolved paths; extracted names use a set, so duplicate or overwritten members are not necessarily visible. Existing scratch reserve based on source bytes. | Prevalidate container member listing/count/types/paths/expanded limits before extraction, no links/device entries, disposable least-privileged sandbox if fallback; streaming candidate validation; test ZIP/TAR/7z traversal, symlink/junction, duplicates, resource exhaustion, oversized unexpected entries and corrupt split/encrypted volumes. Do not assume 7z binary itself is exploitable; verify behavior. |
| F04 | P0 | transfer.py:17–35,38–63 and cli.py:172–184: copy2 directly to destination may overwrite; mismatch unlinks destination; recursive traversal and overlap not guarded. lab_tools.py:70–164 already stages, verifies and publishes unique sets. | Route legacy transfer through shared safe staged service. Preserve existing CLI form, require explicit non-destructive destination handling, reject source/destination overlap, links, aliases, collision and empty/missing inventory; verify destination independently. Test prior destination preserved on mismatch, same file/tree, symlink, disconnect/retry/cancel. |
| F05 | P0 | forensic_inventory.py:19–64,93–138 calls listxattr and stores names as alternate_data_streams; values not captured, actual NTFS streams not enumerated. Symlink checks are not exhaustive Windows reparse-point identity checks and scan ignores other special file types. Source snapshot check (package_validation.py:12–41) is point-in-time. | Distinguish ADS/xattrs, explicit omissions/capabilities, native read-only enumeration and pinned source handle identity. Test junctions/reparse points, rename/swap/mutation, locked files, unsupported access/errors, empty dirs, special types. For complete preservation require validated image or supported metadata container; no overstated completeness. |
| F06 | P0 | core_v2.py:190–202 Skip Existing tests structure, not identity with source; engine.py:155–190 normalizes explicit no-hash warnings and can return PASS; core_v2.py:530–536 adds history warning after status decision. CLI normally returns success for warning cases. | Separate STRUCTURE_ONLY, CONTENT_VERIFIED, RECORDS_VERIFIED, PARTIAL, NOT_REQUESTED, CANCELLED, FAILED; use backward-compatible explicit strict exit option; preserve original run state, never count skipped as content-verified, metadata write failure visible. Test all hash toggles, empty input, report failure, history failure, skip existing mismatch and warning exit policy. |
| F07 | P1 | engine.py:145–176 and archivers.py:106–109,240–245 mutate module globals/environment (7z path); core.py duplicates orchestration; version.py reports 2.0.8 while version/__init__.py delegates to app_metadata.py. | Remove runtime monkeypatching after compatibility map; inject run-scoped executable/config into adapters; isolate per-job process ownership; single version source; two independent concurrent sessions and installed/frozen import tests. |
| F08 | P0 | core_v2.py:365–447 and source_retirement.py:84–143 guard and journal retirement; sidecar completion precedes retirement, and exclusive stable source is an operational requirement. Local history/checksums cannot prove independent authenticity or agency permission. | Preserve guards; source retention default and strict lab mode; separate explicit authorized retirement workflow only after durable verified package/records, no legal hold, destination backup policy and fresh hash/identity check. Journal and halt on partial failure, no automatic retries or destruction. Signed retirement record and recovery protocol; exercise simulated failures only. |
| F09 | P1 | verification_center.py:23–58,135–249: self-contained exported bundle checks internal hashes and optional archive volume hashes but not member equivalence or signer trust; session reports may include unrelated case details. | Offline recipient tool with trusted manifest fingerprint/signature, full member comparison independent of history DB, explicit scoped redaction/export derived record; prevent path traversal, duplicate run IDs, altered index/recomputed hashes and cross-case report leakage. |
| F10 | P1 | archivers.py:127–131 and content_verification.py:159–168 put password on child argument list; log redaction is not OS process-list secrecy. PyInstaller launcher requests admin. | Evaluate supported secret transport and dedicated least-privilege worker; document unavoidable process visibility; no passwords in DB/report/diagnostics, reduce elevation to requested scoped operations; test process/log exposure with synthetic keys. |
| F11 | P1 | sidecars.py:198–211 compatibility copies and latest checksum can diverge if interrupted; local metadata is a single point of loss; audit.py hash chain is local. | Keep immutable run record, atomic pointer/index, signed anchor and separate backup inventory; reindex without modifying originals; tamper/replay/stale pointer/rebuild tests. |
| F12 | P2 | forensic_inventory.py:116–122 materializes directory entries and records; content_verification.py:131 uses TAR getmembers; state/history persist paths, large case manifests grow in memory. | Bounded streaming inventory spool and manifest iterator or SQLite index; cap resource use, large-file and millions-of-files test, no dropped members; benchmark before optimizing. |

## 5. Non-negotiable forensic integrity and security requirements

- Logical archives are not forensic images; no claim of complete filesystem acquisition unless separately validated. Original source read-only by default; avoid unnecessary evidence access, document access-time caveats, use hardware write-blocking or authorized read-only mount where applicable.
- SHA-256 remains the mandatory canonical content and archive-volume digest for strict verification. MD5/SHA1 for interoperability only; BLAKE3 supplemental, never substitute alone. Distinguish checked bytes, skipped bytes, omissions, container integrity and provenance.
- Exact file/path inventory, size, hash, type, metadata capability, original UTC timestamps with precision/source semantics, case/evidence identifiers, source identity and tool/backend version. No silent symlink/junction following, duplicate normalization, alternate streams omission, or unsupported archive feature.
- No silent overwrite, no broad cleanup, no automatic evidence deletion, no source retirement on partial/warning/no-hash/failed record, no restore over original evidence. Retain previous versions. Legal hold overrides all lifecycle transitions. Recovery and transformation create new derived evidence records; preserve original package and manifest.
- Validate signed/stable manifest, full member equivalence and entire split set; compare source/destination identities and bytes. Authenticate signers using separately trusted certificate/key policy offline, distinguish unsigned/invalid/untrusted/revocation unknown.
- Offline operation with no mandatory cloud, telemetry, automatic update or dependency downloads. Optional configured transports are explicit and disabled by default; use approved endpoints, encryption in transit, protected local key store, no evidence in logs, crash dumps or test fixtures. Treat filenames and archives as untrusted data.
- Metadata stays in appdata by default; archive-only delivery remains compatible. Optional portable signed records and interoperability export must require user selection. Sensitive case paths/report content reviewed before sharing.
- Keep current CLI, GUI, presets, formats, history and saved state functioning; additive versioned migrations and read-only legacy readers; backups and rollback, preserve all run IDs and original records. Enforce source retirement opt-in and no real evidence in dev tests.
- Use lab SOP validation, independent known-answer corpora and documented tool limits; do not call product certified or legally compliant by default. Audit and chain of custody complement, not replace, examiner procedures.

## 6. Open-source integration evaluation

Use stable, pinned releases, offline dependency bundles and explicit capability checks. The upstream URLs below are reference entry points, not tested integrations. Confirm exact release license (including dependencies, bindings, codecs, distributed binaries, notice and source obligations), security advisories, supported OS/architecture and reproducible SBOM before approval. No tool may write to source evidence, silently sync/delete or transmit it by default.

| Candidate | Approach and preliminary fit | Go/no-go gate |
|---|---|---|
| [Zstandard](https://github.com/facebook/zstd) | Strong first candidate: lossless streaming, use TAR.ZST adapter with bounded decode and separate ZIP support only when compatible. BSD/GPL dual-license upstream; choose applicable license with review. | Round trip exact SHA-256, ZIP/7z/TAR legacy unchanged, cross-tool restore, corrupt/truncated frame and large-memory input tests. Compare elapsed time, compression ratio and memory on examiner corpus. |
| [LZ4](https://github.com/lz4/lz4) | Optional ultra-fast TAR.LZ4 candidate; distinguish frame vs raw block and library vs CLI license. | Adopt only if measured throughput/ratio adds value vs store/Zstd; independent decode fixtures. |
| [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) | Supplemental faster identity/dedup hint, viable Python binding; upstream CC0/Apache choices; binding license separate. | Official vectors, multi-platform parity, no replace SHA-256, benchmark including disk bottleneck and CPU. |
| [libarchive](https://github.com/libarchive/libarchive) | Candidate reader for bounded member iteration; BSD-style upstream; 7z seekability and encrypted/solid/split support vary. Compare libarchive reader vs official 7z SDK/CLI (including per-entry stream overhead and limitations). | Reject if exact listing/type/path checks, password, split/solid archive readback or member boundaries unreliable. Retain hardened extraction fallback. No claim end-to-end stream support for all 7z. |
| [7-Zip](https://www.7-zip.org/) | Existing backend; pin a validated redistributable binary and verify license components (including unRAR restrictions), hash/version, signatures if provided. | Signed offline distribution with notices, tested encrypted/split/large archives, cancellation, process exit codes and filename edge cases. No executable search from untrusted current directory. |
| [rclone](https://rclone.org/) | Candidate opt-in SFTP/S3-compatible transport adapter; MIT upstream; do not use sync/move/delete. ForensicPack controls manifest, staging, retries and destination readback. Remote hash semantics differ; multipart ETag is not SHA-256. | Approved endpoint/host-key/TLS validation, protected credentials, no network default, verify actual destination bytes; test transfer interruption and remote collision. Use native multipart SDK if rclone cannot provide durable chunk checkpoint guarantees. |
| [restic](https://restic.net/) | Candidate managed encrypted deduplicated repository; BSD 2-clause upstream preliminary; separate from immutable conventional delivery packages. | Restore to isolated location and verify every original manifest digest, repo corruption/recovery, no cross-case leakage, key recovery; never automatic prune/delete. |
| [Kopia](https://kopia.io/) | Alternative snapshot/dedup backend; evaluate alongside restic, Apache-2.0 upstream preliminary. No need to bundle both. | Same restoration, integrity, key custody, repository portability and GC/legal hold gates. Pick one or defer. |
| [smartmontools](https://www.smartmontools.org/) | Optional read-only SMART health diagnostics (GPL family review). USB/RAID/virtualized devices may not expose telemetry. No tests against evidence media or firmware writes. | Query only approved storage, handle unsupported telemetry as unknown, protect privilege, verify no media-altering commands, ship separately if licensing requires. |
| [PAR2](https://github.com/Parchive/par2cmdline) | Optional recovery sidecars, GPL-family review. Repair only a copy, not the original; not replacement for backup. | Configurable redundancy; repair corrupted/missing blocks within budget then recheck original signed volume SHA-256; reject beyond budget; no overwriting original. |
| [BagIt](https://github.com/LibraryOfCongress/bagit-python) | Strong optional interchange mode (BagIt RFC 8493, license verify), not replacement for existing manifest. Export a derived bag of archive(s) and scoped records, without changing archive-only default. | [Conformance suite](https://github.com/LibraryOfCongress/bagit-conformance-suite), independent validate, full SHA-256 payload coverage, no path escape, no evidence URLs fetched automatically. |

Upstream evidence consulted during review: [Zstd format](https://github.com/meta/zstd/blob/dev/doc/zstd_compression_format.md), [BLAKE3 implementation and licensing](https://github.com/BLAKE3-team/BLAKE3), [libarchive seekability limitation discussion](https://github.com/libarchive/libarchive/issues/3068), [BagIt library](https://github.com/LibraryOfCongress/bagit-python). Other upstream candidates above are screening recommendations; exact version, licensing, feasibility and compatibility remain open gates. No dependencies added in this audit.

## 7. Prioritized implementation milestones

Legend: [ ] pending; [x] audited/defined only. Proposed versions are planning labels, not release commitments. P0 precedes optional feature development. Each milestone must update this file, add tests, publish limitations and record a verified commit SHA. Work on a development branch; no automatic production release.

### M0 — v2.3.5 baseline and validation harness [x] static audit; [ ] reproduced baseline
- Dependencies: pinned release, complete checkout, Windows/Linux test environments and synthetic fixture corpus.
- Deliverables: inventory all first-party tracked files, inspect legacy use, reproduce CI/native release; freeze golden manifest/state/CLI/report fixtures; build deterministic synthetic mobile extraction, many-small-file, large image-like, media-heavy, ADS/ACL/junction, split/empty/sparse, encrypted and malformed samples. Establish throughput/RSS/scratch baseline.
- Acceptance: baseline tag resolved, platform/version/test commands logged, hashes of fixtures retained, known failures and skips listed; no production evidence, no changes to application in current phase.

### M1 — v2.3.6 forensic safety and atomic jobs [ ] (P0)
- Depends on M0. Address F01/02/03/04/05/06/08, focused compatibility changes. Refactor shared verification/transfer validators; lock or reserve each destination; unique attempt directories; stage all volumes + manifest, verify before publication; crash-recoverable commit journal and explicit state. For existing archive-only layouts, publish versioned package folders or safe commit marker with backward-compatible opt-in migration. No overwrite by default; protected rebuild versioning.
- Strict verification policy distinguishes successful content vs structure-only vs record-only; provide exact unexpected/missing/type/duplicate names, safe untrusted parse and bounded fallback. Preserve legacy labels/CLI where possible and explicit strict mode for automation. Keep SHA-256 required in strict profile. Source retirement disabled by default, hold-aware and separately authorized.
- Tests: all current tests; adversarial membership corpus (ZIP duplicate; TAR duplicates/hardlinks/special files; 7z actual listing and malicious metadata), sequential/concurrent same-name jobs, atomic split publication, mutation/rename/reparse, full/readonly/disconnected destination, injected failed metadata/DB/fsync/rename, kill and reboot at each phase. Transfer test existing destination untouched and exact manifest coverage. No job reports verified before commit and no prior package lost.
- Acceptance: reproducible safety tests on Windows and Linux; zero undocumented changes to original manifests; no regression in ordinary ZIP/TAR/7z/replicate/history. If native 7z checks cannot be safely supported, block affected strict verification with explicit reason rather than downgrade silently.

### M2 — v2.4 portable distribution, recipient verifier and UI foundation [ ] (P1)
- Depends on M1. Isolate engine/config injection (F07), preserve CLI facade and history. Build single installer/portable folder with pinned signed dependencies and offline capability detection; optional self-extracting launcher only if safe/no hidden runtime downloads. Standard-user app first, separate narrowly authorized helper for privileged tasks; Explorer drag/drop where supported. Do not force privilege to read ordinary files.
- Portable offline verify utility: select manifest/bundle and archive volumes, verify independent trusted manifest digest/signature where supplied, volume hashes, exact member hashes, scope/errors and signed/unsigned report without sender DB. No implicit install or source evidence access. Retain optional scratch for verified fallback.
- UI: queue/verify/transfer/cases/storage/reports navigation, clear state and scopes, keyboard accessible, drag/drop, preferences and responsive progress; keep Tk initially or prototype alternate GUI only with tests and licenses. No decorative features over reliability.
- Tests: clean offline Windows VM launch including 7z, standard/elevated file drag-drop, Unicode and long paths, no network, signature failures, correct password/corrupt/missing volumes, new verifier independent of DB, report export scoped to selected evidence, old saved settings/histories and CLI unchanged.
- Acceptance: reproducible signed/checksummed offline package; software and backend versions shown; independently verified recipient report matches packaging membership. Explicit unsupported formats/capabilities.

### M3 — v2.5 adaptive compression and scalable performance [ ] (P1)
- Depends on M1 and adapter boundaries in M2. Add versioned FormatAdapter and HashProvider; TAR.ZST first, optional LZ4 based on benchmarks; maintain current formats and LZMA2 backend capability detection. BLAKE3 supplemental. Smart profiling of limited signature/entropy samples (read-only; totals/strategy recorded, no content logs), configurable "store already compressed" rules, compression ratio/range estimate, tool-specific templates for GrayKey/Cellebrite/AXIOM/E01/RAW/video/SQLite. No file alteration or imaging semantics.
- Prototype streaming 7z verification using reader with exact member boundaries; validate solid/password/split/seek cases and fallback. Avoid n-times decoding solid archives. Optimize TAR sequential verification and inventory spooling. Pipeline source hashing/creation only if source hash identity and independent member readback remain mandatory.
- Add observable physical-disk topology provider where supported (Windows volume/disk extent mapping, Linux device/mount topology, virtual/RAID unknown); NVMe scratch selection, CPU/memory/disk/network thresholds, progress based on actual bytes, measured bottleneck reports. Quiet/Balanced/Turbo preserved. Pause at safe checkpoints; durable restart for supported independent chunks, otherwise rebuild with explicit status.
- Tests: independent tool decompression/hash vectors, feature matrix for all formats, 1-byte/empty/millions-small and large/sparse fixture, Unicode/case collisions, cancellation during stream, malformed/decompression-bomb limits, disk contention, memory/scratch bounds, benchmark on HDD/SSD/NVMe/NAS. No speed guarantee; record measured median/p95 throughput, ratio, RSS, scratch, CPU; compare same settings and storage.
- Acceptance: no content fidelity regressions; at least one measured useful compression/verification improvement on lab representative corpus, no worse unsupported claims. Streaming pass only with complete exact coverage; fallback stays explicit.

### M4 — v2.6 preservation, signed provenance and policy [ ] (P1)
- Depends on M1/M2. Versioned manifest v2 with capability coverage, original native timestamps/precision, file types, link identity, ACL/security descriptors, ADS name/value digest, xattr name/value, sparse extent/allocated-size metadata, resource forks and optional empty-directory record. Capture only supported semantics with errors logged. Native filesystem readers; optional immutable metadata blob alongside logical content; verify restoration to separate test volume, not original. VSS optional for authorized live-source stable snapshot, never presented as equivalent to acquisition; no automatic snapshot of supplied image/media.
- Sign canonical manifest and its audit final hash/receipt with offline trusted certificate or approved key store; key rotation, unknown revocation, independent verification, signed transfer/retirement lineage; backup metadata and reindex. Case-level legal hold and policy, strict profile prevents deletion, no automatic retirement. Separate derived BagIt export.
- Tests: NTFS ADS, ACL, reparse/junction, sparse/hardlinks, Linux xattrs/permissions, macOS resource forks where native tests exist; loss-of-metadata warnings, deterministic schema, migration old v1, signer mismatch/replay/rotation/modified audit and missing records; restore SHA-256 and documented metadata equivalence, hold overrides.
- Acceptance: matrix explicitly lists preserved, inventory-only and unsupported for each source FS/format/OS; no content verified label misrepresented as metadata verified; signed scope and independent verifier behavior verified.

### M5 — v2.7 resilient transfer, repair and NAS integration [ ] (P1)
- Depends on M1/M2 and M4 manifest/receipt contract. Local/UNC/NAS staged copy, resumable chunk journal keyed to immutable volume hash, destination approved endpoint; chunk hashes supplemental, final readback SHA-256 mandatory. Optional SFTP/S3 adapter via approved native SDK/rclone with explicit opt-in, host verification, protected credentials, bandwidth limit/schedule, no sync/move/delete. Retry and checkpoint recovery; exact receipt, source scope unchanged. PAR2 optional repair copy with redundancy configurable; no repair in place.
- Tests: dropped network mid-chunk, stale checkpoints, resume wrong version, corrupted/missing chunk, duplicate destinations, multipart ETag mismatch, remote collision, revoked credentials, low space, cancellation, no default outbound traffic, inaccessible mount, receipt replay. PAR2 repair at/beyond recovery capacity, original unchanged.
- Acceptance: restored/copied bytes match trusted manifest all volumes, offline local workflow unchanged, no falsely verified partial remote object or source deletion; recipient can validate without sender.

### M6 — v2.8 storage catalog and deduplication [ ] (P2)
- Depends on M4/M5. Start read-only catalog of package volumes, locations, verified copies, case lineage, capacity and potential duplicate savings (SHA256 + size, no deletion). Prototype one restic/Kopia backend or isolated content-addressed chunk store; per-case/tenant encryption/access boundary, no cross-case dedup by default; original immutable packages and manifest remain independent. If explicitly enabled, cross-case dedup only in authorized trust domain and without exposing duplicate existence to unauthorized users. Refcount/GC disabled until hold and restore tests exist.
- Tests: identical names/different content, same content/different paths/cases, concurrent ingest, chunk tamper/missing, corrupted repository, power loss, key recovery, full restore to separate scratch independently verified, legal hold, authorization boundary and loss of metadata cache.
- Acceptance: reproducible complete reconstruction with original path/data + supported metadata and SHA-256, derived storage footprint reports distinguish logical vs physical bytes, never retire based on dedup success, no automatic pruning.

### M7 — v2.9 / 3.0 lifecycle, automation and enterprise workstation UI [ ] (P2)
- Depends on M4–M6. Hot/warm/cold storage target catalog, forecasting and SMART read-only diagnostics, scheduled scrubs and reverify, configurable retention/hold, restore and migration receipts. Tape adapter via approved tape tooling with offline catalog/volume IDs/load-unload and recall verification; no raw tape assumptions. Keep alerts local, opt-in approved routes. Watched folders require explicit ready marker/stability and nonoverlap; scheduler runs local service/CLI, not automatic evidence deletion. Policy-based destination choices, capacity headroom, overnight quiet hours, PowerShell examples. Case dashboard, coverage/verified vs warning counts, transfer queue, storage saved, measured performance, reports. Derive UI from real status, no dummy metrics.
- Tests: offline scheduler/reboot, duplicate watch event, still-writing file, policy conflict/legal hold, time zones, stale destination, scheduler cancellation and service restarts, scrub tamper, storage migration with original retained, tape media missing or wrong volume, recall restore and SHA-256 verification, capacity estimates accuracy, accessibility and large history responsiveness.
- Acceptance: local workstation supports documented evidence lifecycle from completed logical package to verified recall; storage labels/retention policy configured by agency, not invented; no automated destruction. Real tape tests required before tape marked supported.

### M8 — v3.1/3.2 cross-platform and optional centralized lab service [ ] (P3)
- Depends on M2–M7 mature contracts. Windows/macOS/Linux separate signed distributions; maintain filesystem support matrix, portable scratch/appdata options, no universal EXE claim. Optional authenticated local REST/IPC queue, least privilege, explicit endpoint enable, RBAC examiner/verifier/supervisor/admin, separation of case access/key management, audit/event ordering, encrypted storage and backup. Central coordination optional; agent works offline and reconciles signed event IDs idempotently. No direct access to live evidence by default; distribute verified packages only.
- Tests: native OS builds/launch and filesystem round trips, dependency/architecture matrix, secret leakage, authn/authz/IDOR/case isolation, offline disconnected agent, duplicate/reordered events, controller outage, version mismatch, restore after backup, concurrent jobs/leases, no network during local mode.
- Acceptance: platform certification only within tested support scope, centralized deployment separate opt-in release, offline standalone operations always work, no mandatory service.

## 8. Verification and release gates

| Gate | Existing regression anchors | New coverage |
|---|---|---|
| Source preservation | test_integrity_safeguards.py, test_source_retirement.py, test_derivative_exclusions.py, test_same_folder_output.py | handle/identity race, legal hold, unknown metadata and case isolation, read-only media |
| Archive fidelity | test_archive_performance.py, test_smart_zip.py, test_verification_center.py, test_run.py | exact membership across formats, extra manifest-like member, TAR duplicate/special, 7z listing mismatch, corrupt frames, sparse/ADS/ACL |
| Transactions/recovery | test_hardening_core.py, test_v211_regressions.py, test_metadata_output_layout.py | multiprocess lease and power-loss matrix, split atomic publication, fsync/error injection, prior version preserved |
| Verification/transfer | test_lab_tools.py, test_verification_center.py, test_integrity_safeguards.py | safe generic transfer, hostile bundle, trust anchors and complete portable readback, network resume/recovery |
| Resource/UI | test_performance.py, test_gui_components.py, test_intake.py, test_evidence_browser.py, test_gui_state.py, test_help_content.py | physical topology unknown, large corpus budgets, accessibility/standard user, cancellation and idle scheduler |
| Security and distribution | .github/workflows/ci.yml, docs/CODE_SIGNING.md, src/ForensicPack.spec | pinned backend digests, offline install, dependency licenses/SBOM, code signing and least-privilege; make type errors blocking incrementally |

Validation protocol: run existing suite from src (python -m pytest -q), native Windows 7z plain/encrypted/split test and FORENSICPACK_LARGE_TESTS=1 round trip, test new feature unit/integration/failure corpus, lint/type/security/dependency checks, build offline Windows artifacts and smoke test on clean VM. Run macOS/Linux release tests only when those distributions are claimed. Independently verify selected artifact hashes with a separate tool and compare source and restored object inventories. CI success alone is not courtroom validation; record exact versions, platform, fixture hashes, observed outcomes, unresolved false negative/positive cases, operator instructions and scope. Test only synthetic/known-answer data.

## 9. Implementation workflow and handoff

- [x] Pin baseline and inspect discovered source/tests and historical workflows.
- [x] Reconcile proposals, rank gaps, define candidate adapters and acceptance gates.
- [ ] Complete Git tree inventory and reproduce test matrix (M0).
- [ ] M1 safety; do not begin M2/M3 until documented P0 regression gates pass.
- [ ] M2 portable verifier/distribution.
- [ ] M3 performance and format adapters.
- [ ] M4 metadata fidelity/provenance/policy.
- [ ] M5 delivery.
- [ ] M6 catalog/dedup.
- [ ] M7 lifecycle.
- [ ] M8 platform and optional lab service.

For every future change: create branch from reviewed head; record baseline SHA; inspect existing code and tests; implement smallest coherent milestone; run applicable native and synthetic tests; commit code/tests/docs incrementally only when verified; document skipped tests and blockers, update this file with status, commit SHA, commands/results, migration impact and exact next action. Do not invent capabilities, fabricate results, store sensitive case files, deploy production, or bypass integrity controls. Stop destructive operations if authorization/hold/identity cannot be established. If a dependency cannot be safely integrated, retain existing backend and record limitations. If user authorizes autonomous development, continue only through feasible verified milestones without unnecessary check-ins, and flag genuine blockers.

### Progress log

| Date | Change | Verification | Next |
|---|---|---|---|
| 2026-12-27 | Documentation-only baseline architecture/feature audit, static findings F01–F12, milestones M0–M8 | GitHub pinned source and historical successful CI/smoke/release workflows; no local tests due unavailable clone/pytest/7z; no application code edited | Reproduce M0 on complete checkout, then implement M1 only after authorization |

## 10. Implementation log — development branch

The user authorized implementation following the original audit. Changes through [50d6900](https://github.com/w617/ForensicPack/commit/50d690065f7c5c73f4e4468c070fd22bbd94b6e3) are experimental. The version label stays at the baseline until release validation. No release or merge has occurred.

### Available for synthetic lab tests

- M1 partial. New single archives use private staging and exclusive publication. Generic transfers now reject overlap, existing targets, special files, links and changed inventories. They stage a full tree, verify destination SHA-256 and publish without replacement on supported platforms. Legacy split publication and recognized rebuilds still require transactional recovery. A published archive alone does not prove durable record completion.
- ZIP and compressed TAR member checks now reject aliases, duplicate names, invalid paths and special entries. New manifests identify and hash the exact embedded manifest when enabled. Legacy reverify supports a narrow generated-name fallback. Inventory reports xattr names and ADS coverage separately. Native ADS capture remains pending. Keep source retirement disabled.
- The pack command accepts --strict-result. It requires source retention, strict scan and hashes. Nonzero covers absent results, warnings, skips and incomplete verification. Existing default exit semantics remain.
- M2 partial. More Actions includes Complete Case and Verify Delivery. Both run off the Tk thread. The current modal case operation must finish before the user exits. Recipient verification needs the ForensicPack source/runtime and a separately trusted manifest SHA-256. No sender database is needed. New single-volume ZIP, TAR.GZ, TAR.BZ2 and optional TAR.ZST manifests are supported. No certificate trust validation or standalone signed verifier yet.
- M3 partial. Optional dependencies are pinned in src/requirements-codecs.txt. Use a vetted local wheelhouse and install with python -m pip install --no-index --find-links WHEELHOUSE -r requirements-codecs.txt from src. TAR.ZST uses single-frame checksummed compression and requires complete decoding. BLAKE3 is available by CLI as a supplemental digest. Keep SHA-256. Legacy formats work without these optional packages. Dependency review, GUI capability filtering and packaged codec validation remain open.
- M6/M7 prototypes. Complete Case creates one unencrypted Smart ZIP for a stable folder, retains source, checks the source again, verifies member and archive hashes, optionally replicates to separate folders, counts duplicate logical bytes within that case and writes case-review.json in the private run directory. Duplicates are retained. The receipt is unsigned. An optional CLI signing key signs only the package manifest. The operation embeds case metadata. Use approved storage and review disclosure before distribution. The existing engine requires output outside the source parent. No automatic lock resolution, vendor extraction completeness claim, legal hold service or deletion.

### Reproduction from src

Use synthetic data, an existing empty output directory and an optional separate existing destination. Keep application data and signing material outside the case and output directories.

~~~text
python forensicpack.py complete-case --source D:/Intake/Lab01 --case-id LAB01 --output E:/Fresh --destination F:/Backup
python forensicpack.py verify-delivery --manifest E:/Records/Lab01.manifest.json --archive-dir E:/Fresh --manifest-sha256 TRUSTED_DIGEST
python forensicpack.py pack --source D:/Intake --output E:/New --format tar.zst --hash BLAKE3 --strict-result
python -m pytest -q
python -m ruff check .
~~~

For recipient verification, copy the JSON manifest identified in the receipt and obtain its digest through a separate trusted channel. The example paths are placeholders. Check the review receipt before marking a case complete. If replication or review fails, retain all outputs for inspection and retry into a fresh folder.

### Validation and next actions

- GitHub file retrieval at the audited commit plus the roadmap branch supplied the local test tree. The Git mirror required credentials. Full tracked-tree and distribution inventory remains pending. No production evidence used.
- Linux Python 3.12 baseline after restoring the original root conftest and icons yielded 167 passed, 31 skipped, 6 expected failures. Final run with pytest 9.0.3, zstandard 0.25.0 and blake3 1.0.12 yielded **192 passed, 31 skipped, 6 expected failures**. All 25 new cases passed. Ruff 0.14.10, compileall and diff whitespace checks passed. The original expected-failure markers were retained without modification. No Windows executable was built. No native Windows, macOS, 7-Zip, graphical display, physical-media fault or NAS validation was performed.
- A synthetic one-byte Zstandard truncation initially passed structural verification. The new reader checks decoder EOF and trailing data. Corrupt checksum, trailing bytes and truncation now have regression coverage.
- Next prioritize F01 split/rebuild rollback and durable multi-file commit, F03 safe native 7z listing and isolation before extraction, F05 Windows streams and reparse testing, F08 hold-aware retirement and F10 credential handling. Exercise the dialogs in Windows, verify all release dependencies, confirm independent codec interoperability and benchmark before claiming performance gains. Do not mark M1 complete or publish this branch yet.
- Remaining features include physical topology, adaptive profiling and pause, signed receipt verification, remote resumable copies, recovery parity, storage catalog and dedup backend, retention policy, scheduling, tape, cross-platform distribution, integration with the other forensic tools and centralized administration. See M0–M8 above.

### Development checkpoint — 2026-12-27, through f61a227

- M1 / F01 partial. Publication now stages rebuilds and split sets in a private directory, takes an exclusive per-item directory lock, checks the old volume identities, publishes the entry volume last and journals state in publication.jsonl under the private run directory. Ordinary errors before commit trigger rollback of new volumes, displaced prior volumes and compatibility metadata. A changed or inaccessible target can require manual recovery. Successful rebuilds discard the previous archive bytes after commit. There is no permanent version store yet. Multiple file renames are not a single filesystem transaction. A crash during publication can leave intermediate files. History and state databases remain separate.
- Run python forensicpack.py inspect-publications --output E:/Delivery to list immediate pending entries without mutation. Exit 2 means review required, 1 means error, 0 means none found. Confirm all workers are idle, preserve the entire directory and private run records, then compare against trusted manifests before any manual recovery. The tool cannot determine whether another process is active. Do not remove a lock automatically.
- M3 / F03 partial. Optional requirements-7z.txt pins py7zr 1.1.5. From src use python -m pip install --no-index --find-links WHEELHOUSE -r requirements-7z.txt with approved local wheels. The pack --format 7z --stream-7z option requires native 7-Zip for creation and structural testing, restricts operations to source-retaining single-volume jobs and hashes member bytes via a Python writer factory. It checks the member inventory and declared sizes before decoding, with a 256 MiB embedded-manifest limit. No automatic fallback on failure. Recipient verify-delivery supports these single-volume 7z archives with explicit embedded-manifest metadata and independently trusted manifest digest. Add --ask-password for encrypted recipient checks. No change to the existing native extraction fallback for regular packaging, split sets or history reverification. Do not assume native password transport, isolation or hostile-input resource limits are resolved.
- Baseline reproduced with 192 passes. Linux Python 3.12 and pytest 9.0.3 yielded 204 passed, 31 skipped, 6 expected failures. Ruff, compileall and whitespace checks passed. Seven new streaming tests cover plain and encrypted synthetic py7zr archives, wrong password, wrong hash, extra/missing entries and case aliases. Five publication tests cover metadata failure, interrupted split installation, shorter replacements with unrelated neighboring files, stale lock and read-only inspection. Split tests used synthetic volume bytes. Native 7-Zip, Windows GUI, physical power interruption, cross-process stress, macOS and SMB validation remain pending.
- Next validate native interoperability, improve crash recovery and historical retention, preflight the native extraction path, and continue the outstanding milestones above. Keep development builds isolated from operational evidence.

### M5 partial implementation — through 21dfbd4

Opt-in resumable replication is available under Job History → Replicate Archive and from src with:

~~~text
python forensicpack.py replicate --run RUN_ID --destination E:/Delivery --resume
python forensicpack.py inspect-publications --output E:/Delivery
~~~

Repeat the same replication command after interruption. Select the same run and destination. Optional --archive-dir points at relocated archive volumes. Repeated --destination arguments support multiple targets. Default non-resuming replication remains available and cleans its temporary folder. Resuming a transfer never resumes compression.

The destination retains .fp-transfer-<digest>.partial including archive bytes and filenames until success. Protect that folder as evidence. A marker binds it to the retained run and manifest. A nonblocking OS file lock coordinates writers. On restart the tool rereads the source against retained SHA-256, compares every partial byte to the source in bounded blocks, appends missing bytes, flushes each block, independently verifies every destination volume and publishes via exclusive directory rename. Completed destinations are reverified on retry. Reports record reused bytes or existing delivery verification. This saves rewrites while requiring read traffic. A missing or altered checkpoint, linked file, conflicting writer, changed volume or readback failure requires review. Preserve all affected data and select a fresh separate destination if needed. Inspection is read-only and does not establish process liveness. Regular standalone verification and replication now refuse staging locations.

Linux synthetic validation with Python 3.12 and pytest 9.0.3 passed 217 tests, with 31 skipped and 6 existing expected failures. Baseline was 204 passes. All 13 new cases passed including interruption, split-set restart, independent retries across destinations, altered source/checkpoint/completed archive, hardlink, concurrent lock, CLI and staging checks. Ruff and whitespace checks passed. No native Windows GUI, SMB appliance, physical disconnect, power-loss durability or throughput validation was performed. OS lock, fsync and exclusive rename behavior require native filesystem validation. Use controlled destinations with exclusive access. No SFTP, S3, automatic retry scheduler or recovery parity added. Next test real mounted shares and Windows, including file locks, reconnect behavior, free space exhaustion and publication durability. M1 and M5 remain open.

### M3 partial — Adaptive ZIP preview and packaging

From src run python forensicpack.py profile-zip --source D:/Intake/Case01 for an aggregate estimate. For packaging choose ZIP and Adaptive ZIP in the desktop compression selector or use pack --format zip --compression "Adaptive ZIP" --strict-result with source and output arguments. Existing defaults and Smart ZIP remain available. The manifest records the selected setting.

Each regular file contributes up to 96 KiB from the beginning, middle and end. Samples of at least 128 bytes that shrink at least 5% with level-one zlib select fast Deflate. The remaining files use Store. Header hints are advisory. Preview includes all regular files selected and excludes container overhead. It does not predict time, validate extractions or replace full verification. Sampling adds reads and may update access times. Use stable read-only sources.

Linux synthetic test with 2 MB of repeating text named text.jpg, 2 MB of deterministic random data named noise.log and an empty file, without embedded manifest, produced 4,000,996 bytes using Smart ZIP and 2,011,074 bytes using Adaptive ZIP. Both passed full member verification. This intentionally misleading fixture does not predict field savings. Full suite 224 passed, 31 skipped, 6 expected failures. Seven added cases. Ruff and compileall passed. Windows GUI, native build, real storage throughput and representative corpus validation remain open.

### M3 partial — Storage-aware scheduling

Run `python forensicpack.py storage-plan --source D:/Intake --output E:/Delivery` from src for a read-only JSON preview. Automatic mode permits up to two jobs only when every pending top-level source resolves to a different OS disk from the output. Shared volumes, shared backing disk IDs and inconclusive results cap automatic jobs at one. Standalone fixed mode retains its configured selection. Live performance control still applies storage limits even with fixed workers. CPU, pending work, requested workers and 7z scratch rules may lower concurrency.

Linux uses sysfs partition parents and rejects detected virtual or stacked devices. Windows queries local volume extents and requires one valid extent. Other platforms fall back to one automatic job. This uses local OS metadata only. Separate OS disks can share a controller, physical media or a storage pool. Nested mount points are outside the preview. The hint does not establish evidence isolation or sufficient free space.

Linux synthetic validation passed 231 tests, 31 skipped and 6 expected failures. Seven new cases cover partition mapping, stacked storage, Windows extent decoding, shared and distinct disks, missing and denied lookups, fixed mode and preview without output creation. Ruff and compileall passed. No native Windows execution or speed claim. Before closing M3, compare preview against Windows disk management on two partitions of one disk and separate USB disks, check denied access and SMB fallback, then compare automatic and serial runs for identical verified member digests, resource use and throughput. Keep live limits and verification enabled during disconnect and cancellation tests.

### M3 validation — Serial and automatic packaging equivalence

Three Linux regression cases in `src/test_storage_topology.py` exercise real Adaptive ZIP sessions with synthetic disk hints. Each requests four automatic workers and checks the selected limit against shared disk (one), unknown (one) and distinct OS disks (two). A two-party barrier requires both jobs to enter processing concurrently in the last case. Each case also runs a single fixed worker as a reference.

Both modes passed full content verification. Independent ZIP reads matched the original SHA-256 map for two case folders containing identically named files with different content and empty files. No duplicate member paths or changes to the source file list or contents were observed. Embedded manifests were disabled for this comparison. This checks member identity, not byte-for-byte archive reproducibility or filesystem metadata preservation.

Full Linux suite passed 234 tests with 31 skipped and 6 expected failures. Ruff and compileall passed. Reproduce with `python -m pytest -q src/test_storage_topology.py`. Native disk discovery, Windows, SMB and physical throughput remain open. This checkpoint changes tests and documentation only.

### M3 validation — Embedded manifest consistency

Extended the serial versus automatic Adaptive ZIP comparison to run with embedding both enabled and disabled under all three simulated disk layouts. The six combinations check unique ZIP file paths, exact inventory per archive, separation of the two cases, JSON file hashes and independent SHA-256 reads against original inputs. With embedding enabled, each archive must contain exactly one additional file matching the JSON declaration, its recorded digest and the retained text manifest bytes. Text archive paths and SHA-256 entries must agree with the JSON records. With embedding disabled, the JSON reference must be null and no extra files are permitted.

Linux validation with synthetic inputs passed 237 tests, with 31 skipped and 6 expected failures. Ruff and compileall passed. Reproduce with `python -m pytest -q src/test_storage_topology.py`. These checks establish consistency for generated ZIPs. Independent tamper detection, signature trust and native Windows or SMB behavior require separate validation. No runtime changes.

### M3 validation — Offline ZIP tamper detection (2026-12-28)

Six synthetic Adaptive ZIP tests in `src/test_verification_center.py` moved the input folder away before checking the original and a separate delivery copy. Both verification layers accepted the original. Each rebuilt copy passed Python ZIP CRC checks but failed retained-run verification at the archive SHA-256 check. Direct member verification independently reported hash mismatches for same-length changes to evidence or the embedded manifest, missing members for either omission, an unexpected file for an addition and a duplicate for a repeated evidence path.

Original archive, retained JSON and text manifests and original audit log stayed byte-identical. History preserved the initial PASS separately from failed rechecks. Reproduce with `python -m pytest -q src/test_verification_center.py -k offline_zip`. Linux suite passed 243 tests with 31 skipped and 6 expected failures. Ruff and compileall passed. Tests and documentation only.

These results assume trusted retained records. Next validate offline signature trust with a separately provisioned public key, including wrong-key and modified-manifest cases. Native Windows and SMB remain open.

### Offline signature interoperability — 2026-12-28

Eight Linux tests exercised actual detached signatures from signed ZIP runs. A separate test verifier using cryptography and PEM public keys accepted the exact retained JSON bytes for RSA-2048 PKCS#1 v1.5 SHA-256 and ECDSA P-256 SHA-256. Both rejected a different key, changed case name and changed signature. Test keys were temporary. With the original source moved away, verify_delivery accepted both intact deliveries against the supplied manifest digest and rejected the altered manifests against the original digest.

**Open gap** — src/sidecars.py signs manifests. src/case_workflow.py verifies a separately trusted digest. The public-key checks above exist only in tests. A content_verified result makes no claim about signer identity. No certificate-chain validation was tested.

**Next milestone** — Add an explicit offline verification option accepting a detached signature and an independently provisioned PEM public key. Verify exact manifest bytes before parsing and bind subsequent archive checks to those same bytes. Report key fingerprint, signature status and content status separately. Preserve digest-only workflows. Never infer trust from an accompanying certificate. Require failure without fallback for missing, malformed, unsupported or mismatched credentials when signature verification is requested. Test both algorithms, unavailable dependency, changed archive with valid signature, and nonzero CLI exits for all failures. Keep all verification offline.

Run `python -m pytest -q src/test_verification_center.py -k independent_manifest_signature` with cryptography installed. All eight ran. Full suite passed 251 tests with 31 skipped and 6 expected failures. Ruff and compileall passed. Tests and documentation only.

### Recipient verification contract — 2026-12-28

Six new cases extend the RSA and ECDSA matrix to 14 tests. Each uses a separate delivery directory, fresh application data location and unavailable source path. The test harness checks signatures independently. The existing CLI receives only the original trusted SHA-256 value as a trust input.

| Delivery condition | Independent signature check | Current digest-only CLI | Proposed signature-required mode |
|---|---|---|---|
| Original | Valid | 0, content_verified | Valid signature, verified content, exit 0 |
| Missing or changed ZIP | Valid | 1, archive rejected | Valid signature, failed content, exit 1 |
| Changed manifest | Invalid | 1, digest rejected | Invalid signature, content unchecked, exit 1 |
| Wrong public key or changed signature | Invalid | 0, content_verified | Invalid signature, content unchecked, exit 1 |
| Missing signature | Unavailable | 0, content_verified | Missing signature, content unchecked, exit 1 |

The changed ZIP contains an additional file and still passes ZIP CRC validation. A valid signature covers the manifest bytes. Archive verification must still run. An independently trusted digest can establish content integrity without identifying the signer.

**Implementation acceptance criteria, pending application changes**

1. In src/cli.py retain --manifest-sha256. Add paired --trusted-public-key and --signature arguments. Require a digest or the complete pair. Reject incomplete options with exit 2. When all are supplied require both checks. Never select a key from delivery contents automatically.
2. In src/case_workflow.py read manifest bytes once. Authenticate those bytes before parsing, then reuse existing archive and member checks including final readback. Keep the original Python digest API compatible. Use the signing formats in src/sidecars.py and load the optional cryptography dependency only for signature mode.
3. Report signature_status, content_status and SHA-256 fingerprint of the DER SubjectPublicKeyInfo separately. Distinguish not_requested from verified. No identity or certificate-chain claims. Return exit 1 on unavailable crypto support, unreadable credentials or verification failure. Never fall back silently.
4. Repeat this matrix through the proposed CLI with both algorithms. Add conflicting digest and signature, malformed PEM, missing dependency and offline-only execution. Preserve the existing digest regression cases. Require no writes to recipient inputs.

Linux full suite passed 257 tests with 31 skipped and 6 expected failures. Ruff and compileall passed. Run python -m pytest -q src/test_verification_center.py -k independent_manifest_signature with cryptography installed. This checkpoint updates tests and planning only. Native signature-required mode remains open.

### Examiner workspace — development build

Launch with python src/forensicpack.py gui. Dashboard is now the landing page. Menu collapses the sidebar. Packaging retains the existing form, queue, verification mode, performance controls and log across navigation. Evidence browser and Job history open their existing full tools. Set case details applies metadata to the next packaging form without starting a job. Complete case retains its own prompts.

- Dashboard, Verification and Chain of custody share a paged local search and run selection. Counts cover the current 50-row page. Double-click a run to inspect it in history. Refresh after external changes or short jobs. Verification shows historical results, offers the existing delivery check and leaves signer identity unverified.
- System graphs show up to 60 samples of CPU, RAM and aggregate disk rates while Dashboard is open. Missing psutil or unavailable counters produce an unavailable state. Rates are system-wide. They do not measure a specific archive or device.
- Chain of custody combines run and recheck timestamps with operator-entered transfers. Recording a transfer creates an additive custody_notes table in local history.db on first use. Manual notes include UTC recording time, run ID, retained manifest digest, releasing and receiving custodians and purpose. They are unsigned, editable outside the application and excluded from current bundle exports. Preserve the local database under case policy. These notes do not authenticate a handoff or change original audit files.

Validation on Linux: 273 passed, 32 skipped, 6 expected failures. Ruff and compileall passed. Sixteen new headless tests cover status precedence, rate calculations, persistence, separation of run histories and rejected note inputs. The new Tk navigation smoke test requires a display and was skipped. No native GUI rendering, Windows executable or live disk counter validation here.

Before release run src/test_workspace.py with a display, exercise all six sidebar destinations, theme changes and collapsed navigation at 100% and 150% scaling, verify case metadata on a disposable package and check history refresh after reverification. Confirm disk readings under load, then verify a transfer survives restart without changing retained audit bytes. Signed custody exports and integrated signer authentication remain open.

### Recipient signer authentication — implementation checkpoint (2026-12-28)

Implemented offline detached RSA (2048-bit minimum) and ECDSA (256-bit minimum) verification in `src/provenance.py`. The existing signer formats remain compatible. `verify-delivery` accepts either an independently communicated `--manifest-sha256` or the complete pair `--trusted-public-key PEM --signature SIG`; if both trust methods are provided, both must pass. Exact bytes are authenticated before parsing. A successful result reports content status, signature status and trusted-key fingerprint separately, without claiming certificate-chain validation, revocation or identity of a person. The existing Verify Delivery UI now explicitly selects the trust method. No implicit key discovery, fallback, or network access.

Acceptance: full RSA/ECDSA original/wrong key/changed manifest/changed signature/changed or missing archive/missing signature matrix now executes the production CLI, along with conflicting digest, malformed PEM, missing dependency and incomplete option tests. Input files unchanged. Linux full suite: 267 passed, 34 skipped, 6 expected failures (environment lacks some optional dependencies); Ruff and compileall passed. Windows GUI interaction, native 7z and hardware validation remain open. M2 recipient command is available in the existing offline CLI, not a separately distributed binary yet. M4 signer verification partial; trusted key provisioning and signed custody remain distinct tasks.

### Signed custody attestations — implementation checkpoint (2026-12-28)

Additive signed custody table and offline commands:

- `record-signed-custody --run RUN --sender A --recipient B --purpose Intake --signing-key PRIVATE.pem --trusted-public-key TRUSTED.pem`.
- `export-signed-custody --run RUN --output NEW.json --trusted-public-key TRUSTED.pem`.
- `verify-signed-custody --input NEW.json --trusted-public-key TRUSTED.pem --expected-head SHA256`.

Each event signs canonical JSON containing the run, retained manifest SHA-256, UTC recording time, sequence, prior envelope digest, and named custodians/purpose. Existing entries must verify under the supplied trusted key before append; retained manifest changes refuse append. A transaction serializes appends. Export is exclusive and contains only signed custody events, with no private key or archive bytes. The offline verifier checks each link/signature and returns an independently retainable head digest. Keep that digest separately to detect suffix truncation/rollback; without it chain completeness is explicitly not established. This is operator-key attestation, not recipient countersignature, identity certification, proof of physical transfer, trusted timestamp or key rotation. Legacy local notes remain unsigned; their storage is unchanged. Single-key chains only. Keep keys outside evidence locations. GUI integration and authenticated chain-of-custody deployment policy remain open.

Acceptance: Linux tests cover valid two-event roundtrip, manifest mutation, signature tamper, wrong key, reordering, external checkpoint truncation detection, export collision, original manifest/history unchanged. 269 passed, 34 skipped, 6 expected failures; Ruff and compileall passed. M4 partial; native Windows and key custody testing remain open.

### Local lifecycle foundation and portable distribution recipe — 2026-12-28

Added local case-policy history, explicit hold and inclusive UTC retention date, read-only package catalog and logical duplicate estimate, explicitly supplied hot/warm/cold/NAS directory capacity probes, and sequential integrity scrub commands. A SQLite write reservation protects the configured case policy across source retirement. Hold/retention denies optional retirement; missing case ID denies retirement when active policies exist. This is a workstation policy keyed to operator-entered case metadata, not an enterprise legal-hold service or filesystem ACL. No automatic deletion, release upon expiry, cross-case chunk store, NAS discovery, tape commands, or capacity claims. Cross-case logical estimates require explicit opt-in. Scrub records independent checks and returns nonzero on review; can be invoked by an external local scheduler with explicit run IDs. It does not repair damaged data. Existing source-retirement prerequisites remain intact.

Commands: `set-case-policy --case-id ID --hold on --reason REASON [--retain-until YYYY-MM-DD]`, `storage-catalog [--cross-case] [--target hot PATH] [--target nas PATH]`, `scrub --run RUN` (repeat for multiple runs).

Added `src/recipient_verify.py`, a headless source entry point with no sender database or GUI, plus development-only cross-platform build workflow for separate verifier and desktop artifacts on Windows/macOS/Linux. This workflow does not release or deploy; native build results are pending and must be checked before distribution. No claim of code signing, notarization, full ADS/ACL preservation, or native hardware compatibility.

Validation: Linux full suite 273 passed, 34 skipped, 6 expected failures; Ruff and compileall passed. A synthetic package with requested source retirement was retained by an active legal hold, successfully scrubbed, then detected a deliberately appended archive byte without changing original evidence. Independent headless verification succeeded with the source relocated and fresh recipient appdata absent. M2/M4/M6/M7/M8 remain partial; physical NAS, tape, PAR2, content-addressed restore, remote adapters, watch/scheduler service, native metadata and production-ready cross-platform distributions remain open.

### Ready-marker watch adapter — 2026-12-28

`watch-once --watch-root WATCH --output-root DELIVERY [--minimum-age 60]` processes immediate case directories only when an adjacent NAME.ready.json contains {"case_id":"..."}; both marker and case inventory must be old enough and remain stable before packaging. Separate output/appdata paths are required. Explicit local scheduler invocation is supported; no resident watcher/service installed. Input must be exclusively controlled and stable; age and inventory checks are not filesystem snapshots. Deterministic new destination and SQLite claim prevent repeated delivery on subsequent scans; interrupted or failed claims require examiner review and are not retried automatically. Original evidence and markers remain untouched. This is a manual scheduling integration, not a full background scheduler with retry/failover. Tests: successful real synthetic watch packaging, duplicate invocation, absent/recent/invalid markers, root overlap and marker path escape rejection. Full suite 276 passed, 34 skipped, 6 expected failures; Ruff and compileall passed.

### Shared UI theme and broader regression validation — 2026-12-28

Updated shared ttk styles for buttons, entries, readonly selectors, tables, headings, scrollbars, checkboxes and dialogs; default text/listbox colors follow the current theme. Existing packaging controls and navigation remain intact. Virtual-display test now explicitly opens Packaging and maps the withdrawn window before checking queue visibility and filtering, rather than treating the hidden Dashboard's widgets as visible. Added display-dependent style and theme-switch test. Linux actual Tk virtual display with pinned optional codecs and py7zr: 307 passed, 10 skipped, 6 expected failures. Ruff and compileall passed. Native Windows and macOS appearance and physical disk tests remain outstanding. This is shared theme modernization, not a complete redesign of every dialog.

### Branch tree integrity checkpoint

Post-publication comparison revealed that the Git tree connector had created partial trees instead of incorporating the supplied base tree. An additive corrective commit reconstructs the complete original 30e7b8b tree with only the intended tested updates; unchanged files, tracked release artifacts and existing history are retained. The branch is checked against original tree entries before publication. No production merge or deployment. No evidence files are used in testing.

### Secondary storage and Windows smoke test

Use vault-store --run ID --vault EXISTING_DIRECTORY and vault-restore with the same flags plus --output NEW_DIRECTORY. Add --cross-case to both commands only within an approved shared security domain. Default isolation is by case or missing-case run. Use a trusted dedicated directory outside evidence and local history, with restricted write access. Keep history, manifests, checksums and audit records independently backed up. Only identical whole volumes share space. No deletion, garbage collection, encryption or automatic migration. Rerunning store checks existing objects before reuse. Verify restored archive contents separately with the verification center.

Acceptance tested with synthetic ZIP on Linux including isolated pools, shared reuse, loss of package, independent restoration, no replacement and corruption refusal. Full suite 285 passed, 33 skipped, 6 expected failures. Changed-file Ruff passed. Prior native matrix Linux and macOS succeeded. Windows dashboard mapping assertion failed. Navigation smoke test now pumps Tk events before checking visibility, pending native rerun. NAS hardware and simultaneous writers unvalidated.

### Optional PAR2 recovery

Install par2cmdline separately on trusted PATH (external GPL utility, no bundled binary). Use par2-create --run ID --parity NEW_DIRECTORY on a healthy retained archive. Save returned index_sha256 independently in a trusted record. Use par2-recover --run ID --parity DIRECTORY --index-sha256 PIN --output NEW_DIRECTORY with optional --damaged DIRECTORY. Keep local records accessible. Fixed generated volume aliases isolate tool input. Creation requests 10 percent redundancy and checks parity. Recovery checks pinned index and parity hashes before invoking repair, then verifies every output against retained SHA-256 before exclusive publication. Budget scratch space for multiple archive copies. Use only private, trusted working directories outside source evidence.

Linux par2cmdline 0.8.1 synthetic ZIP passed one-byte recovery, damaged-input preservation, bad pin, excessive loss and parity tampering tests. Full suite 286 passed, 33 skipped, 6 expected failures. Changed-file Ruff passed. Multipart scale, other PAR2 versions, Windows and macOS recovery remain untested. This covers archive recovery only. Job crash recovery and retention of orphan scratch directories still need work.

### Persistent local scheduling

Register schedule watch --name intake --watch ROOT OUTPUT --every 300 or schedule scrub --name daily --run ID --every 86400 (repeat --run for multiple packages). Optional --delay specifies initial seconds. Use schedule serve in a dedicated foreground process or invoke schedule tick from an OS scheduler. No service installed. First eligible poll runs the job. Intervals start after completion and missed intervals coalesce. Use schedule list for state, Unix due time and latest result. Use schedule pause or schedule resume with --name NAME. A crashed runner leaves a running claim. Stop all runners, inspect the actual package and watch ledger before schedule acknowledge --name NAME, which pauses that schedule. Manual resume does not clear watch claims. Restrict write access to local application data.

Acceptance on Linux with synthetic evidence included pause/resume, stable marker packaging, persistent due times, suppressed duplicate scrubs, interrupted claim isolation and detection of archive tampering. Full suite with external PAR2 available 288 passed, 33 skipped, 6 expected failures. Changed files passed Ruff. Long-running service supervision, multi-host coordination, full crash recovery and native reruns remain open.

### Optional remote transfer

Use remote-send --run ID --config FILE --remote lab:bucket/prefix with a dedicated, access-restricted rclone profile (external MIT tool on trusted PATH). Use only trusted configs, endpoints and scratch space. SFTP requires an independently verified absolute known_hosts_file. Custom S3 endpoints require HTTPS. Credentials stay in the external configuration or provider credential chain. No remote operations run by default. Save the returned id. To restore use remote-restore with the same arguments plus --transfer-id ID --output NEW_DIRECTORY. Retain the local history, manifest and audit records separately.

Uploads use a random namespace, immutable copy mode and full download verification per volume. This costs network egress and local temporary space. No backend object lock guarantee. An interruption leaves an incomplete remote_attempts record and may leave partial remote data. Review before retry. No automatic remote deletion or overwrite of local packages.

Linux synthetic SFTP loopback with rclone 1.60.1 passed host key refusal, send/readback, byte-identical restore and same-length corruption rejection. Shortened file also rejected at transport. HTTP S3 endpoint refusal tested. No live S3, external server, credential or production hardware validation. Full suite 290 passed, 33 skipped, 6 expected failures, one pytest plugin deprecation warning. Changed Python files passed Ruff.

### Scheduled tier replication

For a dedicated trusted directory outside source, package and record paths, provision a .forensicpack-media text file containing the expected media ID. Run schedule replicate --name daily-copy --run ID --tier cold --root DIRECTORY --media LAB1 --days 30 --every 86400 and use schedule tick or serve. Repeat with distinct names and destinations for hot, warm, cold or operator-mounted LTFS. Ages are minimum days since completion, chosen by the operator. No deletion or automatic demotion. Labels prevent accidental substitutions and are not device authentication.

Each pass verifies existing volumes, adds missing volumes exclusively, refuses damaged or partial files and records successful readback in placements. Verify the recorded directory through the verification center. Do not consume partial directories. Linux synthetic filesystem acceptance covered waiting, initial placement, reuse, wrong medium refusal, corruption refusal and original preservation. 291 passed, 33 skipped, 6 expected failures, one plugin warning. Changed Python files passed Ruff. Physical NAS, LTFS, media flush, robotic changers and tape hardware unvalidated.

### Storage activity interface

Workspace > Storage activity presents the latest 200 records per category from local schedules, remote attempts and tier placements. Filter by run, schedule, media or status. Select a row for receipt details and refresh to reload local history. Recorded verification is historical. The view performs no media checks and opens no remote connections.

Acceptance on Linux with a virtual display and real Tk application included navigation, displaying a synthetic cold-storage receipt, filtering it out and clearing selection details. Full display-enabled suite with PAR2 and loopback SFTP 315 passed, 10 skipped, 6 expected failures and one pytest plugin deprecation warning. Changed files passed Ruff. Native Windows and macOS validation pending.

### Recovery after abrupt publication exit

After stopping writers, inspect-publications --output DIRECTORY identifies interrupted output. Use recover-publication --run PRIOR_COMPLETED_ID --output NEW_DIRECTORY outside the package and source. The retained history and matching manifest bind volume names and digests. Recovery searches the lease and output independently for each volume, verifies the isolated copies and publishes exclusively. Inspect the restored package through the verification center. The interrupted generation, its lease, and prior audit records remain untouched. This cannot reconstruct unrecorded bytes, clear leases, or resume an interrupted compressor.

Linux subprocess terminated with os._exit after installing the replacement archive and before metadata publication. The prior archive recovered byte for byte. Tests confirmed preservation of both interrupted output and source, refusal of overwrite and rejection of corrupted backup. Display-enabled regression 316 passed, 10 skipped, 6 expected failures, one plugin deprecation warning. Changed-file Ruff passed. Sudden power loss and filesystem durability remain unvalidated.

### Optional offline lab registry

Use lab-export --station DESK1 --run ID --signing-key PRIVATE --trusted-public-key PUBLIC --output NEW_FILE on the workstation. Repeat --run to select additional packages. At the central examiner workstation use lab-import --station DESK1 --input FILE --trusted-public-key PUBLIC with an independently provisioned station key. Use lab-list for latest accepted status per station/run or Storage activity for received reports. Transfer reports through an approved channel. Reports contain run identifiers, volume counts, recorded verification/status, manifest digests and workstation metadata. They are signed but unencrypted. No evidence contents or source paths are required at the center.

Use distinct station keys and trusted local databases. Back up sequence state and accepted reports. Import in order, as older reports cannot be backfilled. Key replacement requires administrative review. Imported statements do not independently verify packages. Central policy enforcement, user roles, automatic key rotation and online fleet controls remain open.

Synthetic separate workstation and registry databases tested with ECDSA. Wrong station, wrong key, replay, stale sequence, changed key and modified report rejected. Receipt surfaced in Storage activity. Display-enabled suite 317 passed, 10 skipped, 6 expected failures and one plugin warning. Changed files passed Ruff.

### Experimental Windows NTFS companion capture

On Windows use ntfs-capture --source PATH --output NEW_DIRECTORY on stable NTFS evidence with a separate trusted destination. Keep the returned index_sha256 independently. Use ntfs-verify --input DIRECTORY --index-sha256 PIN on any platform. Secure this directory like the evidence itself. The index maps relative paths and ordered streams to sequential numbered binary files starting at zero. It includes default file SHA-256 and base64 owner, group and discretionary ACL security descriptors. Native enumeration uses FindFirstStreamW / FindNextStreamW and GetFileSecurityW. Capture checks stream contents twice, reads back stored copies and rejects observed metadata or inventory changes. This is a separate acquisition. It does not add the companion automatically to existing archives, authorize source retirement, capture SACLs or apply ACLs on restore.

Linux injected-reader tests passed ordinary and empty streams, changing stream refusal, destination protection, bad pin and tamper detection. Native ADS integration test added and skipped on Linux. Windows NTFS behavior is unvalidated. Display-enabled regression 319 passed, 11 skipped, 6 expected failures and one plugin deprecation warning. Changed files passed Ruff.

### Experimental NTFS restore

Use ntfs-restore --source ORDINARY_COPY --input COMPANION --index-sha256 PIN --output NEW_PATH on Windows. Source must have the same relative paths and ordinary file contents. Only streams recorded in the pinned companion are reconstructed. The companion cannot supply ordinary bytes. By default new copies inherit destination security. Optional --security-reference LIVE_TREE requires matching owner, group and DACL descriptors from the live filesystem before applying them to staged copies. The command does not pass imported descriptor bytes to Windows. Use an isolated, access-controlled staging parent. Restricted permissions can block readback or cleanup, requiring manual review. No SACL, timestamp, hardlink or sparse restoration guarantee.

Synthetic writer tests passed stream readback, security application dispatch, input mutation rejection, destination isolation and overwrite refusal. Linux display-enabled suite 320 passed, 12 skipped, 6 expected failures and one plugin warning. Ruff passed. Native Windows capture and restoration tests remain unrun, including actual ACL application.

### Signed custody desktop workflow

Select a finished run under Chain of custody and open Signed custody. Supply an independently trusted public key. Verify shows signed events separately from unsigned timeline notes. Use Sign transfer to choose the private key for that event, or Export signed chain to create a new JSON receipt. Keep the latest head separately. An optional independent head is checked before append inside the database transaction, or during verification and export. The signed key identifies a signer, without independent identity checks on named participants. Export now requires the retained manifest to match the signed binding. Detached receipt verification remains available without history.

Synthetic ECDSA tests exercised actual Tk sign, verify and export controls with injected file choices, detached verification, checkpoint refusal without insertion and changed-manifest refusal without output. Display-enabled Linux regression 322 passed, 12 skipped, 6 expected failures and one plugin warning. Changed files passed Ruff.

### Pre-publication process crash recovery

New attempts persist local phase checkpoints and a digest of sorted archive paths, sizes and SHA-256 source digests when available. Use recovery-list to inspect active or interrupted attempts. Stop all writers first. Run restart-job --run ID --output NEW_DIRECTORY --writers-stopped for an eligible interrupted item. This is a fresh strict package with source retention, audit linkage, member verification and a new run ID. Existing partials and history remain untouched. The operator assertion is not a process-liveness test. If hashing was incomplete, inspect the source independently and use --accept-fresh-inventory only when accepting a new baseline. Changed bound contents fail before compression.

No passwords or key paths in checkpoint settings. Encrypted, signed, dry-run, legacy, publication and post-commit jobs require separate review. Use recover-publication for a matching prior generation. No in-place compressor resume, automatic retirement retry or power-loss durability guarantee. Preserve and restrict local history.

Linux subprocess exits during inventory, hashing, compression and verification passed. Verified rejection of changed bound data, refusal of unacknowledged fresh inventory, preserved prior attempts and source retention despite initial deletion option. Full display-enabled suite 326 passed, 12 skipped, 6 expected failures and one plugin warning. Changed code passed Ruff.

### Dashboard recovery and post-commit reconciliation

Dashboard > Recovery lists jobs with unfinished checkpoints, last phase, source and operator action. Stop all writers before proceeding. Restart creates a new subdirectory under the chosen parent and runs off the Tk thread. Fresh inventory explicitly requires operator acceptance. Encrypted, signed and dry-run attempts stay manual. Publication and metadata interruptions require inspection. The dialog does not delete any partials.

After publication commits, history now records retained artifact paths and manifest digest before optional source retirement. Use Reverify package or reconcile-job --run ID --writers-stopped. Only an eligible interrupted committed run passing manifest binding, retained record, volume, structure and member checks is reconciled. Its history stays at warning because original completion and retirement cannot be inferred. No retirement retry. A crash between publication journal commit and database checkpoint still requires manual inspection.

Linux forced-exit test after commit rejected damaged output, accepted restored original bytes, retained source, recorded warning and refused repeat reconciliation. Actual Tk dashboard recovery dialog tested refusal, acceptance, separate output and source preservation. Display-enabled regression 328 passed, 12 skipped, 6 expected failures, one plugin warning. Changed Python files passed Ruff. Native UI and storage power failure validation remain open.

### Password handling for archive tools

Use pack --ask-password for a confirmed non-echoing terminal prompt. The legacy --password option remains visible in the parent command line. 7-Zip creation, testing and verification extraction now receive password input through a private stdin pipe. Sensitive tool diagnostics are suppressed. Single-line UTF-8 input up to 1024 bytes is supported. No command-line fallback.

Real Linux 7-Zip 25.01 with a synthetic Unicode password passed creation, extraction, correct password verification and wrong password rejection. Captured child arguments excluded the secret. A cancellation test initially exposed an incompatible keyword on unprotected extraction, now fixed. Display-enabled regression 337 passed, 4 skipped, 6 expected failures, one plugin warning and two Tk finalizer warnings. Changed files passed Ruff. Other 7-Zip versions and Windows console encoding remain unvalidated.

### Protected job recovery

New signed or encrypted attempts store a protection policy with encryption flag, public-key fingerprint and optional certificate digest. No passwords, key paths or private keys are added to recovery settings. Older protected checkpoints without this policy stay manual. Dashboard Recovery requests credentials when necessary. For restart-job supply --ask-password for a new confirmed archive password, --signing-key and --trusted-public-key for original signer continuity, and --certificate when originally supplied. A restart creates an independent package from rechecked ordinary evidence. It cannot establish that the new password matches the original. For reconcile-job use --ask-password for the original password and --trusted-public-key for signed packages. No private key required for reconciliation. Keep all keys outside evidence.

Synthetic ECDSA plus real 7-Zip forced-exit tests passed at verification and after commit, including wrong signer, omitted encryption, wrong password, corrupted signature, changed replacement password, original preservation and checkpoint secret exclusion. Display-enabled regression 339 passed, 4 skipped, 6 expected failures and one plugin warning. Tk test cleanup moved to the main thread. Changed files passed Ruff. Protected dialogs and native Windows/macOS remain to be exercised separately.

### Enforce historical regression tests

Removed blanket expected-failure overrides for private report layout, symlink policy and Windows queue mapping. Tests now assert private report location and contents, no source removal on denied cleanup, warning state and omission of live and dangling links while preserving the real file exactly once. The queue check pumps actual Tk events. No change to application behavior in this milestone.

Display-enabled Linux full suite with FORENSICPACK_LARGE_TESTS=1 and real 7-Zip 25.01 passed 346 including a 128 MiB split-volume creation and reverification. Three Windows-only tests skipped (NTFS capture, restore, locks), zero expected failures, one pytest plugin deprecation warning. Changed files passed Ruff. Earlier 3c1047b GitHub run 52357738955 completed Windows and Linux successfully, macOS canceled. New revision native results pending.

### Desktop encrypted restart and prompt checks

The Tk recovery test now exercises encrypted 7-Zip restarts with synthetic, injected masked prompt values. Mismatched confirmation creates no directory. The confirmed replacement password opens the new archive and the previous password fails. CLI delivery verification and reverification now use the same non-echoing prompt as packaging and recovery. Simulated getpass echo fallback and confirmation mismatch both refused.

Linux display-enabled run with large split-volume validation 348 passed, 3 Windows-only skips, no expected failures and one plugin deprecation warning. Changed files passed Ruff. Earlier password-pipe revision 8eeddfd passed Windows and Linux build jobs. Full latest native matrix still pending.

### Opt-in signed lab administration

At the trusted central workstation use lab-policy initialize --admin-key PRIVATE --admin-public PUBLIC --reason TEXT. This permanently switches that local registry to managed import. Existing records remain readable. New imports require enrollment, including previously known workstations. Use lab-policy enroll or rotate with the same admin options plus --station NAME --station-key STATION_PUBLIC. Use revoke with the name, admin options and reason only. Assign distinct keys. Rotation preserves the station sequence floor. Do not reset workstation counters. Save the returned head independently and use lab-policy status --expected-head DIGEST to check it.

The administrator signs policy changes and enrolled workstations sign reports. No server or private key storage required. Verify public keys independently. Restrict local database and bootstrap access with OS permissions. Signatures cannot prevent an attacker with database replacement access from replacing the trust root or reverting the entire registry. This is workstation authorization, not multi-user OS isolation. Central administrator key succession and fleet distribution remain open.

Synthetic tests exercised enrollment, role separation, revocation, rotation, stale head, policy truncation, rollback of invalid initialization and historical record retention. Corrected optional dependency handling after a regression test exposed public-key access before the dependency check. Display-enabled Linux large suite 349 passed, 3 Windows-only skips, one plugin warning. Ruff passed. Prior f7cec8d GitHub Windows and Linux builds succeeded, macOS canceled.

### Lab administration desktop

Storage activity > Lab administration displays the current administrator fingerprint, policy head, enrolled count and signed change history with station and reason filtering. Initialize, enroll, rotate, revoke and import use the same checks as the CLI. Review fingerprints independently before confirming. Selected key and previous policy head are checked again during the write transaction. If signature verification fails, refreshing clears the view and disables operations. Private keys are selected per change.

Tk test used synthetic keys and injected choices, exercising cancellation, initialization, enrollment, filtering, stale policy refusal and controls disabled after tampering. Linux display-enabled large regression 350 passed, 3 Windows-only skips and one plugin warning. Ruff and whitespace checks passed. No live lab configuration changed.

### Evidence browser selection review

Find performs a case-insensitive name search in the current directory on a worker thread. Matching precedes the 5,000-result limit. Clear restores the unfiltered listing. Column headings sort by name, type or numeric bytes. The selection summary counts files, file bytes, folders and excluded entries separately. It never estimates nested folder size. Sorting retains selected identities. Replacing a listing clears selection to prevent accidentally queueing hidden items.

Tk acceptance covered filtered results, selection clearing, size sorting, selected paths and byte totals. A bounded listing test confirmed that matches after the normal cutoff are found. Linux display-enabled large suite 352 passed, 3 Windows-only skips and one plugin warning. Ruff and whitespace checks passed.

### Workspace history filters

Dashboard, Verification and Chain of custody now count the full current search before paging. Choose All, Failed, Review, Incomplete, Unchecked or Verified. Incomplete is an overlapping workflow filter and does not establish that a process stopped. Historical checks do not verify current media. Search and counts share a SQLite read snapshot, use the latest verification event and load detailed records only for the visible page. Filtering is synchronous and large registry latency remains unbenchmarked.

Synthetic 57-run test confirmed an older failed check beyond page one, partial last page, literal wildcard handling and incomplete counts. Tk navigation confirmed empty-result selection clearing and reopening an incomplete job. Linux display-enabled large regression with real 7-Zip and PAR2 passed 354, skipped three Windows-only tests and emitted one pytest plugin deprecation warning. Ruff and whitespace checks passed.

### Large history performance

SQLite now groups dashboard counts before loading page details and indexes the stable start-time/run-ID order. A parity test compares all six filters against the existing desktop classification over 180 combinations, including same-time verification events, pagination and stable ordering. Keep both classifications aligned when adding statuses.

Local synthetic benchmark on 50,000 runs and 10,000 failed checks, four first-page queries per filter, median elapsed time excluding fixture and index creation. All decreased from 142 to 74 ms and Failed from 130 to 107 ms. This measures local queries only. Large searches still run synchronously and the new index consumes disk space. Display-enabled Linux regression with large split-volume tests passed 355, skipped three Windows-only cases and emitted one plugin warning. Ruff and whitespace checks passed.

### Background workspace searches

Dashboard, Verification and Chain of custody run their paginated searches on a worker with a separate database connection. Tk polls for results and discards stale requests. Rapid changes retain only the latest pending search. An active query still runs to completion, so a new search can wait behind it. The existing detail timeline still loads synchronously.

A controlled Tk test blocked the first query while navigating through Packaging to Verification, then verified that only the latest search ran next and populated the table. Display-enabled Linux regression with large archive tests passed 356, skipped three Windows-only cases and emitted one plugin deprecation warning. Changed files passed Ruff and whitespace checks.

### Desktop visual redesign

Added icon navigation, larger shared table typography, archive health and local application data volume cards, CPU and RAM traces, disk rates, a dedicated evidence details panel and a chronological custody view. Verification separates the original structure and member outcomes from the latest recorded check. Storage capacity refers to the history volume, not every attached evidence drive. The timeline displays local history and unsigned notes. Signed evidence remains in the separate signed custody dialog.

Real Tk screenshots on Linux used five synthetic packages and one deliberately damaged archive. Display-enabled large regression 357 passed, 3 skipped (Windows NTFS and locks), one plugin deprecation warning. Ruff passed. Native appearance, high DPI and smaller displays remain unvalidated.

### Desktop operations

Storage activity → Operations provides 30 finite CLI forms. Review arguments before dispatch to a spawned process. Paths with spaces remain single arguments. Enter paired values with | and repeated values on separate lines. The persistent runner and interactive password prompts stay outside this dialog. Linux Tk rendered all forms and executed a lab-list child. Two targeted tests passed. Frozen worker startup remains a native release gate.

### Recovery and NTFS checks

Validate companion paths, stream uniqueness, sizes and ordinary digests even with a matching index pin. Bind signed recovery to retained manifest bytes before and after archive checks and require the same manifest path during reconciliation. Targeted Linux tests 15 passed, five skipped (native NTFS and optional tools). Windows filesystem acceptance remains pending.

### Scheduled storage and optional managed collection

schedule replicate now supports nas with a labelled mounted directory. Existing copies remain intact. schedule remote accepts one --run, --config and --remote. The profile digest is checked before dispatch. Remote attempts pause until explicit resume to avoid duplicate uploads. Protect profile, referenced keys, known_hosts and history against writes. No credential copying into schedule settings.

schedule collect --name lab --inbox DROP --keys TRUST --every 300 accepts STATION.SEQUENCE.json and independently provisioned TRUST/STATION.pem. Use uppercase identifiers, separate access controls, a managed authority and complete atomic file delivery. Each import checks the active enrollment inside the database transaction. Identical prior reports are skipped, conflicts block later files from that station in the pass. Collection leaves files untouched. This is offline consolidation. Live directory services and remote job control are pending.

Linux full regression with virtual display, split archives, 7-Zip, PAR2 and loopback SFTP passed 365, skipped three Windows-only tests. Includes deferred dispatch with synthetic transport, changed profile rejection, managed report intake, replay and conflict handling. Physical NAS, tape and external S3 remain unverified.

### Native bundles and opt-in background jobs

Development CI assembles Windows ZIP (including a separate standard-user portable EXE and existing elevated folder build), macOS ZIP via ditto, and Linux tar.gz. Each includes the independent verifier and receives a separate SHA-256 file. Checksums are unsigned. No installer or deployment runs.

Generate a per-user definition with python src/scripts/schedule_service.py ABSOLUTE_EXECUTABLE NEW_FILE on the target host. Select the actual binary inside the macOS app, the standard-user Windows executable or Linux desktop binary. Review the .plist, Task Scheduler .xml or systemd .service before provisioning. Use the same user and app-data directory as the GUI, trusted executable paths and a single scheduler. Windows/macOS poll each minute. Linux runs schedule serve. Stop all runners before acknowledging interrupted claims. No services were installed.

Linux virtual-display suite 366 passed, three skipped (Windows NTFS and locks). systemd-analyze verify passed. Task XML and plist structure tested only. Linux x86_64 PyInstaller desktop opened under Xvfb. Packaged verifier accepted an intact synthetic ZIP and rejected an altered archive. Remaining gates include Windows and macOS execution, packaged worker validation, native background execution, signing, notarization and external hardware tests.

### Optional offline signer certificate checks

verify-delivery, desktop Operations and recipient_verify accept --signer-chain (leaf first), --trust-roots (independent anchors) and optionally --crls. The signer must also match the pinned public key verified against the exact manifest. Requires trusted OpenSSL with codesign purpose support. Strict verification uses the current clock. No revocation claim without CRLs and no historical timestamp claim. Existing key-only and digest modes remain available.

Linux targeted tests 48 passed, one skipped. Generated ECDSA CA and signing leaf passed with and without a current CRL. Key mismatch and revocation failed. Other platform providers remain untested.

### Offline workstation assignment

Lab administrators can issue lab-assign for a run previously reported by a currently enrolled key. Deliver the signed file to that workstation. lab-check requires an independently provisioned administrator public key, matching workstation keys, local history and an unexpired 24-hour request. The only permitted action is a retained integrity check. No arbitrary commands, evidence relocation or deletion. Local claims prevent duplicate execution across restarts. Preserve the claim database and provision trusted clocks. Interrupted claims require review and a new request. Offline stations cannot learn about revocations automatically.

Both commands are in Operations. Linux display and large-file suite passed 367, skipped three Windows cases. Tested enrollment, issuance, wrong workstation, wrong station key, wrong authority, successful check and replay refusal.

### Optional PKCS#11 signing

Source CLI token-sign --run ID --token-label LABEL --key-label KEY --trusted-public-key PEM --output NEW_SIG signs an existing verified run manifest. Install requirements-token.txt (MIT python-pkcs11) and provision FORENSICPACK_PKCS11_MODULE to an absolute, administrator-controlled provider path. Never load a module supplied with evidence. PIN entry requires a private terminal. Only RSA SHA256_RSA_PKCS is supported. Verification against an independent public key and final manifest comparison precede exclusive output. This is a detached signature, not a new archive verification.

Linux full suite with disposable SoftHSM 2.6.1, Xvfb and large-file tests passed 368, three Windows tests skipped. Generated a synthetic RSA key in the software token, signed, verified through recipient delivery and confirmed overwrite refusal. Hardware devices, provider-specific PIN behavior and packaged support require separate validation.

### Windows lab group policy

Optional machine policy at HKLM\SOFTWARE\Policies\ForensicPack\LabRoles (64-bit registry view). Provision REG_MULTI_SZ values named View, Administer, Import, Export, Assign and Execute with enabled group SIDs. Each role accepts any listed SID in the effective Windows token. The key's absence preserves existing operation. When present, missing, empty or malformed role values deny that action. Assign and scheduled collection also require View. Dashboard lab report details require View. GPO can provision domain group SIDs. Windows logon refresh is required for membership changes.

These are application checks. Use OS ACLs for history, trust anchors, drop directories and private keys. No LDAP bind or live domain lookup. No policy installed. Linux full regression 370 passed, four skipped (NTFS, locks and Windows membership). Tested role denial before sensitive actions and optional-policy behavior. Native token and domain validation pending.

### Native build acceptance

At d054b45 GitHub run 52410716943 reported successful Windows and Linux jobs and queued macOS. Run 52410594238 passed all three on the prior revision. These jobs predate the stronger gate below.

Before uploading development builds, execute the standard-user desktop binary to package one synthetic case. Disconnect the source and sender state, verify with the independent executable, then require rejection after appending a byte to the synthetic ZIP. Confirm the original sample remains unchanged. The Linux frozen build passed locally. The new gate and bundled scheduler definition generator still require native CI results. No physical hardware or installer validation implied.

### UTC schedule calendar and focused forms

Storage activity → Schedule calendar shows enabled next-run counts by date, a date-filtered schedule table, last outcome, pause and resume controls, and creation with a prefilled UTC date. Counts exclude paused and running jobs. The table retains their recorded due values. No recurring predictions. A scheduler is still required. Schedule forms show fields for the selected action. CLI --at-utc "YYYY-MM-DD HH:MM" allows starts up to 365 days ahead, incompatible with nonzero --delay. Intervals continue to run from completion.

Linux Xvfb full suite including large split volumes, SoftHSM and loopback SFTP passed 372, four Windows-only tests skipped. Earlier run exposed a Tk variable cleanup warning. Forms now release bindings on destruction and lock inputs during child work. Clean rerun and Ruff passed. Actual window captured with synthetic schedules. Windows/macOS calendar appearance pending.

### Desktop private input and token packaging

Storage activity → Operations now includes token-sign and an Ask password option for verify-delivery. After the non-secret argument review a masked dialog collects the PIN or archive password. Cancellation prevents launch. Private input is passed separately to the local spawned process, omitted from CLI arguments and redacted from displayed output. This does not guarantee secure memory erasure.

Development builds install the pinned PKCS#11 binding and include its MIT license. Install and configure the hardware provider separately. Linux regression 373 passed with SoftHSM, large volumes and virtual display, four Windows-only skips. New tests cover masked cancellation, secret separation and redaction. Windows and macOS wheel availability checked. Physical hardware and native GUI behavior remain pending.

### Mounted storage inventory, scheduled verification and restore

Storage activity → Operations and CLI now support media-inventory, media-check and media-restore. All require --root and --media for a labelled directory. Inventory compares package directory names with retained history and previous placements. It flags missing, unsafe and untracked entries without claiming content integrity. media-check --run ID (repeatable) checks exact volume membership and SHA-256 against retained records. Results appear in Storage activity. schedule media-check adds periodic verification through the existing runner and calendar. Local schedule scrub now rejects replica arguments previously ignored.

media-restore --run ID --output NEW_FOLDER stages a separate copy outside the evidence, records, archive directory and mounted root. Checks require the original trusted local history and sidecars. Only publish after readback and stable medium checks. A label is not device authentication. No automatic deletion or in-place repair.

Linux full regression 375 passed, four Windows-only tests skipped with Xvfb, SoftHSM, split archives, PAR2 and loopback SFTP. Ruff and diff checks passed. Synthetic mounted-directory tests covered recovery without the original archive, overwrite refusal, scheduled damage detection, label swaps, unexpected files, and missing/untracked inventory. Physical NAS and LTFS behavior remains unvalidated. Prior 6ea267a Windows and Linux native jobs passed. Retried the cancelled macOS job.

### Destination isolation and S3 integration acceptance

Vault, mounted tier and remote recovery now share destination checks. Reject existing restore paths and writes under recorded source, archive, application and run directories before opening a remote client or staging output. For an existing single-file source the parent is protected too. Vault store and tier placement use the same protected directory exclusions. Reparse points and symlinks in destination ancestors are rejected. Use stable, access-controlled destinations. Path checks do not provide OS-enforced isolation against concurrent changes.

Added optional loopback HTTPS S3 integration test with Moto 5.1.17, Flask 3.1.3, flask-cors 6.0.5, OpenSSL and rclone. Untrusted TLS failed. Trusting the temporary certificate allowed upload, readback and independent restore with matching bytes. Dependencies are test-only. No live bucket or production credentials used.

Full Linux Xvfb regression 377 passed, four Windows-only cases skipped. Ruff and diff checks passed. External S3 service policies, physical media and Windows/macOS path behavior still require validation.

### Read-only remote integrity checks

Operations → remote-check or CLI remote-check --run ID --config PROFILE --remote PROFILE:PREFIX --transfer-id ID checks an existing SFTP or S3 transfer against retained local records. Use the original transfer ID from Storage activity. The check requests downloads only, one volume at a time. It needs local scratch space and may incur provider read and data transfer charges. It checks expected volume bytes, not bucket contents, provider retention, or signer identity.

Schedule calendar → New schedule → remote-check repeats on success and pauses for review on failure. The scheduler checks the saved configuration digest before dispatch. Existing remote sends still pause after one attempt. A failed transfer records review, while a hard exit can leave an incomplete receipt. A check never publishes a restore folder.

Linux Xvfb suite 378 passed, four Windows-only skips. Tests covered loopback SFTP corruption without repair, HTTPS S3 emulator readback, verification without a local archive, invalid IDs, scratch cleanup, result history and pause on failure. Ruff and diff checks passed. Live S3 and offsite SFTP remain untested. The retried 6ea267a native workflow passed on all three platforms. The 8b9241e Windows and Linux jobs passed with macOS still queued at last check.

### Resume interrupted SFTP and S3 uploads

Use Storage activity → Operations → remote-resume with the original run, transfer ID, profile and remote prefix. Confirm prior writers including rclone have stopped. CLI requires --writers-stopped. New uploads persist progress after each SHA-256 readback. Resume requires matching history, manifest, configuration digest and SFTP known-hosts digest. A per-transfer lock serializes local writers. Previously verified volumes are downloaded and checked again without their local source. For remaining volumes rclone skips existing targets and the application requires a matching readback. A mismatched or missing checkpointed volume requires review. Earlier uploads without checkpoints still support remote-check and restore. Use trusted, exclusive destinations. This is whole-volume recovery, not byte-range continuation or distributed locking.

Linux Xvfb regression 379 passed, four Windows-only skips. Ruff and diff checks passed. Loopback SFTP and HTTPS S3 emulator tests interrupted before readback and resumed the same transfer. Same-size SFTP corruption remained untouched. Synthetic multi-volume tests covered concurrent lock rejection, changed trust, missing local first part, remote corruption and replay refusal. No external provider tested. Native builds on the preceding ab4d2f7 passed Windows, Linux and macOS.

### Storage activity transfer shortcuts

Selecting a remote receipt offers Check copy and Restore copy. Resume upload appears for the current interrupted upload attempt with an available checkpoint. The form fills only the run, destination and transfer ID. Choose the trusted profile manually, confirm stopped writers for resume, and review before dispatch. Closing the operation refreshes Storage activity. The backend independently checks eligibility before writing.

Linux display-enabled regression passed 380, with four Windows-only skips. The new Tk test verified the prefilled values, blank profile, unchecked confirmation and suppression of the shortcut on a superseded attempt. Ruff and whitespace checks passed.

### Native test teardown

At 35ad250 Windows and Linux passed, while macOS job 162164300191 aborted during garbage collection on a packaging worker. Release cycles after Tk tests on the main thread to reduce the chance of deferred interpreter destruction on a worker. This is a test harness mitigation. The log does not establish a definitive cause. No tests disabled. Linux display-enabled suite 380 passed and four Windows-only cases skipped. macOS confirmation pending.

### Optional 64 MiB remote upload checkpoints

Select 64 MiB chunks in Operations → remote-send or schedule → remote, or supply --chunked on those commands. Default uploads are unchanged. Each chunk receives a unique remote object name and is downloaded and hashed before committing its mapping to local history. Resume rechecks committed chunks and uploads uncommitted chunks. Checks and restores detect this layout from the sender database. Success requires the complete volume digest from retained metadata. Restore also rehashes staged output before exclusive publication.

Keep a protected backup of the sender history database and sidecars. The transfer ID alone is insufficient to restore chunked objects. An interruption before a checkpoint may leave orphaned objects or temporary files. No automatic cleanup of remote evidence. Recovery operates at chunk boundaries. Reverification consumes bandwidth and may incur provider costs.

Linux display-enabled full regression 383 passed and four Windows-only cases skipped. Tests cover SFTP loopback, HTTPS S3 emulator, scheduled chunking, corrupt blocks, changed source, and forced process exit after a real 64 MiB block using synthetic local transport. Resume skipped retransmission of that block and the restored archive matched SHA-256. Ruff and whitespace checks passed. Live providers and native builds of this revision remain pending.

### Portable recovery for completed chunk transfers

The preceding revision 7b31118 passed Windows, Linux and macOS CI after retrying the cancelled macOS job.

Before retiring the sender database, use Export index or chunk-export --run RUN --remote PROFILE:PREFIX --transfer-id ID --output portable.json for a verified upload. Protect the index as case data because it contains volume names. Keep its SHA-256 separately in a trusted record. A transfer ID alone cannot reconstruct the map.

On a fresh workstation use chunk-recover --input portable.json --index-sha256 DIGEST --chunks OBJECT_FOLDER --output NEW_FOLDER in the verifier or CLI. For remote recovery substitute --config TRUSTED_CONFIG --remote PROFILE:PREFIX for --chunks OBJECT_FOLDER. Both actions are also available in desktop Operations. Acceptance requires matching chunk and volume hashes before publication, with no replacement of existing output. Verify manifest signatures and archive contents separately.

Linux display-enabled regression with large tests passed 384 tests. Four Windows-only tests skipped. Covered disconnected history, incorrect digest, missing and damaged chunks, unsafe names, destination conflicts, SFTP loopback and HTTPS S3 emulator. Ruff passed. Live providers and native CI for this change remain pending.

Local Linux PyInstaller directory build restored a synthetic archive byte for byte without sender history, rejected a wrong pin and refused an existing output. The initial test used a reduced block size that the packaged verifier correctly rejected. The successful run used the production 64 MiB setting.

### Verify recovered evidence before publication

In Operations → chunk-recover, the CLI or the standalone verifier, select --manifest to require single-volume member verification before publishing. The independently retained index digest binds the expected manifest SHA-256. Add --trusted-public-key and --signature together to authenticate the exact manifest bytes. Optional --signer-chain, --trust-roots and --crls use the existing offline certificate policy. Use --ask-password for encrypted packages. A pinned key alone does not establish an operator's identity.

Acceptance requires the restored bytes to match and all requested checks to pass in staging. A wrong signature or member hash must leave no destination. Omitting --manifest preserves volume-only recovery including split volumes. The native build check now also exercises offline chunk recovery and refuses an altered manifest before publication.

Linux regression passed 384 tests with four Windows-only skips. Targeted ECDSA recovery passed and rejected a wrong signature and a wrong member hash with matching index and manifest digests. Packaged Linux desktop and verifier passed the synthetic native round trip, altered manifest and damaged archive checks. Ruff and whitespace checks passed. Windows and macOS execution of these new checks remains pending.

### macOS recovery paths

Run 52510063859 passed Windows and Linux but the macOS packaged verifier rejected /var during the native round trip. Translate only Darwin's exact /var and /tmp system symlink targets to their /private equivalents before checking the destination ancestors. Other targets and nested symlinks remain subject to link rejection. No change to exclusive publication. Acceptance requires passing the unmodified native round trip. Local delivery and vault suites passed 42 with one skip. Ruff and diff checks passed. Native result pending.

### Multi-volume recipient verification

Verify-delivery and chunk-recover with --manifest now check numbered 7z sets with no temporary combined archive. Require a contiguous sequence, exact volume inventory and matching digests on both sides of member verification. For staged recovery the index must declare precisely the manifest volumes. The existing sha256 field refers to the first part. Use archive_parts for the entire set. Single archive workflows remain supported.

Acceptance passed for a native 128 MiB split package, encrypted and unencrypted portable readback, wrong password, missing, altered, extra and gapped volumes, and incomplete index refusal before publication. Linux display-enabled regression 388 passed and four Windows-only skips with PAR2, native 7-Zip, SFTP loopback, S3 emulator and a disposable software token. Ruff passed. No live device validation.

### Lab authority succession

From Lab administration → Admin keys or lab-succession use reserve to enroll or replace a separate offline recovery public key. Use rotate-admin with the active signer or recover-admin with the previously reserved signer. Both require a fresh administrator public key, proof by the corresponding new private key and the independently retained current policy head. Keep recovery secrets offline. Retain the new policy head separately, re-provision workstation administrator pins and enroll a fresh reserve after either transition. Both old keys retire. There is no unauthenticated reset if both are lost. Existing workstation assignments depend on separately distributed trust pins.

Replay verifies historical signers in order before any change commits. On Linux the display-enabled authority, Operations and role tests passed 15 with one Windows-specific skip, including invalid signers, wrong successor proof, key reuse, rollback and stale heads. Ruff passed. Protect the original database and independent checkpoints against replacement.

### Case-based storage automation

Schedule → tiering accepts an exact case ID, three separate labelled mounted roots (--hot ROOT MEDIA, --warm ROOT MEDIA, --cold ROOT MEDIA) and increasing --warm-after and --cold-after thresholds in days. Includes future successful, content-verified local packages for this case. Each scheduler pass checks source integrity and available space, copies to due tiers and rechecks prior copies. No automatic removal, including after retention expiry. A hold is reported and never authorizes deletion. A wrong label, storage failure or unsatisfactory latest check pauses the job for review. Requires a running scheduler and mounted media. Different labels do not prove separate physical failure domains.

Storage, lifecycle, calendar and desktop Operations tests passed 28 on Linux. Covered ageing into cold storage, no duplicate writes, hold preservation, label swap and paused retries. Physical media, NAS and drive failure tests remain external.

### Storage health and recipient recovery desktop

Storage activity now links to case tiering, an alerts-only filter, a recorded replica health table and a three-step chunk recovery wizard. Local recheck counts are separate from recorded media results. Capacity is read only on request in a worker after checking the medium label. Recovery collects source, verification scope and destination, then opens the existing editable review form. The password prompt remains separate. Select a recorded copy to prefill checks, inventory, original scrub or recovery. No automatic connection on navigation.

32 display-enabled desktop, schedule and workspace tests passed. Covered wizard navigation, form handoff, wrong medium and capacity measurement. Ruff and whitespace checks passed. Physical media behavior and native accessibility remain unverified.

### NTFS time and link preservation

New Windows companions include creation and last-write FILETIME ticks. In-tree file links refer only to previously captured ordinary entries with identical bytes, streams, security metadata and timestamps. Restore builds links solely between new staged copies, applies times, and checks link identity and times before publishing. Older companions remain readable. Does not promise SACL, sparse layout, access time, metadata change time, links outside the selected tree or an exact filesystem image. Owner/group/DACL application still requires a matching live reference and sufficient rights.

Eight synthetic NTFS checks passed, including bad link, independent restored inode and timestamp mismatch refusal. Two Windows-only tests skipped locally. Windows runner now checks actual timestamp round trip with ADS. Physical drive and restricted ACL validation remain pending.

### Optional managed lab transport

lab-serve is opt-in. lab-sync authenticates a station over mutual TLS and can submit a signed report. Lab administration → Fleet shows contacts, reported packages and the latest 500 jobs. lab-queue signs one scrub request. Execution requires explicit station opt-in, independent administrator trust, matching history and signing credentials. Completed checks return signed receipts. Schedule check-in pins the profile and associated files, requires explicit --allow-scrub for execution and pauses on failure. No network access added to offline workflows. Provisioning and scope are in docs/LAB_NETWORK.md.

Linux loopback and desktop tests passed 21 with one Windows group test skipped. Verified hostname refusal, wrong station, replay, unsigned contact without execution, incorrect admin pin, signed job completion, revocation and profile change pause. No production rollout. External PKI, directory enrollment, high availability, WAN performance and live domain policy remain unvalidated. On earlier 8c6ed6f Windows CI stopped at Tk initialization in test_workspace_navigation. Linux succeeded. No Tk tests disabled.

### Native packages, signatures and scheduling

On Linux with dpkg-deb, package_native.py now builds a development .deb alongside the tarball and tests an unprivileged extraction. The packaged desktop completed a synthetic case and the verifier recovered it and rejected tampering, both before and after Debian package extraction. Signed and verified the actual tarball and Debian checksums using a disposable EC key and the standalone verifier (rebuilt with .deb support). No production keys, release uploads or installations. See docs/CODE_SIGNING.md for independent trust, native signing gates and scheduler-service plan/status/register. Use register only after reviewing the native plan and approving due jobs.

Local display-enabled regression 398 passed, four Windows-only skips before the last service CLI and qualification tests. Four targeted service/qualification tests passed, including simulated registration and verifier-only native command plans. Scheduler plan worked in the Linux executable. Actual system registration, upgrade on clean machines, Authenticode, Developer ID signing and Apple submission all remain external. No production credentials or binaries committed.

### Robotic library adapter

Operations → tape-library or CLI uses external mtx (GPLv2, separately installed, not bundled) on Linux with a dedicated /dev/sgN or /dev/schN character device. Status reads the inventory. Load additionally requires --exclusive-control, the exact barcode, a numbered source slot and an empty numbered drive. Confirm physical control first. One operator must exclude all external controllers. The profile lock prevents concurrent local operations only. Verify the tape label independently before using the existing mounted LTFS operations. There is no automatic mount, format, write, unload or erase.

A movement journal precedes dispatch. An unconfirmed movement remains pending in Storage activity. Stop all controllers before reconcile. Reconciliation inspects the barcode and slot without another move. Use a single stable device path per changer. Unsupported inventory formats, ambiguous status or absent tags require operator inspection.

Local mtx 1.3.12 version check and eight simulated inventory, load, failure and locking tests passed. No commands issued to physical devices. Windows, macOS and Linux all passed build and packaged recovery checks at 39ffa07 (run 52516068054), confirming the macOS path correction on that revision.

### Portable policy replay, fleet audit and Windows directory preview

Lab administration → Fleet can export an administrator-signed audit. lab-snapshot defaults to policy only. lab-verify-snapshot in Operations, the CLI and standalone verifier checks independent original and current administrator keys plus the expected policy head. Verifies succession in memory without changing local trust. Audit contents are administrator-attested, not independently reverified workstation claims. Protect checkpoints and snapshot digests separately. See docs/LAB_NETWORK.md.

Windows lab-directory translates explicit domain-qualified group names to a preview for existing SID-based GPO enforcement. No account or group changes. Synthetic lookup tests reject unknown roles, incomplete names and well-known universal groups. Live Windows domain and controller testing remain pending. Snapshot tests cover wrong trust roots, old head, modified records and inactive signer refusal.

Desktop smoke testing caught an initialization error when opening the tiering and lab check-in schedule shortcuts. Fixed and covered both paths. The recovery and lab sync forms now use two columns. Verified that the report pane remains visible on a 1366 × 768 Linux virtual display. A mutual TLS loopback test exported and verified a snapshot after a signed scrub and checked the report, contact and job counts.

Local regression on Linux passed 410 with four Windows-specific skips (logon token, two NTFS checks and Windows locking). Included native split 7z, PAR2, emulated S3, loopback SFTP, SoftHSM and desktop tests. Ruff and whitespace checks passed. Live end points, physical devices and production credentials remain outside these tests.

### Independent workstation signature reverification

lab-verify-snapshot accepts --station-keys with a folder or repeated PEM files named after the workstation, for example EXAM1.pem. Every workstation recorded in the audit needs a supplied key, and every recorded fingerprint needs its matching key, so a key rotation needs both files supplied in separate folders. Each stored report and integrity receipt signature is checked against canonical bytes and the recorded fingerprint; report sequences must increase per station. Assignment signatures are reverified when the recorded administrator key is the supplied initial or current key; otherwise the count is reported as assignments_without_administrator_key. Contact rows must reference a supplied key. Without --station-keys the previous administrator-attested result is unchanged. See docs/LAB_NETWORK.md.

Six snapshot and CLI tests passed locally on Windows, including rotated station keys, an unavailable administrator key, missing and wrong keys, an unexpected file in the key folder, and altered report, receipt and request records. The full local Windows regression on Python 3.11 passed 390 with 22 environment-dependent skips. Fixed a Windows Python 3.10/3.11 regression in NTFS creation-time capture and its test by falling back to st_ctime_ns when st_birthtime_ns is unavailable. Ruff passed. CI results on Windows, Linux and macOS pending.
### Read-only drive health hints

drive-health in the CLI and Operations, and a Drive health button in Storage health, report local physical drives without elevation or writes: bus type, model, size, removable state and OS health hints (Windows Storage module HealthStatus, OperationalStatus and MediaType; optional smartctl SMART status and temperature on Linux and macOS). SMART predict-failure through DeviceIoControl is reported when accessible; unknown values remain null rather than inferred. No mount, partition or power changes.

Six focused tests passed locally on Windows, covering the health summary shape, unknown merge handling, Linux sysfs parsing, smartctl parsing, unelevated Windows enumeration and CLI output. Ruff and bandit passed.
### Retention review and tier placement forecast

retention-report in the CLI and Operations, and a Retention review button in Storage health, summarize each case's local hold and retention state with package counts and archive bytes: expired, expiring within a window, held, retained or no policy. The report is report-only; expiry never authorizes deletion. tier-forecast and the tiering dry-run compute per-medium planned bytes against free space without copying. advance accepts dry_run=True and returns planned placements; forecast aggregates needs per medium and reports sufficiency.

Three focused tests passed locally, covering retention states and ordering, CLI output, and dry-run forecast followed by a real tiering pass. Ruff passed.
### Crash-boundary fault-injection matrix

test_crash_matrix.py runs packaging in a child process and injects an abrupt exit at each recovery boundary: mid-hashing after the first hashed file, compression, verification, publication, metadata and after the commit. Each case asserts the recorded pending phase, binding presence, and the resume outcome. Publication and metadata phases refuse restart and reconcile until manual review, while inventory, hashing, compression, verification and committed boundaries recover or reconcile as documented.

Six matrix tests passed locally on Windows alongside the existing recovery suite (17 passed). Replication resume faults remain covered by test_resumable.py and publication interruption by test_publication.py. Ruff passed.
### NTFS companion access times, allocation hints and restore scope

NTFS companions now capture the last access time (read after hashing, because reading updates it on Windows), the allocation size and a sparse-or-compressed hint from FileStandardInfo. Restore applies and verifies creation, write and access times after content readback, and reports a not_restored list per restore: SACL audit entries, sparse or compressed extent layout, metadata change time, reparse point targets and owner/group/DACL unless a matching live reference is supplied. Older companions without the new fields remain readable.

Ten NTFS tests passed locally on Windows, including real ADS capture and restore, access-time readback and the not-restored report. Ruff and bandit passed.
### Ranked full-text history search

history.fulltext_search rebuilds an FTS5 index over the runs table and returns relevance-ranked matches across case names, case and evidence IDs, run IDs and archive paths. Terms are quoted as prefix queries so punctuation such as case-001 and archive names match literally. A Full-text search button in the dashboard opens a search window; double-click or Return opens the selected run in Job History with the run ID filled in. The index is rebuilt per query; very large histories may take longer.

Three search tests passed locally, including the search window against a seeded history store, and the workspace suite passed. Ruff passed.
### Dedicated Operations workflows

Operations now opens dedicated forms for verify-delivery, chunk-recover, lab-snapshot and scrub, and offers a dedicated tiering form while keeping the schedule action selector. Each form has labelled fields, browse buttons, required-field checks, a confirm step and an isolated worker process with the same output pane. Recovery wizard handoff opens the dedicated chunk recovery form with prefilled values. The generic argparse form remains for the other commands.

Six workflow tests passed locally, including CLI parser validation of each built argument list and opening every dedicated dialog; the combined desktop suites passed 60 with one skip. Ruff passed.
### Live fleet state and policy drift

lab_network.fleet derives a live window and policy drift for each enrolled workstation: live, stale or never from the recorded contact age against a configurable 60-86400 second window, and current, drift or n/a from the policy head recorded at contact versus the active head. The Fleet view shows Live and Policy columns and counts live stations and drift in the summary. A live value means a recorded contact within the window, not proof of availability.

One new fleet test passed locally alongside the loopback lab suite (8 passed). Ruff and bandit passed.
### Integrity review follow-up on the development branch

Baseline is main 463d73d. The prior development head 1345b92 is an ancestor. The review reproduced two optional 7z test failures (440 passed, 7 skipped) plus storage, policy, desktop, NTFS and lab discrepancies. Changes below are for testing with synthetic evidence. No release or deployment.

#### Recipient compatibility

An external-only v1 manifest must declare embedded_manifest as null. A missing field, a malformed reference, duplicate JSON field names and incorrect member digests must be rejected. Preserve independent authentication and volume and member verification. Linux passed 36 delivery, split-volume and malformed-input tests including encrypted and plain 7z recovery, external-only ZIP, TAR.GZ and TAR.BZ2, and mismatched members. No sender profile was created during the portable checks.

#### NTFS allocation and timestamp accuracy

Read FILE_STANDARD_INFO in allocation-size then logical-size order and compare the logical size with the captured inventory. Record the native sparse and compressed attribute bits independently. Prior v1 companions still restore. Their historical allocation hints are unconfirmed when the file attribute record is absent. Count access-time applications only when supplied and actually applied.

Linux synthetic checks covered the native structure layout, a resident/short file, a compressed file, an explicitly sparse file, inconsistent metadata and restoration from prior records without access times. 12 NTFS tests passed, two Windows-only tests skipped. The separate disposable SoftHSM signing test passed. Physical NTFS media and hardware tokens remain unqualified.

#### Storage and hold safety

Check every configured destination against all known sources, package locations, history and record directories, including runs under other case IDs. Block path overlap before writes and repeat the check after long tier planning. Failed scheduled replication and tiering pause. Preflight verifies cumulative space per medium. Forecast and retention errors now return review through the CLI. For equal event times, use insertion order within a table and prefer independent media checks over placement receipts.

Retention review combines capitalization variants conservatively. Any matching hold wins and the latest date applies. An undated release requires review. Expiration never authorizes deletion. Full case IDs remain available in the desktop review without first selecting a replica.

37 focused tests passed on Linux with virtual display, including two held-source scenarios, pre-existing output overlap, evidence registered during planning, CLI capacity shortfall, failed verification ties, media change, SFTP loopback and S3 emulator. The expanded media-change check was also rerun in the desktop tests. Isolation depends on protected local history and recognizable filesystem paths. Independent NAS aliases, concurrent external writers, true disk exhaustion and physical tape remain external validation items.

#### Lab verification and contact state

Reject requests for workstation verification on a policy-only snapshot and incomplete completed jobs. Verify historical assignments against replayed administrator keys, station enrollment and signed package reports. Optionally pin a snapshot SHA-256 independently of the policy head. Fleet distinguishes a recorded contact, server policy changes and a workstation's declared administrator pin. An interrupted validated claim can return a signed review without another scrub. Stop older runners before the upgrade as they do not participate in the new lock. See docs/LAB_NETWORK.md.

27 focused Linux tests passed with one Windows-only token skip. Covered mutual TLS over loopback, wrong pins, rotation, missing receipts, interrupted claims, live worker contention and policy-only refusal. The declaration does not establish policy enforcement or current availability. No external credentials or lab deployment.

#### Desktop verification and recovery

Preserve the chosen index, trusted digest, local or remote source, output, manifest, signer and password prompt through wizard handoff. Expose chain, trusted roots and CRLs in both recovery and verification. Confirmation states the intended checks. Use new output paths, default to policy-only lab exports unless audit is selected, and accept multiple scrub IDs on separate lines. Busy controls remain locked through worker completion.

On a 1366 × 768 Linux virtual display 65 desktop tests passed. Integrated GUI, storage, history and lab checks passed 96 with one Windows token skip. Tests include worker start failure, real spawned ZIP verification, wizard-to-parser handoff, password handling, trust options, direct schedule shortcuts and long case IDs. Native platform display scaling and accessibility still require workstation checks.

#### Regression coverage and native verification

Require the pinned 7z reader in the development test environment, include it in the Windows build and run the split-volume tests even in the default test matrix. The installed desktop and verifier must exchange an external-only ZIP under separate profiles with unchanged input. The app retains optional codec support for standalone source users.

Full Linux run on Python 3.12 with a virtual display and large native 7-Zip tests enabled passed 469 with zero failures. The five Windows-only skips cover drive enumeration, a logon token, two NTFS checks and Windows locking. Ruff and diff checks passed. A fresh PyInstaller desktop and independent verifier passed embedded and external-only synthetic ZIP delivery, offline recovery, rejection of a modified manifest and damaged archive, and source-byte comparison. A separate packaged verifier check accepted five numbered 7z parts and rejected damage. The development build workflow also runs on Windows and macOS. Native runner results are tracked by commit in GitHub Actions.

#### Release credentials and Linux package checks

Only the checksum signing step receives the optional signing secret. Clear it from the environment before launching the signer, use a randomized temporary path and remove the key in a finally block. Publish the detached signature only when the signing step recorded it. Checkout no longer persists credentials and workflow-only changes no longer trigger release publication on main.

Checked the workflow structure and conditional publication with a YAML parser. Both release unit tests passed. Built the Linux tarball and Debian package, checked both SHA-256 sidecars, extracted the Debian package without installation and repeated all packaged round trips. With a disposable local ECDSA key the desktop signed both temporary bundle copies, the standalone verifier accepted the originals and rejected both modified copies. No release keys were used. Windows release PowerShell, actual signing infrastructure and publication were not exercised.

## ForensicPack 3.0 enterprise modernization development (2026-12-31)

Audited development head 2e398242 before implementation. Existing native packaging, history, verification, custody, adaptive ZIP signature sampling, resource budgets, storage forecasting, watch scheduling, signed lab registry/dispatch and platform distribution remain the supported baseline. No second packaging engine, duplicate scheduler or network service. Keep 2.4.0 release metadata unchanged during development; 3.0 is the roadmap milestone, not a published release.

### M3.1 — Examiner operations workspace and installation validation

Acceptance criteria: health review uses a single consistent history snapshot with full counts and bounded pages, exposes failed, review, unchecked, due and current categories without claiming live media health; same-timestamp failure wins by recorded event order. A selectable interval defaults to 90 days as a local review aid, not an agency retention standard. Actual source review reuses bounded signature sampling and shows byte-weighted estimates, sample coverage and a suggested ZIP strategy without changing packaging settings, omitting member files or promising savings. Lab coordination reads the local signed registry and provides existing enrollment, queue and snapshot workflows; it does not enable a network listener. All views use native Tk, support the existing light/dark selection and retain packaging controls across navigation. The intake and history layouts reserve space for action controls before the scrolling tables. The validation command uses fixed synthetic fixtures in an isolated profile, compares independent ZIP member hashes, verifies delivery offline, rejects modified manifest/archive and checks original bytes. It retains a report outside the temporary fixture directory.

Implemented Operations Center with Evidence health, Evidence profiling, Lab coordination and Validation tabs, CLI evidence-health and validate-installation, and expanded adaptive profile output. The initial full regression on Linux/Python 3.12 with native 7-Zip, PAR2, display and S3 emulator passed 473 tests, six skipped (five Windows-specific, one SoftHSM setup), followed by visual layout improvements. Screenshot captures use actual native Tk on Linux with synthetic case packages, including deliberate synthetic archive damage. No evidence data or UI mockups were used. Actual workstation displays and lab deployment remain acceptance items.

### M3.2 — Measured performance, signed validation and storage safety

Acceptance criteria: recent completed-run observations show measured phase durations, throughput, savings and slowest phase; unavailable measurements stay blank and no optimization changes verification checks. Scratch benchmarks must reject known protected evidence and verify the generated byte count and SHA-256 before reporting throughput. Direct replication must reject overlapping destinations across unrelated cases before any copy starts. The synthetic validation command must verify a separately pinned disposable signer and reject a modified signature as well as the earlier integrity checks. Native package smoke tests must invoke it and require all eight results to pass.

Implemented the Performance tab and performance-review CLI, lab policy-change visibility, benchmark readback and whole-history destination checks for direct replication. Extended the isolated synthetic validation with an ephemeral ECDSA signing pair and independent offline signer verification. No production signing keys used. The final Linux source regression passed 476 tests with six documented skips in 40.83 seconds, including a fresh virtual display, large native 7-Zip, PAR2, loopback mTLS/SFTP and S3 emulator. Ruff and diff checks passed. Captured actual native Performance and Lab coordination views using generated case packages and a disposable local lab, two enrolled stations, authenticated loopback contact and a signed completed check plus a pending job. CI native packaging validation now requires the eight synthetic checks.

Remaining operational release gates: actual multi-terabyte workloads and production NAS/tape/hardware signing tokens, real Windows/macOS display/accessibility acceptance and independently witnessed forensic validation. No hardware metrics, production release, or certification claimed. The release version remains 2.4.0 while the 3.0 milestones are developed.

### M3.3 — Native readback and operational acceptance guide

Built fresh Linux PyInstaller desktop and standalone verifier from 04ef275 (application changes). The actual packaged CLI passed the eight-check signed installation validation, embedded and external-only delivery, disconnected-recipient recovery and damage rejection. Assembled development tarball and Debian package, verified both SHA-256 sidecars, extracted the Debian package without installation and reran the same packaged acceptance checks successfully. Added docs/VALIDATION.md with the repeatable test procedure, acceptance matrix and documentation of outstanding native/hardware/forensic validation gates. Screenshots and the synthetic validation JSON report were saved separately; no synthetic private keys, fixture archives or distribution bundles were committed. No merge, release or production deployment.

### M3.4 — Cross-platform development runner results

GitHub Actions development-portable run 52998402972 on application commit 04ef275 completed successfully on all three runners: Windows 451 passed / 31 skipped, macOS 469 passed / 13 skipped, Ubuntu 426 passed / 56 skipped. Native packaged smoke tests passed on each platform, including the eight-check installation validation, embedded and external-only delivery and independent damage rejection; Ubuntu also repeated the smoke after Debian extraction. Earlier milestone run 52998015178 passed on all three runners. Windows emitted an installed-runner pip dependency resolver warning involving packaging and pipx, but dependency installation, tests and packaged build passed. Runner skip counts differ from the full local display-enabled Linux run (476 passed / 6 skipped); skipped tests are not counted as passed. Real workstation display/physical-device and independent laboratory qualification remain outstanding. Development branch only; main unchanged.

### M3.5 — Examiner dashboard and native desktop workflow (2026-12-31)

Implemented on `dev/forensicpack-integrity` in d459b6d, 8e60fc2 and 45b503f. The desktop still uses Tk, the local history store and the existing packaging and verification engines. The changes add no application dependency, listener, remote font, telemetry service or evidence upload. Release metadata stays at 2.4.0.

- **Dashboard and verification.** One filter strip, a searchable run table and a resizable evidence detail pane replace duplicate summaries. The dashboard shows recorded verification counts. Expand system load by click, Space or Enter for local CPU, memory and disk measurements. Verification separates archive structure, member hashes and the latest recheck. A failed recheck remains visible even after a successful original run. Incomplete runs overlap Review or Failed.
- **Packaging and intake.** Run controls stay beside the queue as settings scroll. The source list, package queue, full path preview, destination and review action stay together. Keyboard navigation, drag and drop, reordering, presets, task locks, preflight and the existing deletion confirmation remain available.
- **Custody.** The scrollable timeline distinguishes run events, rechecks, unsigned notes and signed records. It flags unreadable or mismatched records. A displayed signed record makes no trust claim. Use Signed custody to check the signature chain against a trusted key before relying on it.
- **Performance.** Eight recorded throughput and phase metrics support hover, click and arrow-key inspection linked to the run table. Missing or invalid samples remain gaps. A measured zero stays zero. Chart visibility and measurement choice have no effect on packaging or verification.
- **Visual consistency.** Shared dark and light palettes, platform fonts, text plus color for status, locally drawn navigation icons and keyboard-accessible help controls. The session log maps existing engine messages to the active palette. OS-controlled window decorations and native file pickers follow the host.

**Acceptance and regression checks.** The development workflow uses a dedicated Linux Xvfb session and a disposable application profile. It creates five synthetic ZIP packages, rechecks one successfully, damages a separate test archive, verifies rejection and checks that the dashboard reports four verified and one failed. It tests the system load toggle, theme switching, compact navigation, queue, timeline markers and chart selection. Eight PNGs are retained for seven days. The screenshot job runs only in development CI. No evidence, signer material or fixture archives are committed.

The first Windows run found an intake test that asserted visibility before the transient window's owner was mapped. The revised test opens intake from the running app, processes window events and requires both tables, destination and review control to be visible at 980 × 560. The dashboard captures cover 1440 × 900 and 1040 × 640.

Validated application commit `45b503fa6822a1baf47a31e4405ec0f475e8cb62` in [development run 53011742060](https://github.com/w617/ForensicPack/actions/runs/53011742060). The separate Xvfb suite passed 81 tests. This overlaps the platform suites. Ruff and Python compilation passed on the changed Python files. The local source subset passed 348 tests with 58 skips.

| Runner | Passed | Skipped | Packaged validation |
| --- | ---: | ---: | --- |
| Windows | 490 | 10 | Passed with the desktop and standalone verifier. The build also produced the single-file portable app. |
| Ubuntu | 442 | 58 | Passed before and after Debian package extraction. |
| macOS | 487 | 13 | [Retry 164150346112](https://github.com/w617/ForensicPack/actions/runs/53011742060/job/164150346112) passed packaged round trips and damage detection for 45b503f after GitHub cancelled the first job. |

Packaged checks require all eight synthetic installation checks, successful embedded and external-only delivery, standalone offline verification and recovery, rejection of a changed manifest and archive, and unchanged source bytes. The downloaded Windows AMD64 development ZIP passed its sidecar SHA-256 and compressed-data check. Its SHA-256 is `9f19375053f57eb67efe8a1dbbf7f09eb9561d10731bd49ecce418d744e6177c`. This verifies the download against the build artifact, without establishing publisher identity.

Remaining visual acceptance includes physical Windows and macOS workstations, higher display scaling, native dialogs and assistive technologies. Runner results do not certify lab readiness or hardware performance. No merge to main or release publication.

### M3.6 — Managed transfers and scheduled delivery (2026-12-31)

Implemented on `dev/forensicpack-integrity` in `2bb66ca`, `3b60fe4` and `41ee066`. See the [transfer and scheduling guide](docs/TRANSFERS_AND_SCHEDULING.md) for setup, test intake, service registration and recovery. Release metadata remains 2.4.0. Main and published releases are unchanged.

- **Transfers.** A dedicated desktop page manages named SFTP and S3 destinations, read-only connection tests, package search, send, resume, remote recheck and restore. Operators can set a bandwidth limit in MiB/s, allow up to five extra attempts per copy and select 64 MiB checkpoints. Progress separates upload, readback and verified volumes. The worker stays active across page changes.
- **Credential handling.** The local database stores settings, file references and a fingerprint. The SSH private key, verified known hosts and AWS shared credentials remain external. A managed S3 process receives the selected profile and credentials file without inherited AWS credentials. A changed profile or trust file requires fresh review. Custom S3 endpoints require HTTPS. SFTP requires known hosts and disables shell commands. FTP and FTPS are outside this implementation.
- **Scheduler.** Daily, weekly, monthly and custom UTC intervals, a calendar of next due times, per-job reports, pause and resume, local review alerts and per-user service controls are available in the desktop. Monthly dates return to the chosen day after short months. Legacy intervals keep their prior behavior. A running scheduler is required. Registration is explicit and uses a stable native executable.
- **Watched cases.** A separate readiness marker and age and inventory checks guard intake. Local-only packaging is the default. With an explicit destination, the scheduler checks the new package against its history row, manifest, verification result and source before upload. Final success requires a matching SHA-256 readback receipt. Original data and markers remain untouched. Existing single-package upload jobs still pause after an attempt.
- **Recovery.** Local SQLite reports record a claim and pre-upload checkpoint, then retain per-case results. An ambiguous or failed watched delivery stops further transfers and requires review. A claimed case is never automatically requeued. Acknowledging a stopped runner leaves its job paused. Restore publishes into a new directory only after verification. There is no background network contact on opening either page.
- **Native packaging.** The build checks the upstream signature on the checksum manifest, the signer fingerprint and the platform archive SHA-256 before staging rclone v1.76.1 and its license. An offline build can consume the original signed files. Frozen applications use the packaged helper exclusively. Source deployments still use a trusted local PATH. The standalone verifier and existing offline packaging workflows are preserved.

**Validation and corrections.** The download server rejected an early build request. The build now tries the official upstream GitHub release first and applies the same authentication checks to either origin. Testing the resulting Linux artifact identified a glibc dependency newer than Debian 13, a named AWS profile resolution issue in the new helper, and caching by the SFTP test server when an object was deliberately corrupted outside that server. The Linux build now uses Ubuntu 24.04. The managed subprocess pins the AWS SDK credential source and the test server refreshes its directory listing. The tests still require corrupt data to be rejected and left untouched.

[Development run 53029766776](https://github.com/w617/ForensicPack/actions/runs/53029766776) targets application commit `41ee066c06d1d1bfab3d5425034b10bb819d8157`. The local source subset passed 393 tests with 59 skipped using the Linux rclone helper from the development package. The two isolated protocol tests also passed with the older source environment helper. Ruff and Python compilation passed for the changed Python files. The separate Xvfb desktop suite passed 127 tests and overlaps the platform runs. The Transfers and Scheduler screenshots show the running desktop with synthetic cases and a local SFTP server.

**End-to-end checks.** The Linux build runs two additional protocol tests after packaging, using its own helper and isolated SFTP and HTTPS S3 services. The packaged scheduler performed the S3 delivery, including a second due run with no duplicate. Both tests passed again on Debian 13 with the downloaded Linux package after verifying the tarball and Debian package against their SHA-256 sidecars. In an additional Debian 13 test the packaged application scheduled a 65 MiB synthetic SFTP case, uploaded two chunks, verified the remote and restored an archive matching the local SHA-256. A second due run sent nothing. Changing one byte in one remote chunk caused both verification and recovery to fail. No damaged restore was published. The intake digest and readiness marker were preserved.

| Runner | Passed | Skipped | Native validation |
| --- | ---: | ---: | --- |
| [Windows AMD64](https://github.com/w617/ForensicPack/actions/runs/53029766776/job/164203019063) | 535 | 11 | Standard-user portable startup, rclone version and license, packaged delivery, independent recovery and damage detection passed. |
| [Ubuntu 24.04 AMD64](https://github.com/w617/ForensicPack/actions/runs/53029766776/job/164203019337) | 485 | 61 | Native tests passed before and after Debian extraction. Both additional isolated protocol checks passed. |
| [macOS](https://github.com/w617/ForensicPack/actions/runs/53029766776/job/164203019195) | Cancelled | — | GitHub cancelled the job before running any steps. See M3.7 for the subsequent successful macOS build. [Prior job on 3b60fe4](https://github.com/w617/ForensicPack/actions/runs/53029039140/job/164200617158) passed 533 with 13 skipped, including offline helper startup and packaged checks. That build predates the AWS profile correction. |

[Windows development artifact](https://github.com/w617/ForensicPack/actions/runs/53029766776/artifacts/18356836953) contains `ForensicPack-dev-Windows-AMD64.zip`. The downloaded inner ZIP passed its sidecar SHA-256 and compressed-data test. Its SHA-256 is `de9231567cb8a9db231427580a35edb5422aadfb7b753a6ecf9bb533da201c0a`. The helper and license embedded in `dist/ForensicPackPortable.exe` matched the folder build byte for byte. The executable helper SHA-256 is `a85e45ea173c71fba29698c784a2af6173a3baafc522e67b409c3de6c4ad80c7`. Artifact hashes identify these files and do not establish publisher identity.

**Deployment checks still required.** Validate the signed-in operator's service registration, logon timing, storage permissions, capacity and restore procedure with disposable cases on the intended workstation. Test the lab's SSH trust or S3 endpoint, credentials and object retention settings before operational use. No operating system task, live storage account, production credential, case evidence or external notification channel was configured in this work.

### M3.7 — FTP and FTPS transfers (2026-12-31)

Implemented on `dev/forensicpack-integrity` in [3034357](https://github.com/w617/ForensicPack/commit/30343571af6915f1cc310e5d5c6acf7295595068). The [transfer and scheduling guide](docs/TRANSFERS_AND_SCHEDULING.md) covers setup and recovery. The packaged application keeps using the signed upstream rclone v1.76.1 helper. No new end-user runtime or network service is required.

- **Desktop.** Transfers supports explicit FTPS on port 21, implicit FTPS on port 990 and deliberately selected plaintext FTP on port 21. Operators can override the ports. The editor has separate protocol fields, a masked password prompt, protected file creation and a read-only connection test. Saved connection changes invalidate the previous schedule fingerprint.
- **Trust.** FTPS requires certificate verification and encrypted data channels. An invalid certificate or refused TLS upgrade fails closed. The application clears inherited rclone settings. The reversible password token remains in an external file and the helper process environment. Plaintext and token contents are excluded from command arguments, temporary connection files, history and receipts. Protect the account and containing directory, especially on Windows where file permissions are inherited.
- **Plain FTP.** Login and file contents are exposed on the network. The desktop warns before saving, testing or using an FTP profile. A separate confirmation is necessary for unattended FTP delivery. The runner checks approval before intake. Plain FTP should be limited to a deliberately isolated and approved receiver. SHA-256 checks do not add transport confidentiality or peer authentication.
- **Transfer and scheduling.** The new `transfer` command uses saved connections for test, send, check, restore and resume. Plain FTP requires `--allow-plaintext-ftp`. Scheduled watch uploads accept saved FTP and FTPS profiles, hold original sources and readiness markers, and pause for review on a failed or ambiguous delivery. Raw rclone configuration commands continue to support SFTP and S3. Local-only work remains the default.
- **Integrity.** FTP attempts record the protocol and TLS mode. Uploads retain per-object retries, bandwidth caps, optional 64 MiB checkpoints and full SHA-256 readback. Same-size damage must fail verification and restore without publishing output. Interrupted uploads resume only with the original profile and credentials. Existing committed chunks are reread before acceptance.

**Regression checks.** Local testing passed 405 with 60 skipped on the available source subset. Compilation and Ruff passed. All three FTP modes passed loopback tests with both the bundled helper and the older 1.60.1 development helper. Older source installations use LIST for FTP uploads to avoid an MLSD error on directories that have yet to be created. The separate Xvfb run passed 137 tests including the new connection editor, approval flows and existing native screens. Counts overlap across runs.

**Transport exercises.** Disposable local servers and synthetic credentials verified encrypted data connections, refusal of an untrusted certificate before login, refusal of a plaintext-only endpoint for explicit FTPS, read-only probes, resume without a second upload, verified restore and rejection of a single changed byte. Additional scheduling checks covered all three modes. A second due run made no duplicate delivery. Rotation of a password file stopped the next run before login. A short object received by the local pyftpdlib TLS server failed the size check with retries disabled. With the default two retries, the same workload completed and the restored archive matched. A second server implementation also passed a 65 MiB implicit FTPS transfer across two chunks with no retries. Short writes were never accepted as verified. Repeat the test on the intended receiver before operational use.

[Native development run 53033786552](https://github.com/w617/ForensicPack/actions/runs/53033786552) checks the bundled helper, packaging, independent verification and damage detection. Its Linux job additionally requires five non-skipped protocol tests against loopback services after packaging. The test-only FTP server packages are installed after artifact creation.

**Receiver compatibility.** A separate test of the server provided by `rclone serve ftp` v1.76.1 with a server certificate was unsuccessful. An explicit connection waited for the greeting. On implicit TLS the server refused the required PBSZ command with a 550 response. A reference FTP client confirmed that response. The application did not fall back to plaintext. This result concerns that server configuration. For the destination, use an FTPS server supporting protected control and data channels. The bundled rclone client passed with pyftpdlib for both modes and aioftp for implicit TLS. The downloaded Debian package and Linux tarball passed their sidecar checks. All three FTP variants and the 65 MiB implicit TLS exercise passed using the extracted application on Debian 13.

| Platform | Passed | Skipped | Result |
| --- | ---: | ---: | --- |
| [Windows AMD64](https://github.com/w617/ForensicPack/actions/runs/53033786552/job/164216378558) | 545 | 14 | Folder and portable builds completed. Portable helper startup and synthetic case checks passed. |
| [macOS ARM64](https://github.com/w617/ForensicPack/actions/runs/53033786552/job/164216378445) | 543 | 16 | Packaged startup, delivery and damage detection passed. The test run reported 21 Tk cleanup warnings. |
| [Ubuntu 24.04 AMD64](https://github.com/w617/ForensicPack/actions/runs/53033786552/job/164216378584) | 494 | 65 | Packaged checks passed before and after Debian extraction. Five additional protocol tests passed with four pyftpdlib deprecation warnings. |

The interactive checks used an isolated Linux display and synthetic cases. No production credentials, workstation scheduler registration or real evidence were used. The five live protocol checks were local to Linux. Windows and macOS package checks do not establish compatibility with a particular network, FTPS server, trust store or lab policy. Offline operation and the independent verifier remain available. No merge to main or release publication.

The [Windows development artifact](https://github.com/w617/ForensicPack/actions/runs/53033786552/artifacts/18358626091) passed local ZIP integrity and sidecar verification. The inner `ForensicPack-dev-Windows-AMD64.zip` SHA-256 is `7919d991a675edfdb9377b0566d00adc8114d7f05303cf194520a9a6144c59ae`. The rclone binary and license in the single-file executable matched those in the folder package byte for byte. The transfer engine hash is unchanged from M3.6.

### M3.8 — Conditional editing in desktop forms (2026-12-31)

[Application changes](https://github.com/w617/ForensicPack/compare/9ad7b5bd6e66c7d0e8147ba37bb6ce5707761219...2feff00aac5c5e03dab2589fc232a800779658b8) on `dev/forensicpack-integrity`. Existing job formats, command-line options, transfer protocols, offline workflows and verification requirements are unchanged.

- **Transfers.** A saved connection name is read-only. Browse or create credential files using the appropriate picker. Selecting a different protocol clears credential and trust paths. Standard ports follow the protocol and TLS mode. Custom ports, S3 endpoints and speed limits require explicit selection. The editor retains saved overrides and validates their values. Inactive connection settings are excluded when saving. Upload checkpoints require an eligible package.
- **Scheduler.** Folder paths use Browse by default. Enable manual entry to paste a network path. Custom intervals, remote profiles and checkpoints are available only when applicable. Returning to local storage clears the checkpoint option.
- **Packaging and intake.** Packaging uses the selected mode, format, hash options, metadata, resume and dry run settings to determine availability. Incompatible settings cannot request source deletion. Checking existing encrypted split volumes during a dry run still supports a password and volume size. Job settings stay locked while running. The live performance controls remain available during packaging. The idle threshold requires Auto Turbo in both Packaging and Intake. Verify mode disables packaging performance controls.
- **Operations.** Fields supplied by a selected receipt are locked. The selected action governs schedule timing, service registration, tape controls and lab policy fields. Inactive action arguments are omitted and irrelevant approvals are cleared.

**Validation.** Ruff and compilation passed on the changed Python files. The local source subset passed 424 tests with 65 skipped and four pyftpdlib deprecation warnings. The desktop and platform suites overlap. Their counts are reported separately below.

[Development run 53065226654](https://github.com/w617/ForensicPack/actions/runs/53065226654) tested `2feff00aac5c5e03dab2589fc232a800779658b8`.

| Runner | Passed | Skipped | Additional checks |
| --- | ---: | ---: | --- |
| [Synthetic desktop](https://github.com/w617/ForensicPack/actions/runs/53065226654/job/164319552576) | 161 | 0 | Linux virtual display with synthetic evidence. Checked the FTPS and Packaging captures. |
| [macOS ARM64](https://github.com/w617/ForensicPack/actions/runs/53065226654/job/164319552734) | 567 | 16 | Bundled helper, embedded and external manifests, independent verification and damage detection passed. |
| [Ubuntu 24.04 AMD64](https://github.com/w617/ForensicPack/actions/runs/53065226654/job/164319552936) | 513 | 70 | Native and Debian extraction checks passed. Five extra isolated protocol tests passed on the runner and on Debian 13 using the downloaded package. The tarball and Debian package matched their SHA-256 sidecars. |
| [Windows AMD64](https://github.com/w617/ForensicPack/actions/runs/53065226654/job/164319552789) | 569 | 14 | Packaged startup, embedded and external manifests, independent verification and damage detection passed. |

The [Windows development build](https://github.com/w617/ForensicPack/actions/runs/53065226654/artifacts/18371274666) passed ZIP integrity and sidecar checks. The inner `ForensicPack-dev-Windows-AMD64.zip` SHA-256 is `f4664ab5736f11eabf788b8e8a14b1994c2ca77db94ee60765c5498d9be6891d`. The helper executable and its license in the portable application matched those in the folder build byte for byte.

**Offline and interruption checks.** A synthetic daily job using the desktop scheduler arguments ran twice in an isolated local store with Python network calls and rclone startup blocked. It created one ZIP whose contents matched the source. No output was rewritten on the second tick. The source and marker digests were unchanged. The ZIP had no encrypted entries and the receipt recorded no signature.

A separate simulated remote wrote one object and then interrupted the process before readback. The schedule retained the claim and paused once the interruption was acknowledged. Transfer history contained the ID, while the schedule's pre-send checkpoint lacked it. The full-volume copy could be checked without resending. In chunk mode, verification correctly refused an unrecorded chunk. Explicit resume created a second object with the same bytes and verified that replacement. The first object remained unreferenced. This demonstrates a storage and accountability gap in the existing recovery flow. The field changes do not repair or delete these objects.

**FTPS reproduction.** The same interruption was reproduced against a disposable explicit FTPS server on the Linux loopback interface. Using the application source with the bundled rclone v1.76.1 helper, three consecutive 16 KiB synthetic trials each produced two identical objects with one recorded chunk after manual resume. A larger 128 KiB trial did not reach the intended interruption point on the first attempt and reproduced the result on retry. The cause of that first attempt is unconfirmed. A separate list-only FTPS account passed Test connection, then the scheduled upload paused for review without creating an object. The original was retained. No live lab destination, production credentials or case data were used.

No workstation setup, production transfer, release or merge to main was performed. Validate scheduling, trust configuration and restore on the intended workstation with disposable data before using evidence.

#### Proposed follow-up work in priority order

**1. P0 — Show and enforce scheduled package protection**

- **Gap.** The Packaging review and Intake estimates already exist. The watched-folder path in `watch_intake.py` calls `complete_case` without a signing key. In `case_workflow.py`, this produces an unsigned ZIP with SHA-256 checks and no archive encryption. The transport setting cannot establish protection at rest.
- **Implementation.** Reuse the existing verification, signing and encrypted archive support. Show source, destination, available space, archive encryption, signing identity, transport protection and source retention together in a read-only review. Bind the agreed settings to the schedule. Use credentials available to the scheduled account. Keep existing local-only schedules compatible.
- **Acceptance.** Test missing or changed keys, unavailable credentials, insufficient space and an offline run. A failure of a required protection must stop delivery and preserve the source. Verify a protected test package independently and check that reports, job settings and logs contain no secrets.

**2. P0 — Recover interrupted deliveries from Scheduler**

- **Gap.** Transfer history has the ID before writing. The schedule currently saves it only upon a verified receipt. The chunk index records an object only after readback.
- **Implementation.** Link the transfer ID to the schedule attempt before the first remote write. Record each planned chunk ID and expected digest before upload. When recovering, check that exact object before retrying. Require SHA-256 readback before marking it verified. Show Verify copy and Resume only after matching the run, manifest digest, profile fingerprint and checkpoint records.
- **Acceptance.** Interrupt before upload, during a chunk, after writing but before readback and after the last readback but before the receipt. Require one verified object per chunk or pause for review. Flag unresolved objects. Reject changed profiles, mismatched digests and concurrent writers. Leave mismatches untouched. Never automatically requeue a claimed source or delete remote data.

**3. P1 — Test a destination using synthetic data**

- **Gap.** Listing a directory can succeed when the scheduled account cannot write or read back an object.
- **Implementation.** Keep Test connection read-only. Add a separate opt-in write and restore check with a unique test path, existing connection validation and SHA-256 readback. Show the timestamp and exact profile tested. Invalidate results on profile changes and report any remaining test object.
- **Acceptance.** Test a list-only account, denied readback, altered bytes, certificate failure and successful local server round trips. Only generated test data may be transmitted. Opening a page must never initiate network access.

### M3.9 — Protected scheduled packages and interrupted delivery recovery (2026-12-31)

[Implementation](https://github.com/w617/ForensicPack/compare/76a612c665b2abad442b0b8f359a7b4cdb8a1336...7a6f6ddf127984398454a36daadda1813ef6b236) on `dev/forensicpack-integrity` addresses the first two M3.8 priorities. See [Transfers and scheduled packaging](docs/TRANSFERS_AND_SCHEDULING.md) for credential handling, commands and recovery.

**Operator workflow**

- In **Scheduler → Schedule packaging**, select Encrypt archive (7z), Sign manifest, both or neither. Credential paths require Browse. Review the UTC time, source, destination, output space, archive and transport protection before enabling. Existing jobs and the generic Operations form retain their ordinary ZIP behavior. Keeping a job local requires no remote profile.
- The encrypted writer uses the existing py7zr dependency, AES-256 and encrypted headers. It reads from the strict inventory. Member verification streams into hash sinks. The new path never puts the password in command arguments. Existing manual 7z and ZIP behavior remains available.
- For signing, use a separate PEM private key and independently trusted public PEM key. Verify the detached signature and the expected public key fingerprint before handing off a package. Supported signing keys are RSA of at least 2048 bits and EC of at least 256 bits. A signature authenticates the key. It does not certify examiner identity, certificate validity or signing time.
- Schedules reference external files. An additive SQLite table binds job settings and a salted scrypt password verifier. Protect the local database. A missing or changed key, changed password, invalid protection settings or inadequate estimated output space pauses the schedule for review. Keep originals, markers and protected credentials separate. No unattended downgrade to cleartext is allowed.
- The transfer payload remains the archive volumes or chunks. Manifests, signatures, names, history and receipts can expose metadata locally. Preserve the exact external records and independently trusted verification material for recovery. Windows ACLs and operating system account access require local configuration.

**Recovery and compatibility**

- The scheduler links the transfer ID to the attempt in the same database transaction as the new upload record, before the first remote write. Managed records bind the package run, manifest digest, destination and connection fingerprint.
- An additive pending-chunk table stores each planned object ID and digest before upload. Resume checks a pending object before writing. A match is reused. A confirmed missing object can be retried under its original ID. A mismatch or ambiguous failure stops recovery. A successful readback promotes the pending record to a verified checkpoint. Prior verified checkpoints are read back again. Whole-volume transfers also check an existing object before retry.
- **Scheduler → Reports → Open transfer** locates an exact recent managed attempt for review. It does not automatically write, resume the schedule or clear the claim. Confirm all previous writers have stopped before a manual resume. No record is synthesized for untracked objects from older builds. Those require manual reconciliation. No remote cleanup was added.
- Existing protected recovery checkpoints retain the original policy. New encrypted checkpoints retain the in-process writer selection for manual restart. Restart into a fresh location still requires a matching signing key and trust material when applicable. A post-commit recheck remains a reconciliation with a warning.

**Reproduction and acceptance checks**

- The M3.8 FTPS defect was reproduced against a loopback server before this change. This build tests an interruption after writing and before readback. Manual resume verified the original object without another STOR. An interruption before the first write reused the planned ID for the missing object. Regression tests also reject altered bytes, ambiguous read failures and changed credentials. The six Linux protocol checks use local test endpoints and the bundled helper.
- On Debian 13 the downloaded desktop scheduled a signed, encrypted 7z with a disposable explicit FTPS receiver. The receiver signaled completion of its first write and the test stopped the desktop process. An initial inspection observed a temporary name before rclone finished renaming it. The repeated test waited for the helper to exit before inspecting the final object. Check, manual resume and restore completed with one remote object and no additional upload. The packaged recipient verified the restored archive members and signature. The source and ready marker remained intact.
- A separate source test ran a signed, encrypted 65 MiB synthetic case against a disposable SFTP server on the Linux loopback interface. The sender process exited immediately before readback of the second object. Another tick sent nothing. After acknowledgement the schedule remained paused. Verify copy, manual resume, restore, archive verification and signature verification passed. Both object IDs, modification times and digests were unchanged. The source digest and readiness marker were retained.
- The downloaded Linux archive and Debian package matched their SHA-256 sidecars. On Debian 13 the packaged scheduler produced a protected case. In a fresh recipient profile, the packaged verifier accepted the intact package and rejected a wrong password, a changed signature and an altered archive separately. It accepted the intact copy again. A changed password file paused the next due job. The generated password was absent from the retained sender files.
- Local source subset on Linux passed 461 tests with 67 skipped and six upstream pyftpdlib deprecation warnings. The opt-in 65 MiB checkpoint test also passed. Ruff and Python compilation passed on the modified Python sources. Platform suites overlap. Do not sum their counts.

[Development run 53072449571](https://github.com/w617/ForensicPack/actions/runs/53072449571) used application commit `7a6f6ddf127984398454a36daadda1813ef6b236`.

| Runner | Passed | Skipped | Evidence |
| --- | ---: | ---: | --- |
| [Synthetic desktop](https://github.com/w617/ForensicPack/actions/runs/53072449571/job/164342849615) | 165 | 0 | Xvfb interaction tests and a capture of the protected schedule editor. |
| [Ubuntu AMD64](https://github.com/w617/ForensicPack/actions/runs/53072449571/job/164342849468) | 549 | 73 | Protected native case and standalone recipient verification before and after Debian extraction. Six additional protocol tests passed. |
| [Windows AMD64](https://github.com/w617/ForensicPack/actions/runs/53072449571/job/164342849112) | 608 | 14 | Portable protected scheduled run, native readback, existing independent verification and damage detection passed. |
| [macOS ARM64](https://github.com/w617/ForensicPack/actions/runs/53072449571/job/164342849455) | 605 | 17 | Protected scheduled run, standalone recipient verification and existing damage detection passed. |

The [Windows development artifact](https://github.com/w617/ForensicPack/actions/runs/53072449571/artifacts/18374398386) passed local sidecar and ZIP integrity checks. The inner `ForensicPack-dev-Windows-AMD64.zip` SHA-256 is `5b51dd127c326c0a77ccc32fddf7239ea7135a5f8b6fcd56a1ec4aeb34e498a5`. The portable executable's bundled rclone and license matched the folder build byte for byte.

**Status at M3.9.** Test connection remained a read-only listing. M3.10 adds the separate opt-in write and readback check. Before operational use, validate the workstation's scheduler identity, credential access, actual remote server, backup and restore procedures, and retention controls with disposable cases. No operating system task, live destination or production credential was configured. These are development builds. No main branch merge or public release.

### M3.10 — Destination testing before evidence transfer (2026-12-31)

[Implementation](https://github.com/w617/ForensicPack/compare/0f718fd83179aab864b9cc3185f44b35371b245e...791cb59cc8a8006e3b7cb261677a473e7f689c2b) on `dev/forensicpack-integrity` completes the third M3.8 priority. [Operator instructions](docs/TRANSFERS_AND_SCHEDULING.md#test-a-destination-before-sending-evidence) cover permissions, result interpretation and recovery.

**What changed**

- **Transfers → Test connection** still lists an existing destination. **Test destination** requires confirmation for a write to a saved SFTP, S3, explicit or implicit FTPS, or FTP profile. The confirmation defaults to No and warns about plaintext FTP. The equivalent CLI action is `transfer test-destination`. Plain FTP requires `--allow-plaintext-ftp`.
- **View result** shows the tested endpoint, path, UTC timestamp, available SHA-256 values, connection fingerprint and cleanup outcome in a read-only view. **Scheduler → Review and enable** displays the latest result for the selected profile. This is advisory. Opening either view starts no transfer. Existing schedules, offline packaging, package formats and verification behavior remain unchanged.
- `transfer test-history` returns up to 50 local attempts per name, including incomplete records and those for removed connections. A fingerprint, saved revision or trust material mismatch makes the result stale. An older, slower query cannot replace the result for a newly selected profile.

**Integrity and recovery**

- The test accepts no package or source path. It generates 16 KiB of synthetic data and a random 128-bit path identifier. The new SQLite table records the intended object before upload and checkpoints each stage. It stores diagnostics separately from evidence runs, transfer receipts and custody events. Credential contents, credential paths and raw helper errors are excluded.
- A managed connection checks trust settings and rejects a detected collision. A successful readback requires the exact length and SHA-256. The helper rechecks the object immediately before single-file removal. A failed match stops cleanup. The helper uses no recursive removal and checks for the test prefix after cleanup. A matching digest alone cannot produce a successful result.
- An incomplete attempt is left for review. A new test uses a new path. Hard termination may leave temporary files as well as the remote object. Inspect both under local retention rules. Remote checks and deletion are separate operations. Keep concurrent writers out of the generated test path. A clear listing cannot confirm permanent removal from versions or backups.

**Acceptance evidence**

- The local source suite passed 510 tests with 68 skips. Compilation and Ruff checks on the changed Python files passed. Tests cover stale and changed profiles, concurrent selection, credential redaction, interruption, a preexisting object, bounded reads, replacement before cleanup, refused commands and preservation of unrelated files.
- An initial desktop run exposed an empty-host error in the FTP confirmation. The corrected address display is covered by both the editor test and a separate FTP/S3 regression test. The [final desktop capture](https://github.com/w617/ForensicPack/actions/runs/53077367249/artifacts/18376691355) uses synthetic cases and a local SFTP receiver.
- The nine new protocol cases run through the packaged application in Linux CI. They cover FTP, explicit and implicit FTPS, SFTP and an HTTPS S3 simulator. Tests check certificate rejection, denied writes, reads or deletions, altered bytes and preservation of unrelated objects. The six previous protocol and scheduling tests still run. CI rejects missing or skipped cases in this 15-test group.
- On Debian 13 AMD64 the downloaded [Linux bundle](https://github.com/w617/ForensicPack/actions/runs/53077367249/artifacts/18375409968) passed the nine destination cases again. Both the tarball and Debian package matched the supplied checksums. The [macOS ZIP](https://github.com/w617/ForensicPack/actions/runs/53077367249/artifacts/18375583697) passed its checksum and compressed data checks.
- Two additional manual exercises used disposable services. Terminating the packaged Linux client during the first download left the intended path and hash in local history. After restart a new test preserved the interrupted object and an unrelated object. Both records remained available with the receiver offline. The killed client left a synthetic file and a temporary configuration in isolated local storage. Neither held the test password or obscured token. A versioned HTTPS S3 simulator retained the previous object version under a delete marker and continued to list the prefix. The application correctly reported a verified digest and cleanup requiring review.
- A loopback listener at the saved address observed no connection during packaged history queries with unchanged, changed and missing credentials, or after profile removal. The last three conditions marked both prior attempts stale.

[Development run 53077367249](https://github.com/w617/ForensicPack/actions/runs/53077367249) used application commit `791cb59cc8a8006e3b7cb261677a473e7f689c2b`. Each row is a separate environment with overlapping tests.

| Runner | Passed | Skipped | Evidence |
| --- | ---: | ---: | --- |
| [Synthetic desktop](https://github.com/w617/ForensicPack/actions/runs/53077367249/job/164358791893) | 172 | 0 | Xvfb desktop interaction, address handling, selection changes and schedule review. |
| [Ubuntu AMD64](https://github.com/w617/ForensicPack/actions/runs/53077367249/job/164358791534) | 589 | 83 | Native and extracted Debian verification, protected scheduled packaging and 15 additional packaged protocol tests. |
| [macOS ARM64](https://github.com/w617/ForensicPack/actions/runs/53077367249/job/164358791820) | 646 | 26 | Packaged round trips, damage detection and protected scheduled packaging. |
| [Windows AMD64](https://github.com/w617/ForensicPack/actions/runs/53077367249/job/164358791910) | 649 | 23 | Standard-user portable build, bundled helper startup, independent verification, damage detection and protected scheduled case readback. |

The [Windows development artifact](https://github.com/w617/ForensicPack/actions/runs/53077367249/artifacts/18377375005) passed the sidecar checksum and ZIP integrity checks. SHA-256 of the inner `ForensicPack-dev-Windows-AMD64.zip` is `7705a55a16b15de3809995ddc1cbd1caa38b3e9903fbea01a2d5d07ef8acbb93`. The Windows portable executable and folder build contain identical rclone executables and license files. Inspection of the Windows, macOS and Linux executable archives confirmed the presence of the destination check, managed profiles, transport, Transfers and Scheduler modules.

**Remaining qualification.** The protocol tests used isolated loopback receivers on Linux. Native builds and desktop tests do not qualify a production NAS, cloud account, WORM policy or scheduler identity. Before deployment, use a disposable destination with the intended account and trust store. Exercise a complete protected delivery and independent restore, confirm the receiver's retention behavior and document any retained test objects. No live service, OS task or evidence was changed. No merge to main or public release.

### M3.11 — ForensicPack v2.5.0 release preparation (2026-12-31)

The previous published release is v2.4.0. The next minor version covers the desktop, transfer and scheduler additions through M3.10. The [release notes](RELEASE_NOTES.md) describe installation and operational limitations.

- Source the application and Windows file properties from `src/release_version.txt`. Keep the fallback consistent, remove the obsolete version in the compatibility module and test the three Windows version resources.
- Retain the administrator launcher at the ZIP root. Include the standard-user desktop in `Portable` for scheduled work, and a separate `ForensicPackVerifier` directory. Verify the packaged release number, launchers, transfer helper, request for elevation, protected case readback, recipient verification and rejection of damaged files.
- Stage the versioned Windows ZIP, SHA-256 sidecar, CycloneDX SBOM and release public key on the matching version branch. When signing is configured, verify the detached checksum signature against the tracked release key before uploading it. Version branches create drafts. Existing main and tag publication triggers are unchanged. The vendored runtime directory is historical.
- The local source run passed 517 tests with 68 skips. All seven new version checks passed. Deployment on live evidence systems still requires site-specific qualification.

#### v2.5.0 build verification

The [Windows release workflow](https://github.com/w617/ForensicPack/actions/runs/53078991024) created a GitHub draft for [605348c55](https://github.com/w617/ForensicPack/commit/605348c55f4b4c0db8289639e5562b5617ef4316) on `release/v2.5.0`. At verification time v2.4.0 remained Latest. No merge, tag replacement or release publication occurred.

| Job | Passed | Skipped | Additional checks |
| --- | ---: | ---: | --- |
| Windows release | 656 | 23 | Administrator startup, Windows version fields, protected package readback, verifier, damage detection and checksum signature |
| Windows development | 655 | 24 | Portable desktop, offline transfer engine and protected scheduled case |
| Linux development | 596 | 83 | 15 additional isolated protocol and scheduling cases, Debian extraction and native readback |
| macOS development | 653 | 26 | Native recipient verification, damage detection and protected scheduled case |
| Desktop interactions | 172 | 0 | The captured desktop displays 2.5.0 |

The [cross-platform checks](https://github.com/w617/ForensicPack/actions/runs/53078988525) used the same commit. Counts overlap. The downloaded macOS, Debian and Linux archives matched their checksums. Nine destination tests passed again using the downloaded Linux build.

All five draft assets matched the sizes and SHA-256 digests of the [downloaded release workflow files](https://github.com/w617/ForensicPack/actions/runs/53078991024/artifacts/18376359329). The Windows ZIP SHA-256 is `d6cf03bc469ada6f6ed2b171d65a12b53c91b5bfbaa814ab12728d909d5d773a`. OpenSSL and ForensicPack independently verified the detached checksum signature using the key retained from v2.4.0. The ZIP passed CRC checks. All three Windows executables report product and file version 2.5.0. Only the administrator launcher requests elevation. The portable and folder copies of the transfer engine and its license matched byte for byte. The CycloneDX SBOM describes the Python build environment. No Authenticode or hardware qualification is claimed.

### M3.12 — Repository cleanup

The [pre-cleanup revision](https://github.com/w617/ForensicPack/tree/05f73c10e94141834fa99cb53baf77980153818a) retains the original distribution for historical review. Use [GitHub Releases](https://github.com/w617/ForensicPack/releases) to obtain published software.

- Removed the checked-in Windows runtime (1,006 generated files), two obsolete checksum lists and the old distribution readme from the development branch. The old executable digest in two locations had 65 hex digits. No release assets or Git history were deleted.
- The README now points to the current download channel and distinguishes the Windows launchers. The operator and developer guides preserve the verification, metadata, source retention and build instructions. Updated architecture and release documentation describe the active engine, signed artifacts and draft workflow.
- Preserved all 203 tracked source files, including the synthetic cases, application assets and build recipes. The workflows, public trust material, release version and release notes are unchanged. The cleanup does not publish a release or merge to main.
- A clean copy of the complete source tree passed 602 tests with 77 skips. Ruff and all eight synthetic installation checks passed. The seven operator example commands ran successfully on disposable data. The source stayed unchanged and the copied archive matched byte for byte. The standalone verifier accepted the signed v2.5.0 ZIP against the trusted release key.
- The ignore check covers 14 generated paths and all retained paths. Validate the complete proposed Git tree against the parent before updating the branch. A smaller checkout does not reduce the history already stored in Git.

### M3.13 — Drive Health Center and automatic packaging checks (2027-01-01)

Development work after v2.5.0 on `dev/forensicpack-integrity`. The release version and main branch are unchanged. See [operator guidance](docs/OPERATOR_GUIDE.md#drive-health-center) and [device acceptance](docs/VALIDATION.md).

- Replaced the basic drive list with a desktop review that shows source and destination roles, current condition, SMART and wear readings, alerts, changes and prior samples. Path edits invalidate the preview. The CLI and clipboard export drive-condition reports without raw serial fields.
- Added targeted Windows, Linux and macOS disk mapping. Ambiguous storage and absent drive verdicts stay unknown. Native storage queries and optional smartctl supply the available readings. The checks request no elevation, tests, repairs or writes. Read commands may wake hardware.
- The desktop Pack preview no longer creates a test file or destination directory. The shared engine checks selected top-level input volumes and the destination before output creation, recursive space estimation, resume checks and hashing. Intake checks before its readability scan. Watch and recovery check again before creating their job directories.
- Critical device flags stop packaging by default. The stricter policy requires healthy results. A CLI warning-only override never carries into recovery. A warning or critical condition blocks source deletion. The current condition remains separate from archive verification in session reports, audit logs and closeout receipts.
- Standalone reviews do not write history. Normal packaging stores up to 32 prior measurements per matching identity in the existing workstation history database. It excludes raw serials, unresolved identities and duplicate identifiers within one review. History is best effort and never used as a current health verdict.

Local validation used Python 3.12 on Linux, Xvfb, disposable cases and simulated drive responses. The full suite passed 766 tests with five Windows-only skips and 12 pyftpdlib deprecation warnings. This run included 128 MiB split 7z readback, 65 MiB transfer checkpoint recovery, local protocol fixtures, PAR2 and a disposable SoftHSM token. Ruff, Bandit at medium and higher severity on changed production modules, eight synthetic installation checks and the desktop capture script passed. Confirmed warning, unknown, critical, shared-disk and blocked-session behavior. Native SATA, NVMe, USB bridges, actual write blockers and field evidence were not validated.

#### Drive Health Center build verification

All four jobs passed in [development run 78](https://github.com/w617/ForensicPack/actions/runs/53154783497) for [7dd3f9d](https://github.com/w617/ForensicPack/commit/7dd3f9d492bf270f9db30c03d9c58a255c429f70). The Windows and macOS runners each passed 736 tests and skipped 35. Linux passed 681 and skipped 90. The separate desktop job passed 181 display tests and captured the native Drive Health Center with synthetic telemetry. All three packaged builds passed archive round trips, damage detection and encrypted, signed scheduled case readback. Linux also passed all 15 packaged transport and scheduler checks. GitHub Actions holds the development bundles and synthetic desktop captures.

A separate Linux CLI check on storage with unresolved physical mapping returned unknown. The read-only review and the require-healthy packaging stop left both the destination and application profile absent. The default policy produced a ZIP with an independently verified 2 MiB payload and preserved the input digest and modification time. Build results do not establish hardware qualification.

### M3.14 — Examiner desktop refresh (2027-01-01)

Development branch only. The version and archive format are unchanged.

- Dashboard and navigation use the same local icons, status symbols, and contrast-tested light and dark palettes. Drive health opens from the sidebar. The packaging shortcut still checks the chosen paths.
- The integrity ring covers all runs matching the history search. Incomplete is a cross-cutting filter, so these runs appear once in the ring. The fraction rounds down to avoid reporting 100% for partial success. Free space refers to the app data volume. Expand the charts for live system activity.
- Search with Ctrl+F or Cmd+F. The selected run shows original checks separately from later rechecks. Narrow windows keep those details inline. Copy manifest SHA-256 copies the selected stored digest on request.
- The Packaging page previews the source, archive format and destination from the form without touching those paths. Session progress, elapsed time, estimated time remaining and finish time sit above the log. Performance settings expand from the footer.
- Drive Health Center shows status proportions, role and selected device advisories with reported telemetry first. Missing readings stay unknown. No probe, preflight policy or evidence handling changed.

Local validation used an isolated Linux desktop with synthetic cases and simulated drive telemetry. The capture script produced 18 views, including 1440×900 and 1040×640 dashboards, light mode and a deliberately damaged test package. The full run passed 773 tests with five Windows-only skips and 12 pyftpdlib deprecation warnings. Ruff, the medium-and-higher Bandit check of changed application modules, the eight synthetic installation checks and the Git whitespace check passed. Physical drives and native Windows and macOS rendering were not visually tested here.

A separate 50,000-run synthetic history exposed a label overflow at 1040×640. The summary now measures its text and drops the secondary count when needed. Exact totals stay in the filters. The compact rendering regression, 33 focused UI tests and a repeat of paging, filtering, selection, keyboard search, theme switches and workspace navigation passed.

#### Running queue review

The packaging queue keeps locked paths readable, removes duplicate status lines and reserves red for failures. The session bar uses the native control height so partial progress stays visible. The sidebar names the active workflow while the log names the current item.

A separate GUI run took four synthetic folders through preflight and created four ZIP packages. The destination was absent until Start. All four archived payloads matched the source SHA-256 values in a separate ZIP reader, source digests and modification times were unchanged, and all four rechecks passed. The run used disposable storage, not physical evidence.

#### Final desktop validation

The final local run passed 775 tests with five Windows-only skips and 12 pyftpdlib deprecation warnings. All four jobs in [development run 81](https://github.com/w617/ForensicPack/actions/runs/53160967207) passed for [6373ed0](https://github.com/w617/ForensicPack/commit/6373ed0bba75a3d59929cfaccffffede60ba905c).

| Environment | Passed | Skipped | Additional checks |
| --- | ---: | ---: | --- |
| Windows | 745 | 35 | Standard and portable builds |
| macOS | 745 | 35 | Desktop bundle |
| Linux | 681 | 99 | 15 packaged transfer and scheduler tests passed |
| Isolated Linux desktop | 185 | 0 | 18 screenshots of native views with synthetic cases |

All three platforms passed packaged archive round trips, damage detection and encrypted, signed scheduled case readback. Screenshots were reviewed on Linux only. Development artifacts are attached to the workflow run. No release or main-branch change.

### M3.15 — Examiner workflow and verification controls (2027-01-01)

- The sidebar collapses at laptop widths. The dashboard groups integrity, free space and system load. The inspector keeps packaging checks separate from later rechecks.
- Dashboard search filters as you type. Ranked search pages beyond 200 results and opens the selected run in history. An unavailable history clears the previous counts.
- Intake, packaging, drive health, transfers, scheduling and operations use shorter labels and fewer idle controls. F1 opens help for the focused packaging field.
- Preflight shows drive findings, paths and the action on originals before Start. Detailed settings remain available. The resume path comes from the engine resolver. Packaging and verification previews leave absent destination folders untouched.
- Verification now honors the queue cancellation token. Interrupted jobs report skipped or cancelled, and late progress events cannot re-enable Skip. Existing callers can omit the token.

Local Linux validation used synthetic evidence only. The regression suite passed 786 tests with five Windows-only skips and 12 pyftpdlib deprecation warnings. A further 25 tests passed after the last dialog and Operations center edits. Ruff, Bandit at medium severity and higher on changed application modules, the Git whitespace check and eight installation checks passed.

The native capture script produced 18 views with eight packages and one deliberately damaged archive. A separate 50,000-run history exercised search, paging, resizing and both themes. Four ZIPs created through the desktop passed independent readback. Source hashes and modification times stayed unchanged. Two additional GUI runs exercised Skip and Cancel during verification and preserved the input archive. Drive health used synthetic telemetry. Windows and macOS appearance, physical drives and write blockers still require direct review.

### M3.16 — Developer credit and license (2027-01-01)

- Dashboard, Settings and the README credit [github.com/w617](https://github.com/w617). The desktop has a separate [repository link](https://github.com/w617/ForensicPack). Both links open only on request and use fixed addresses. If the browser cannot start, the app offers to copy the address.
- Sidebar Settings includes the existing appearance preference, the application version and the full MIT license. The desktop asset matches the repository license byte for byte. Copy license preserves the copyright and terms.

Linux regression testing passed 790 tests with five Windows-only skips and 12 pyftpdlib deprecation warnings. All 49 focused tests passed after the last keyboard and layout changes. Ruff, Bandit at medium severity and above, installation validation and the Git whitespace check passed. The native capture produced 19 views using synthetic cases. Local checks covered compact and expanded layouts, light and dark themes, keyboard activation with a simulated browser and an exact clipboard comparison. Visual review was limited to Linux.

### M3.17 — ForensicPack v2.6.0 release preparation (2027-01-01)

The release branch takes the Drive Health Center, desktop redesign, developer credit and offline MIT license from `da3b3c3`. The application, fallback version, Windows file properties, release notes and guides now target 2.6.0. The Windows release workflow stages a draft with the standard-user desktop, administrator launcher and standalone verifier.

[Development checks](https://github.com/w617/ForensicPack/actions/runs/53172333267) passed on Windows, Linux and the isolated desktop. The macOS job was cancelled. This release targets Windows. Physical drives and write blockers still require validation in each lab.

#### v2.6.0 release verification

[ForensicPack v2.6.0](https://github.com/w617/ForensicPack/releases/tag/v2.6.0) was published on 2027-01-01. The tag and release branch point to [344a188](https://github.com/w617/ForensicPack/commit/344a188de5e0c55fe8616223b84e9dd6417967cb). The main branch was unchanged.

| Check | Passed | Skipped |
| --- | ---: | ---: |
| Local Linux with virtual display and software token | 790 | 5 |
| Windows release | 760 | 35 |
| Windows development | 760 | 35 |
| macOS development | 760 | 35 |
| Linux development | 686 | 109 |
| Linux packaged transfers and scheduler | 15 | 0 |
| Desktop interactions | 189 | 0 |

Counts overlap. [Native builds](https://github.com/w617/ForensicPack/actions/runs/53177223542) passed on all three platforms. The macOS, Linux and Debian development downloads matched their checksums. The desktop capture showed v2.6.0, the developer link and the offline MIT license.

The [Windows release build](https://github.com/w617/ForensicPack/actions/runs/53177135688) passed administrator startup, independent verification, damaged archive detection and signed, encrypted scheduled case readback. All 1,913 ZIP entries passed CRC checks. All three launchers report 2.6.0. Only the administrator launcher requests elevation. The portable and folder copies of the transfer engine, license files and version match. The CycloneDX build inventory contains 90 components.

Windows ZIP SHA-256 is `2dce3dd7da7655d9d4d285d45ebd623d38b06e527643096c3ba94a18edf13460`. ForensicPack and OpenSSL verified the detached checksum signature with the existing release key. [Publication](https://github.com/w617/ForensicPack/actions/runs/53178831175) succeeded before the anonymous Latest API query returned HTTP 403. A [read-only check](https://github.com/w617/ForensicPack/actions/runs/53179030251) confirmed Latest, the tag target, all five public download digests and the signature. The temporary workflow was retired. This release makes no claim of Authenticode signing or physical hardware validation.

### M3.18 — Public repository presentation (2027-01-01)

- Refreshed the landing page with the native app mark, direct signed-release downloads, developer attribution and concise capability descriptions.
- Added a desktop gallery with 12 unchanged synthetic-case screenshots from the v2.6.0 desktop review and a version-pinned documentation index. Links, pinned headings and screenshot hashes were checked.
- No changes to the released source, native binaries, release assets or tags.

Public `main` was updated at [7e789c7](https://github.com/w617/ForensicPack/commit/7e789c7695fb95385241a891dc85a3a157ef662d). The cleanup removed 1,006 obsolete generated runtime files (41.31 MB before compression) and old distribution checksums from the current tree. Commit history and releases were preserved. The GitHub About section now has a concise description, latest-release link and four relevant topics. The public README's logo and five desktop images loaded successfully in GitHub.

The default branch retains its v2.4.0 application source and release workflows pending authorization to synchronize with v2.6.0. The README identifies this difference and links the current release source and development branch. No source or release changes were included in the public cleanup.

### M3.19 — Default branch synchronization (2027-01-01)

With owner approval, integrate the verified v2.6.0 source and public repository presentation into `main`. Preserve both histories and the existing v2.6.0 release tag and downloads. The application, tests, dependencies and build scripts remain identical to the verified tag. The Windows release workflow now excludes `main` pushes and manual runs on non-version refs so this integration cannot replace published release assets. The existing version-branch draft and tag publication paths remain supported.

Local synchronization checks: 786 tests passed, nine skipped and 12 pyftpdlib deprecation warnings in an isolated Linux desktop run. Ruff, the full medium/high Bandit scan, release-trigger validation and all 88 landing-page link and screenshot checks passed. No physical media or proprietary case data were used.

### M3.20 — Direct desktop transfers (2027-01-01)

- [Direct transfer](docs/DIRECT_TRANSFER.md) adds Send, Receive and Receipts to Transfers. A five-minute invitation pairs one sender with an operator-started listener on one private IPv4 address. TLS 1.3 uses a pinned ephemeral receiver certificate and a random, single-use invitation credential. The receiver reviews each offer before accepting.
- Eligible runs include the archive set, retained manifest and optional detached signature. The sender rechecks history and hashes. The receiver checks protected paths, stages files, verifies SHA-256 by readback and publishes a new folder exclusively. Both computers retain matching transfer identifiers. A lost acknowledgement requires reconciliation. Transfer receipts are separate from signer authentication and custody records.
- Local Linux regression run with isolated display: 841 passed, nine skipped, 12 pyftpdlib deprecation warnings. After the last changes, 69 focused tests passed, including both transfer dialogs. Ruff and medium/high Bandit checks on changed application modules passed.
- Two isolated processes on Linux loopback delivered synthetic unsigned and signed ZIP, signed encrypted 7z, and a split 7z of about 115 MB. Independent verification confirmed members and the supplied signatures. Original hashes and modification times were unchanged. Decline left no files. A separate two-dialog desktop trial completed on loopback.
- This feature is on the development branch. Physical LAN/VPN delivery, native firewall behavior and real storage qualification remain untested. Direct attempts require a fresh invitation after interruption.

### M3.21 — Filesystems and exceptions (2027-01-01)

- [Two desktop centers](docs/FILESYSTEM_AND_EXCEPTIONS.md) add a read-only filesystem review, short and long name inventory, explicit mapped ZIP export, metadata capture, verification, restoration and searchable exception history.
- Default strict scans block missing selections and unsafe names. Partial scans are explicit. Previous archive generations are retained, and failed reads can become separate verified retry jobs when the file identity still matches.
- Linux with an isolated Tk display and synthetic data passed 958 tests, including the optional split-volume, transfer checkpoint, S3 loopback, PAR2 and disposable SoftHSM checks. Six Windows-only tests were skipped and pyftpdlib emitted 12 deprecation warnings. All 95 focused GUI tests passed. Ruff and medium/high Bandit checks passed.
- A Linux desktop round trip restored case variants, reserved names, an empty directory and file contents. Separate CLI checks verified the companion and restored the original names from a mapped ZIP. Real Linux xattrs were tested. The Linux checks used fixtures for NTFS streams, Windows aliases, FAT32 limits and macOS resource forks. Validate each deployment with its actual media, drivers and write blockers.
