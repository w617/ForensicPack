# Architecture

[ForensicPack](../README.md) is a Python desktop application and CLI for packaging logical evidence. Both interfaces can work locally. Transfer, scheduler and managed lab functions are separately configured.

## Processing path

1. [The entry point](../src/forensicpack.py) dispatches the [CLI](../src/cli.py) or [desktop](../src/gui.py). The desktop [workspace](../src/gui_components/workspace.py) connects the dashboard to the individual views.
2. [The engine](../src/engine.py) exposes the common session interface. [core_v2.py](../src/core_v2.py) validates settings, orchestrates processing and records outcomes. [models.py](../src/models.py) holds job settings, callbacks and results.
3. [Inventory](../src/forensic_inventory.py), [source classification](../src/safety.py) and [hashing](../src/hashing.py) establish the selected inputs. [Archive adapters](../src/archivers.py) create the requested format. [Member verification](../src/content_verification.py) compares the packaged content with the inventory.
4. [Sidecars](../src/sidecars.py), [audit records](../src/audit.py) and [reports](../src/reporting.py) preserve the results separately from the delivery archives. [Verification Center](../src/verification_center.py) handles later checks and record export. The [recipient verifier](../src/recipient_verify.py) can verify a delivery independently of the sender's history.

## Storage and recovery

| Responsibility | Implementation |
| --- | --- |
| Per-item resume checkpoints | [State database](../src/state_db.py) |
| Searchable runs and later verification events | [History](../src/history.py) |
| Staged archive publication and interruption handling | [Publication](../src/publication.py) and [recovery](../src/recovery.py) |
| Signed custody and retained trust records | [Custody](../src/signed_custody.py) and [provenance](../src/provenance.py) |
| Source removal checks and journal | [Source retirement](../src/source_retirement.py) |

A history row identifies a prior attempt. It cannot establish the current state of a file. Resume validates the recorded package and source before skipping work. Reverification records a new outcome. The [operator guide](OPERATOR_GUIDE.md) explains which checks require source files, archives or external records.

## Optional services

- [Saved profiles](../src/transfer_profiles.py) bind the destination and credential or trust files to a fingerprint. [Remote storage](../src/remote_storage.py) invokes the transfer helper. [Destination checks](../src/destination_check.py) store separate diagnostic records and accept generated data only. [Chunk transfers](../src/remote_chunks.py) maintain recovery checkpoints.
- [Local scheduling](../src/local_schedule.py), [watched intake](../src/watch_intake.py) and [scheduled delivery](../src/scheduled_delivery.py) separate job registration, claiming and execution. A [runner](../src/scheduler_service.py) or foreground process must process due jobs.
- [Managed lab networking](../src/lab_network.py) is optional. See the [lab guide](LAB_NETWORK.md) for provisioning, policy and trust boundaries.

## Repository layout

- [src](../src/) contains the application, independent verifier, tests, synthetic fixtures, scripts and build assets.
- [Workflows](../.github/workflows/) define automated testing and packaging. [Development instructions](DEVELOPMENT.md) cover local builds.
- [Release keys](../release-keys/) contain public verification material. Obtain a trusted reference independently. Windows downloads, release checksums and signatures belong with [GitHub Releases](https://github.com/w617/ForensicPack/releases).
- The [implementation log](../FORENSICPACK_PROGRESS.md) records the original audit, subsequent changes and outstanding validation work.
