"""Offline contextual help. No evidence paths, passwords or network access."""
from gui_state import GUI_PRESETS, apply_gui_preset

TOPICS = {
    "Live Performance": ("Performance", "Switch Quiet, Balanced or Turbo during packaging. All modes respect configured maxima and conservative volume-based job limits (one on shared/unknown volumes, at most two otherwise); 7z extraction verification runs sequentially. The global file-hashing budget is limited to eight logical CPU workers and configured per-job maxima. Turbo raises priority and uses available budget; existing child thread counts cannot change. Low memory, low free space or stale telemetry limits new work to one worker. Metrics are system-wide CPU, memory and disk I/O, plus application worker counts. Optional Auto Turbo switches after 1–120 idle minutes and returns to Balanced when Windows session activity resumes; manual mode selection turns it off. Keep PC awake is separate. Verification and source-retirement policies are unchanged. Standalone Verify mode and sequential intake are unchanged."),
    "Evidence Intake": ("Workflow", "Add files or folders from multiple locations, drag selections from the built-in Evidence Browser to the queue or drop a single folder onto Destination, reorder, select per-item presets, and save/load a queue. Review source sizes and destination capacity before running. The queue uses sequential, strict, SHA-256-verified packaging and retains originals. Existing archive names and overlapping inputs are rejected. Saved queues contain sensitive source paths, not passwords. Internal drag-and-drop works in administrator mode; ordinary Explorer drops do not. Choose visible drives or enter an accessible UNC share in the address bar."),
    "Source Folder": ("Workflow", "Select the folder containing evidence items. Each selected direct child becomes a separate package. In Verify mode choose an archive or folder of archives. Use stable sources and avoid writing to original evidence media."),
    "Output Folder": ("Workflow", "Choose the archive destination (or report destination in Verify mode). Deliverable folders remain archive-only for packaging. Reports, manifests, checksum records and history are retained in private application data. Ensure sufficient free space."),
    "Mode": ("Workflow", "Pack creates archives and compares their contents against inventoried source files. Verify tests existing archive structure and selected archive hashes; it does not establish correspondence with original evidence. Use Job History > Reverify for retained-manifest member comparisons."),
    "Preset": ("Workflow", "Presets apply a predefined subset of settings. Preview shows the preset values and which values would change; unlisted settings are retained. Custom does not reset settings. Review preflight before starting."),
    "Archive Format": ("Archives", "ZIP is broadly compatible and supports ZIP64. 7z supports password protection and split volumes and requires 7-Zip. TAR.GZ and TAR.BZ2 are compressed tar archives. None is a bit-for-bit forensic disk image; filesystem metadata preservation varies."),
    "Compression": ("Archives", "Higher compression can save space but increase CPU time. Store (0) avoids ZIP/7z compression; tar compression remains enabled at a low level. Smart ZIP (mixed) stores likely compressed extensions and deflates other files at level 1 for speed; selection is a heuristic, not file-type identification. Archives may be larger than previous Smart ZIP output."),
    "Split Archive Policy": ("Archives", "7z only. Creates sequential volumes at the selected size; keep every volume together. Choose a limit below the destination filesystem's maximum file size (for FAT32, use less than 4 GiB). Verification and replication require all recorded volumes."),
    "Password": ("Archives", "7z packaging supports password protection. Keep the password in an approved secure location; losing it may make evidence inaccessible. The password is not included in help or preset previews. ZIP and TAR password protection are not supported."),
    "Concurrency Policy": ("Performance", "Fixed uses the specified number of concurrent packaging jobs. Auto respects the requested cap: one job on shared or unknown volumes, at most two on separate detected volumes. Separate volume IDs do not guarantee separate physical drives."),
    "Hashing Parallelism": ("Performance", "Controls concurrent source-file hashing inside each job. Multiple workers can help SSDs and many small files; fewer workers can reduce contention on mechanical disks or shared storage. This is separate from concurrent jobs."),
    "Progress Interval": ("Performance", "Controls the minimum interval between intermediate progress updates. Zero disables throttling. Lower values update more frequently; higher values reduce UI event overhead. Completion updates are not suppressed."),
    "Performance": ("Performance", "Progress bars represent the current phase, not the whole job. Throughput is an average where byte counts are available. Phase ETA is an estimate. Session reports record completed-phase timings and the slowest measured phase; this is not a hardware diagnosis."),
    "Drive Health Center": ("Safety", "Inspect source and destination drive health before packaging. Read-only checks use OS data and optional SMART readings. A write blocker or USB bridge can hide telemetry. Unknown confirms neither a healthy drive nor active write protection. Critical flags stop packaging by default. Review temperature, wear, pending sectors and errors before continuing. History shows previous packaging observations for matching drives. Clipboard exports omit serial numbers."),
    "Storage Benchmark": ("Performance", "Writes and reads a synthetic 1–512 MiB temporary file and measures SHA-256 read throughput. Use writable NON-EVIDENCE scratch storage only. The temporary file is removed and a JSON report retained. Cached reads may overstate physical device performance."),
    "MD5": ("Integrity", "Legacy 128-bit digest useful for compatibility with existing records. Collision resistance is broken; do not rely on MD5 alone for evidentiary integrity. Use SHA-256 as the primary digest."),
    "SHA1": ("Integrity", "Legacy 160-bit digest. Collision resistance is broken; useful only for compatibility, not as the sole integrity digest. Prefer SHA-256."),
    "SHA256": ("Integrity", "256-bit SHA-2 digest used for source/member comparisons and retained archive-volume checksums. Recommended for forensic packaging. A hash match establishes consistency with the recorded bytes, not independent authenticity."),
    "SHA512": ("Integrity", "512-bit SHA-2 digest, optionally recorded in addition to SHA-256. Adds hashing work and can satisfy interoperability or policy requirements. SHA-256 remains the member-verification algorithm."),
    "Member Verification": ("Integrity", "Packaging reads archived files and compares SHA-256 against the inventoried source hashes. ZIP also checks CRC during readback. Structural checks alone do not establish a match with original files. The engine adds SHA-256 when another hash is selected for packaging. Clearing every hash checkbox disables source/member hash verification; retained archive-volume SHA-256 checksums are still produced. Keep SHA-256 selected for evidence work."),
    "Delete Source": ("Safety", "Destructive: removes originals only when required verification and source-snapshot safeguards pass, with no unresolved packaging warnings. A DELETE confirmation is required. Leave disabled for normal evidence retention and validate your workflow independently."),
    "Skip Existing Archives": ("Safety", "Checks an existing archive's structure and skips repackaging if that check passes. This does not prove it matches the current source. For retained-manifest comparisons use Resume or Job History > Reverify as appropriate."),
    "Scan & Select Items": ("Workflow", "Choose specific direct children of the source folder for this run. Use All clears the selection. Generated outputs are excluded by the engine."),
    "Session Resume": ("Safety", "Uses retained state and checks the archive, recorded manifest and source before reusing eligible completed jobs. Changed inputs or incompatible settings can cause rebuilding. It does not blindly reuse results."),
    "Simulation Mode": ("Workflow", "Dry Run inventories and hashes the selected source and can retain manifests/reports without building evidence archives. It is not a no-write mode: application metadata may be written."),
    "Optimized Scanning": ("Workflow", "Fast Scan optimizes inventory traversal. Deterministic scanning is the normal reproducible choice. Unreadable or missing paths can produce scan issues; review recorded omissions."),
    "Phase Skipping": ("Integrity", "Skip Archive Hash suppresses the selected final archive digest reporting policy; retained package SHA-256 volume checksums are still computed. It does not eliminate the final archive read and can block automatic source deletion."),
    "JSON Output": ("Workflow", "Adds a machine-readable JSON session report to the normal text and CSV reports. Reports remain in the application-data workspace."),
    "Manifest In Archive": ("Integrity", "Includes the generated text inventory in the archive. Turning it off excludes that generated file from the deliverable; external verification records are still retained in application data."),
    "Verification temporary storage": ("Integrity", "7z member verification extracts into temporary scratch storage. Choose a writable non-evidence volume with adequate capacity. Blank uses the system temporary folder. Space checks and cancellation are supported."),
    "State Database Path": ("Safety", "Optional override for the SQLite resume-state database. Blank uses the ForensicPack application-data database, not the archive destination. Job History is a separate database."),
    "Case Metadata": ("Workflow", "Optional examiner, case ID, evidence ID and notes appear in manifests and session reports and support job-history search. Review records before sharing; do not enter passwords or unnecessary sensitive data."),
    "Quick Actions": ("Workflow", "Access current reports, application metadata, diagnostics, logs and job history. Diagnostic snapshots can include case paths; review before sharing. Relaunching as administrator closes the current session."),
    "Job History": ("History", "Search retained attempts by case ID, evidence ID, item, archive or run ID. Original results are kept separately from independent checks. Missing or moved archives can be selected for reverification."),
    "Reverify": ("History", "Checks retained metadata and archive SHA-256 volumes, archive structure and source-manifest member hashes. It does not re-examine the original source. A changed archive or missing record can fail reverification."),
    "Export Records": ("History", "Exports selected retained manifests, audit records, session reports and independent verification/replication records in a checksum-inventoried ZIP, without evidence archive bytes. Review reports for other case items before sharing."),
    "Replicate Archive": ("History", "Copies a completed member-verified archive set to unique folders at one or more destinations. Each copy is read back against retained volume SHA-256 values. Original archives are not modified; the original source is not re-examined. Replication records stay in application data."),
    "Verification Details": ("History", "Shows original packaging outcome, retained independent verification events, completed-phase timings and replication report locations. A later check does not change the original result."),
    "Administrator Mode": ("Safety", "ForensicPack.exe is the sole Windows launcher and requires administrator privileges through normal Windows UAC. Ordinary Explorer drag-and-drop is disabled in elevated mode. The integrated Evidence Browser supports internal drag-and-drop, and Browse Files / Add Folder remain available. Elevation does not bypass exclusive file-sharing locks."),
    "File Locks": ("Safety", "Inspect a file using Windows Restart Manager. Reported applications and services can be reviewed and closed normally after saving work. No foreign processes are killed, handles closed or ACLs changed. Administrator rights do not override exclusive sharing locks; remote or system holders may not appear."),
    "Source Recovery": ("Safety", "Read-only inspection of retirement journals, recorded removals, interrupted operations, and permission hints. Independently reverify the archive and preserve remaining evidence. No automatic retry, permission changes or deletion are performed."),
    "Select Retries": ("Workflow", "Selects failed and cancelled jobs from the previous packaging session, if sources remain available. Successful, warning and skipped jobs are excluded. Source deletion, skip-existing and resume are disabled; review preflight before starting."),
    "Preflight": ("Safety", "Review mode, settings, paths and findings before starting. Engine preflight also estimates storage requirements; estimates are conservative, not guarantees. Destructive processing requires explicit confirmation."),
}

PRESET_DESCRIPTIONS = {
    "Custom": "Keep current settings and configure them manually.",
    "Lab Intake ZIP": "General ZIP intake with normal compression and resume enabled.",
    "Large Evidence ZIP (Store)": "Fast ZIP packaging for large likely compressed evidence; SHA-256, conservative concurrency, source retention.",
    "Transfer 7z Split": "Higher compression with split volumes and SHA-256/SHA-512. Requires 7-Zip and adequate scratch space.",
    "Inventory Dry Run": "Inventory and hash evidence without producing an archive; metadata may still be written.",
    "Verify Existing Archives": "Check existing archive structure and selected hashes; use Reverify for manifest-based comparisons.",
}
FORMAT_DESCRIPTIONS = {
    "ZIP": "ZIP64-compatible; no password or split-volume support in this application.",
    "7z": "Requires 7-Zip; supports split volumes and password protection.",
    "TAR.GZ": "Tar with gzip compression; no password or split-volume support here.",
    "TAR.BZ2": "Tar with bzip2 compression; no password or split-volume support here.",
}
COMPRESSION_DESCRIPTIONS = {
    "Store (0)": "No compression for ZIP/7z; TAR still uses low compression.",
    "Fastest (1)": "Low compression effort; generally favors speed.",
    "Fast (3)": "Lower compression effort.",
    "Normal (5)": "Middle compression setting.",
    "Maximum (7)": "Higher compression effort; can be slower.",
    "Ultra (9)": "Highest listed compression effort; may offer little gain for already-compressed data.",
    "Smart ZIP (mixed)": "ZIP only: store likely compressed extensions and deflate others at level 1 for speed; archives may be larger.",
}
FIELD_LABELS = {
    "run_mode": "Mode", "archive_fmt": "Archive format", "compress_level_label": "Compression",
    "hash_algorithms": "Hashes", "archive_hash_mode": "Archive hash policy", "split_enabled": "Split volumes",
    "split_size_str": "Split size", "delete_source": "Delete source", "skip_existing": "Skip existing",
    "dry_run": "Dry run", "resume_enabled": "Resume", "report_json": "JSON report",
    "embed_manifest_in_archive": "Embed manifest", "auto_threads": "Automatic jobs",
    "thread_strategy": "Thread strategy", "threads": "Concurrent job cap", "hash_threads": "Hashing workers",
}


def topic_text(title, selected=None):
    _, content = TOPICS[title]
    mapping = {"Preset": PRESET_DESCRIPTIONS, "Archive Format": FORMAT_DESCRIPTIONS,
               "Compression": COMPRESSION_DESCRIPTIONS}.get(title, {})
    if selected in mapping:
        content += f"\n\nCurrent selection: {selected}\n{mapping[selected]}"
    return content


def search_topics(query):
    terms = query.casefold().split()
    return [title for title, (category, content) in TOPICS.items()
            if all(term in f"{title} {category} {content}".casefold() for term in terms)]


def _display(value):
    if isinstance(value, bool):
        return "Enabled" if value else "Disabled"
    if isinstance(value, list):
        return ", ".join(map(str, value)) or "None"
    return str(value)


def preset_preview(settings, name):
    proposed = apply_gui_preset(settings, name)
    lines = [PRESET_DESCRIPTIONS.get(name, ""), "", "Preset settings (unlisted settings are retained):"]
    for key in GUI_PRESETS.get(name, {}):
        current = settings.get(key)
        new = proposed[key]
        label = FIELD_LABELS.get(key, key)
        lines.append(f"{label}: {_display(current)} → {_display(new)}" if current != new else
                     f"{label}: {_display(new)} (unchanged)")
    if name == "Custom":
        lines.append("No processing settings will change.")
    return "\n".join(lines)
