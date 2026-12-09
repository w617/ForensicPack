# ForensicPack v2.3.4

Integrated evidence browser and internal drag-and-drop for the single administrator Windows executable.

## What's new

- Open **Evidence Browser & Drag-Drop Queue** in Source & Destination. The integrated browser lists visible drives and immediate folder contents, including accessible UNC paths.
- Ctrl/Shift-select multiple files or folders and drag them into the evidence queue. Drag one folder onto Destination to set the output location. Internal pointer events work within the elevated application without weakening Windows cross-privilege protections.
- Navigate with the address bar, drive selector, Up, Refresh and double-click. Add selected, Add current folder, Set destination and normal Browse controls provide alternatives to dragging.
- Directory listing runs off the GUI thread, is bounded to 5,000 entries, and reports inaccessible paths and truncated listings. Links and reparse points are not eligible for intake.
- Removed dedicated filepath Paste buttons; normal entry-field clipboard shortcuts remain available.
- Prevent opening the packaging queue in Verify or Dry Run mode.
- Preserve v2.3.3 source-retirement journals, read-only lock diagnostics, Smart ZIP, contextual help, and single administrator launcher. Intake retains sources and requires strict scanning, SHA-256 member verification, overlap/collision checks and operator confirmation before processing.

## Validation

The functional PR passed Windows/Linux Python 3.10–3.13 regression jobs, coverage, CLI smoke tests, static security scan, dependency audit and packaged administrator executable startup. The Windows packaged build reported 186 passed, 2 skipped and 7 expected failures. The advisory MyPy analysis continues to report 14 errors; this is not a clean type check. The separate release workflow rebuilds the executable.

Internal drag dispatch and read-only directory listing are covered by regression tests; actual mouse interaction in an elevated Windows desktop session remains to be validated. Ordinary Windows Explorer drag-and-drop into the elevated application remains disabled. Mapped drives may differ in administrator mode; enter an accessible UNC share directly if needed. No physical-media or long-duration lab performance claim is made.

Keep automatic source deletion disabled until local validation on disposable test evidence is complete. Exclusive source access is required for retirement; do not force-close handles or alter security settings.

## Install / upgrade

Extract the entire Windows ZIP into a new directory and launch **ForensicPack.exe**. Keep the accompanying runtime files together and preserve existing archives, original evidence and application-data records. Verify the ZIP against its SHA-256 checksum.

## Release assets

- ForensicPack-v2.3.4-windows.zip
- ForensicPack-v2.3.4-windows.zip.sha256
- ForensicPack-v2.3.4-sbom.cdx.json
