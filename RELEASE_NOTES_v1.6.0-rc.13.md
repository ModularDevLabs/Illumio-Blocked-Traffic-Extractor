# v1.6.0-rc.13 — Resume App Dependencies in the same folder

Standalone extractor prerelease. The combined dashboard and stable v1.5.0 release are unchanged.

RC13 can continue a stopped RC9–RC12 or RC13 sweep without copying completed applications to a new run folder. It verifies saved reports and checkpoints, keeps capped five-minute windows marked partial and queries only missing intervals. **Skip app** is still available.

1. Stop the old sweep, wait for it to finish saving, then close the old extractor and any open CSVs.
2. In **App Dependencies → Resume a previous sweep**, select the original PCE profile and the exact folder containing `sweep-coverage.json`.
3. Check **Resume in the same folder** before clicking **Preview saved sweep**. Review the path and any apps you want to skip, then confirm.

**This option updates the selected run.** Verification reads existing reports and may take time. Allow free space for new traffic, checkpoints and rebuilding partial reports. If space is tight, start with **1 concurrent query**. After another interruption, select the same folder again. Use the coverage files until the combined summary has been refreshed.

RC13 prevents two RC13 writers from using the same run folder. Older executables do not honor this lock. Leave `.sweep-lock` in place; the operating system releases the lock when the process exits.

Leave the option unchecked for a separate copy, to use another drive or to recover an RC8 run.

Downloads: Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, with SHA-256 checksums.
