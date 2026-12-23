# v1.6.0-rc.16 — Resume past missing application files

Standalone extractor prerelease. The combined dashboard and stable v1.5.0 release are unchanged.

RC15 could stop the whole sweep while checking a missing file for an app you had already selected to skip. RC16 identifies the affected apps and filenames before starting any traffic queries.

1. Close the older extractor and its open CSVs. In **App Dependencies → Resume a previous sweep**, choose the original profile and paste the exact folder containing `sweep-coverage.json`.
2. Check **Resume in the same folder** and click **Preview saved sweep**.
3. Under **Skip applications this run**, select each app flagged for missing files and resume. Alternatively, restore the original files and preview again.

Verified completed apps are reused without copying their reports or querying their traffic again. A skipped app with missing files keeps its surviving files in place. The combined report is marked **partial** and omits that app's own results in both directions. It may still appear as a peer. Check `summary_omissions` in `sweep-coverage.json` for details. Restore missing files in the original folder and preview again to recover the app later.

Downloads: Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, with SHA-256 checksums.
