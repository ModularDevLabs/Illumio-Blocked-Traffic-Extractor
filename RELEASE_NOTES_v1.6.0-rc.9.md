# v1.6.0-rc.9 — Resume an App Dependencies sweep

Standalone extractor prerelease. You can carry a stopped RC8 sweep into RC9; you do not need to start a new 30-day sweep to benefit. Neither the stable extractor nor the combined Monitoring Dashboard changes.

## Moving an in-progress RC8 sweep to RC9

1. In RC8, select **Stop sweep and keep results**. Wait until the sweep is stopped and its files are saved **before closing RC8**.
2. Keep the **entire** original run folder, including `sweep-coverage.json`, directional summaries, app reports, and any recovery files. Do not move just the owner CSVs.
3. Open RC9 → **App Dependencies** → **Resume a previous sweep**. Select the saved profile for the same PCE and organization. Enter the absolute path of that specific run folder and choose **Preview saved sweep**.
4. Review the dates and exclusions. RC8 didn't record the PCE address or organization, so confirm them before choosing **Resume sweep**. Concurrency can change; the original dates, filter scope, and app list stay fixed.

RC9 checks the saved coverage and files, reuses finished app reports and verifiable windows, then queries the gaps. A window retained at the five-minute PCE cap remains **partial**, not complete. An interrupted download or an anonymous RC8 working file is not evidence that a window finished; that work may be queried again. If an original app is missing or renamed, or exclusions can't be verified, RC9 won't silently run with a different scope.

The resumed results go in a **new sibling folder**; nothing in the original is deleted or overwritten. Allow free disk space for a second copy of the reused results plus the remaining output. If the copy itself is interrupted, select the original folder again.

## Future restarts

RC9 records finished query windows, including zero-result windows, while a direction is still in progress. After a restart, select that RC9 run folder to continue. A query interrupted before its results were saved is submitted again. You can still use **Stop sweep and keep results** for a planned shutdown.

Downloads: Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. File checksums are in `SHA256SUMS.txt`.
