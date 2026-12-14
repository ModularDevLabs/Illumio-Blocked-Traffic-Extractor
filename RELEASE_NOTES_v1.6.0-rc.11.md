# v1.6.0-rc.11 — Recover an App Dependencies sweep after a full disk

Standalone extractor prerelease. Neither the combined dashboard nor the stable extractor release changes.

**Which folder should I keep?** Keep all of them. With the writer stopped, open **App Dependencies → Compare saved sweeps**, enter the parent containing the run folders, and click **Compare folders (read-only)**. This checks the saved traffic inputs, per-direction coverage and committed window checkpoints locally. It does not call the PCE or need extra space to copy the data. The same report is available with `--inspect-app-sweeps`.

- **Coverage leader** identifies a resumable folder whose verified time covers the others in the same plan at equal or better quality, per application and direction. A leader can still have gaps. **Complete query coverage** means there are no uncovered or capped windows.
- If the folders contain different pieces, the comparison says so and suggests a single-source restart by verified time. It does **not** merge their traffic, certify that ties have identical rows, or use anonymous pending files as evidence. Unreadable data isn't silently counted, and RC8's PCE identity still needs operator confirmation.
- **Resume a previous sweep** accepts an optional **Output location for resumed results**. After clearing space or connecting another drive, select the exact source run, enter the existing destination folder, preview, then resume. A manual restart creates an independent run folder: budget space for the copied results, working files and remaining traffic. Nothing is appended to or deleted from the selected source.
- Disk-full handling keeps successfully committed windows for recovery, avoids further report-building when the volume is known to be full, and explains when to select the original source instead of an interrupted copy. A known older manifest inconsistency after a failed direction handoff is checked against its saved coverage in memory; the source manifest is not rewritten.

For an outage while the process is still running, RC10's automatic PCE retry still uses the **same** output folder. Disk-full recovery is a **manual restart**, not that live-network retry.

Downloads: Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. SHA-256 checksums are attached.
