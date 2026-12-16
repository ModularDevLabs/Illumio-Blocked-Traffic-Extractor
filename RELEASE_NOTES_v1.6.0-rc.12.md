# v1.6.0-rc.12 — Skip slow applications and keep saved traffic

Standalone extractor prerelease. The combined dashboard and stable v1.5.0 release are unchanged.

- **Stopped sweep, including RC11:** Open **App Dependencies → Resume a previous sweep**, select the same PCE profile and the folder containing `sweep-coverage.json`, then click **Preview saved sweep**. Expand **Skip applications this run (optional)**, select the slow apps, and resume. Started apps appear first. A manual resume writes a new folder without changing the original. Choose an output drive with room for the recovered data and CSV assembly.
- **Live sweep:** Click **Skip app** beside the active application in **Run progress** and confirm. Other apps keep running in the same folder. Large files may take time to finish saving.
- **Coverage:** Both remaining directions for that application are skipped. Verified completed windows and retained five-minute capped rows stay in the results. An interrupted download is not counted. Skipped intervals are marked missing in coverage, and affected reports are marked `_PARTIAL`. The application can still appear in other apps' traffic.
- **Return later:** Resume from the new folder and leave those apps unchecked to collect the gaps. Existing capped windows remain partial. No automatic skipping, query-window changes, or new exclusions.

Downloads: Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, with SHA-256 checksums.
