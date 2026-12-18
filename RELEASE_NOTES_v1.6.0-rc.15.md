# v1.6.0-rc.15 — Flexible date ranges for App Dependencies

Standalone extractor prerelease. The combined dashboard and stable v1.5.0 release are unchanged.

**To run a seven-day sweep:** Open **App Dependencies → Start a new sweep**, select **7 days** under **Sweep length**, and confirm the dates in the preview. The end date defaults to yesterday in UTC.

- Choose **1, 3, 7, 14, 30, 60 or 90 days**, or select **Custom dates** to set both endpoints. Dates are inclusive and must be complete UTC days. The default remains 30 days.
- A seven-day sweep starts with a single seven-day query per application direction. Ranges longer than 30 days use consecutive windows of at most 30 days. Capped windows still split down to five minutes; any capped five-minute results are retained and marked partial.
- Resume uses the original saved dates, including for existing 30-day sweeps. To change the range, start a new sweep. Use RC15 or newer to resume a sweep that covers a different number of days.
- Resuming a long sweep counts each excluded direction once, even when the range spans multiple query windows.

Downloads: Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, with SHA-256 checksums.
