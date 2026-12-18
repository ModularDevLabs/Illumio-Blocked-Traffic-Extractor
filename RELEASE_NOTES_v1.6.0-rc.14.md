# v1.6.0-rc.14 — Adaptive concurrency for App Dependencies

Standalone extractor prerelease. The combined dashboard and stable v1.5.0 release are unchanged.

In **App Dependencies**, choose **1–10 concurrent queries** for a new or resumed sweep. The default is **3**. Higher limits can increase memory use, bandwidth and temporary disk space. Start with 3 and increase gradually if there is room.

- **Run progress → PCE activity** shows active jobs, the current target and selected maximum, requests in the last minute, HTTP 429 responses, download speed and average query time. The figures cover only this sweep, not other activity on the same API key.
- **Automatic backoff:** A burst of HTTP 429 responses halves the target, down to one. The sweep respects the PCE retry delay and lets existing jobs finish. After the delay, successful work restores one slot at most once per minute. Waiting for a slot does not count against the query timeout.
- **Same data granularity:** A result cap is not a rate limit. The sweep still starts with 30-day windows, splits capped windows down to five minutes and marks any capped five-minute results partial.

**Continuing an RC13 sweep?** Stop it, wait for saving to finish and close the old extractor. Choose **Resume a previous sweep**, select the original profile and the folder containing `sweep-coverage.json`, check **Resume in the same folder**, then preview and confirm. This updates that folder without copying completed reports. Allow space for new results and checkpoints.

Downloads: Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, with SHA-256 checksums.
