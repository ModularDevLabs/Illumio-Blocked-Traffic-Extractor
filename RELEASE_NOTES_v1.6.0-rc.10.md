# v1.6.0-rc.10 — Wait for the PCE without restarting the sweep

Standalone Traffic Extractor prerelease. The regular extractor, combined Monitoring Dashboard, and stable release are unchanged.

**If the VPN or PCE connection drops during App Dependencies, leave the extractor running.** The Run progress section shows **Waiting for PCE connection**. New query windows wait while one worker retries with backoff. When the PCE responds again, the sweep continues in the same run and output folder. Don't click **Resume a previous sweep** for a temporary outage.

- The retry keeps the same application label, direction, exclusions, and UTC window. Previously committed windows are not requested or copied again. An interrupted download is discarded and its window is retried; it is not silently counted as empty traffic.
- **Stop sweep and keep results** remains available while waiting. Authentication failures, rejected filters, invalid responses, and disk errors are handled separately from a lost connection. The five-minute floor and reporting of capped results are unchanged.
- If only the **browser** loses contact with the local extractor, it reconnects to the progress display. That does not start or stop a sweep.

**Upgrading a stopped RC8 or RC9 run:** keep the entire old run folder. In RC10 use **App Dependencies → Resume a previous sweep**, preview the folder and start once. As in RC9, this explicit restart creates one new sibling folder and copies verified results, so allow disk space for that handoff. It does not merge previous folders or delete old `.pending-…` files. Subsequent PCE outages in that live RC10 run do **not** repeat the handoff. See [the operator guide](https://github.com/ModularDevLabs/Illumio-Blocked-Traffic-Extractor/blob/v1.6.0-rc.10/USAGE.md).

Downloads include Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS executables, with SHA-256 checksums.
