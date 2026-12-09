# v1.6.0-rc.5 — App Dependencies

Testing prerelease of the standalone Traffic Extractor. Stable v1.5.0 and the combined Monitoring Dashboard are unchanged.

Open **App Dependencies**, choose a saved PCE profile and an existing absolute output folder, and select the last UTC day to include (defaults to yesterday). The tool discovers the profile’s visible `app` labels and searches all policy decisions over 30 complete UTC days. Choose **all sources first** followed by all destinations, or finish **both directions for each app** before moving to the next.

- Each direction starts with one 30-day query. Only windows exceeding the PCE match limit are split. If a five-minute window still exceeds the limit, available rows are kept and reported as partial, not complete. A failed window is marked missing, not zero.
- Directional dependency CSVs and coverage files are available during the run. Optional per-direction traffic detail CSVs use more disk space. Filter by policy decision to distinguish allowed traffic from blocked attempts.
- Use the combined dependency CSV for estate totals: it avoids summing a dependency seen from both directions. Review the coverage manifest for gaps, caps, unstarted work, or ambiguous attribution. Traffic with no discovered app at either end is outside this sweep.
- Cancellation preserves finished reports. The tool does not automatically resume an interrupted run after restart.

Versioned executables are attached for Windows x64, Linux x64, Intel macOS and Apple Silicon macOS, along with `SHA256SUMS.txt`.
