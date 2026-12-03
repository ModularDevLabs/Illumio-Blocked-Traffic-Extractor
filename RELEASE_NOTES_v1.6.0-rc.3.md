# v1.6.0-rc.3 — Exclusions-only traffic queries

Testing prerelease of the standalone Traffic Extractor. Stable v1.5.0 remains the recommended mainline release.

- Leave Sources, Destinations, or both blank. The extractor now sends the Explorer wildcard for each blank endpoint and applies source, destination, and service exclusions independently. This works with both All Traffic and Blocked traffic only.
- If an entered filter cannot be resolved, the extractor identifies the field and value and stops before submitting the traffic query. Correct the filter or reload policy objects before retrying.
- To test against Explorer, leave Sources and Destinations blank, keep the same exclusions, and compare a completed chunk with the same UTC time window and policy scope. Start with one day rather than a long historical run.

Versioned executables are attached for Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. The `SHA256SUMS.txt` attachment contains their SHA-256 checksums.
