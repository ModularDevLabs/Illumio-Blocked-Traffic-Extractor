# v1.6.0-rc.8 — App Dependencies exclusions and file cleanup

Testing release of the standalone Traffic Extractor. Stable v1.5.0 and the combined Monitoring Dashboard are unchanged.

## Try the policy-object picker

1. Open **App Dependencies** and select your saved PCE profile. If the policy objects have not already been loaded for that connection, click **Load policy objects from PCE**.
2. Search for a label, label group, or IP list. Select the matching object, then click **Exclude as source**, **Exclude as destination**, or **Exclude on both sides**. For example, exclude **LG-SCANNERS** as a source and **A-ACTIVEDIRECTORY** on both sides. You can still add individual IPs or CIDRs, or run without exclusions.
3. Review the selections and start the sweep. The tool checks object identities against the selected PCE before submitting traffic queries. A deleted or renamed object is not silently ignored. Exclusions apply to the same endpoint on every inbound, outbound, and split query. An app label explicitly excluded on both sides is skipped.

## What happens to the output files

- **Source and destination for each app** is now the default order. Each finished app still produces one shareable CSV. Its redundant directional traffic files are removed after the replacement files and coverage manifest are safely written. Turn on **Also keep separate inbound and outbound traffic CSVs** if you need both originals.
- If an internal observation was left out of the shareable report to avoid counting it twice, its original row is saved in an overlap recovery CSV. Do not add those rows to report totals. Coverage, summaries, and data needed after a failed or interrupted handoff are retained.
- Active working files can still be large. Cleanup applies only to the current run, not to earlier run folders. Use this version’s offline converter when working with sweeps created with automatic cleanup.

Versioned executables are attached for Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. SHA-256 checksums are in `SHA256SUMS.txt`.
