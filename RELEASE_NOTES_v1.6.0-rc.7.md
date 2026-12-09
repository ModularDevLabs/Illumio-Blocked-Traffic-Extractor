# v1.6.0-rc.7 — Per-application traffic CSVs

Testing release of the standalone Traffic Extractor. Stable v1.5.0 and the combined Monitoring Dashboard are unchanged.

- **One file per application.** Under **App Dependencies → Saved results → App reports to share**, download a CSV such as `000001-Payments-traffic.csv`. Filter **Direction** (Inbound, Outbound, Internal), **Peer Application**, port, or policy decision. Detailed PCE rows are on by default in the UI; turning detail off produces a smaller dependency summary instead.
- **One to three concurrent queries.** The UI defaults to three. Choose **Source and destination for each app** to get both sides of an app sooner. Each app's report is available as soon as its two directions finish; individual directional files remain available under **All files**.
- **Coverage stays visible.** Incomplete reports have `_PARTIAL` in the filename. Review outbound/inbound coverage and overlap notes before summing flows. For estate-wide totals use `dependencies.csv`, not the sum of the app reports.

**Test with a sweep you already have:** Keep `sweep-coverage.json` and the original directional files together. From PowerShell, substitute the absolute path to that run:

```powershell
.\IllumioTrafficTool_v1.6.0-rc.7_Windows.exe --combine-app-sweep "C:\Reports\app-dependencies-20251201-example"
```

Conversion writes a new folder with the files to share and makes no PCE queries. It uses the detail that was originally saved; a summary-only sweep cannot recover IP-level rows.

Versioned executables are attached for Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. Checksums are in `SHA256SUMS.txt`.
