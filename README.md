# Illumio Blocked Traffic Extractor

A local desktop-style Go application for extracting blocked traffic or all traffic from an Illumio PCE, exporting it as CSV, and reviewing the results through detailed, heatmap, and executive analytics views. Blocked-only remains the default. Service exclusions accept PCE service names or explicit protocol/port filters and are available in both interactive queries and report templates.

Analytics dimensions are configurable from the PCE's discovered label types. The traditional `env` and `app` views remain the defaults, while custom keys such as `BU`, `region`, or `division` can be selected as the primary or secondary dimension and are carried through profiles, dashboards, heatmaps, executive summaries, and CSV re-import. Multiple CSV exports can be imported into named, reusable datasets with coverage-gap and overlap detection, combined analysis, month-over-month charts, multi-service and relationship selectors, and period comparisons.

The local Automation workspace at `/automation` adds reusable report templates, persistent scheduled runs, run-to-run change detection, CSV/HTML/PDF artifact retention, and delivery through generic webhooks, Slack, Teams Workflows, email, shared folders, or host-key-pinned SFTP. The executive view can compose HTML and print/PDF reports from selected sections, export any executive section as a presentation-ready PNG, export an interactive self-contained HTML report, download chart SVG/PNG files, and export monthly trend data as CSV. Major sections can be collapsed throughout every workspace, with their state remembered per page.

The [v1.6.0-rc.13 testing prerelease](https://github.com/ModularDevLabs/Illumio-Blocked-Traffic-Extractor/releases/tag/v1.6.0-rc.13) adds [Resume in the same folder](USAGE.md#resume-in-the-same-folder-rc9-and-newer-saved-sweeps) for App Dependencies sweeps saved by RC9 or newer. It verifies completed apps without copying their reports. Leave this option unchecked to preserve the original folder and resume into a separate copy. You can still [skip a slow application](USAGE.md#skip-a-slow-application-rc12), compare saved folders offline or resume onto another drive. Stable v1.5.0 is unchanged.

Heatmap filters and drilldowns, analytics pivot selections, executive chart settings and report drafts, and collapsed analysis sections are retained within the current browser tab while navigating or refreshing. Importing CSVs, explicitly loading a saved dataset, or completing a new extraction resets the analysis view; saving report settings or a failed import does not. These temporary view choices are separate from saved dataset metadata and theme preferences.

The [application dependency sweep](USAGE.md#application-dependency-sweep-standalone) searches all policy decisions by application label for **1, 3, 7, 14, 30, 60 or 90 days** or a custom UTC date range. The defaults are 30 days and 3 concurrent queries (adjustable from 1–10). Resuming uses the original dates. The live PCE activity panel shows request volume, HTTP 429s, download speed, and average query time. The sweep automatically lowers concurrency on throttling and gradually restores it after successful queries. Select labels, label groups, or IP lists from the PCE’s policy inventory to exclude them as sources, destinations, or both; literal IPs and CIDRs also work. Each application owner gets one CSV covering inbound and outbound traffic, filterable by direction and peer application. The UI defaults to detailed traffic rows; turn detail off for dependency summaries. When an app is finished, its owner report and any recovery CSV preserve the traffic rows so the original directional files can be removed, unless you choose to keep them. Directional summaries and coverage remain available. For estate totals use the final `dependencies.csv`, not a sum of per-app files. The regular extraction mode is unchanged.

## Security model

The application is intentionally local-only. It binds exclusively to `127.0.0.1`, validates loopback HTTP hosts and same-origin state-changing requests, and does not provide remote hosting or multi-user authentication. Do not place it behind a reverse proxy or expose it through a port-forward.

Saved PCE profiles are stored in the current user's OS configuration directory with owner-only permissions. API keys and secrets are not returned by the profile-list API, but the profile file itself contains the credentials needed for unattended local use. Protect the local user account and its configuration directory accordingly.

## Run from source

Requirements:

- Go 1.26 or newer; the module pins the patched Go 1.26.8 toolchain for builds
- Network access from the local machine to the Illumio PCE

```bash
go run .
```

The application opens `http://localhost:8080` by default. You can change only the local port and browser behavior:

```bash
go run . -port 9090 -open-browser=false
```

Equivalent environment variables are `ITT_PORT` and `ITT_OPEN_BROWSER`.

Run a saved template without starting the browser:

```bash
./IllumioTrafficTool_Linux --run-template "Weekly Report"
```

Run only the persistent scheduler:

```bash
./IllumioTrafficTool_Linux --scheduler-only --open-browser=false
```

Only one process may use a user's profile and automation stores at a time. The provided startup installers normally run the full local application with browser opening disabled, so both the scheduler and UI remain available from one process.

See [USAGE.md](USAGE.md) for the complete operator guide and [DESIGN.md](DESIGN.md) for implementation details.

## Validation

```bash
go test ./...
go test -race ./...
go vet ./...
node --test scripts/tests/*.test.cjs
govulncheck ./...
```

The optional live PCE smoke test is documented in [USAGE.md](USAGE.md#11-validation-and-smoke-testing).

## Build assets and releases

Tailwind CSS is committed as a local asset so the UI works without CDN access. Regenerate it after changing frontend utility classes:

```bash
./scripts/build_css.sh
```

Build all supported release binaries with:

```bash
./scripts/build_release.sh
```

The build script derives a version from Git tags and writes it into both the application footer and executable filenames. Release automation can set an exact version explicitly:

```bash
ITT_VERSION=v1.5.0 ./scripts/build_release.sh
```

Versioned outputs use names such as `IllumioTrafficTool_v1.5.0_Linux` and `IllumioTrafficTool_v1.5.0_Windows.exe`. Compatibility copies with the original unversioned names are generated locally for existing shortcuts and scripts.

Generated binaries, credentials, CSV exports, and logs are excluded by `.gitignore`.

## Data integrity behavior

- Every extraction chunk is retried with bounded attempts.
- Traffic-result downloads are streamed without a fixed total-response-size cutoff. Logs show downloaded bytes and decoded rows; this size is not the final CSV size. Control/metadata responses still have a safety bound, and query deadlines remain in effect.
- Queries that the PCE reports as exceeding its result-row limit are automatically split into smaller time windows. This cannot override server-side limits; an unrecoverable window is reported as missing.
- If a chunk ultimately fails, other chunks continue. Completed windows are saved to a clearly marked `_PARTIAL.csv` if any windows succeeded, including on cancellation or the overall deadline. If none succeeded, no CSV is created.
- Each extraction CSV has a companion `.extraction.json` coverage manifest with completed and missing windows. Partial analytics carry an incomplete-coverage warning: missing activity is unknown, not zero. Partial scheduled runs are retained for download but excluded from successful-report delivery and comparison baselines.
- Existing output files are never overwritten.
- CSV cells that spreadsheet applications could interpret as formulas are neutralized.
- PCE `first_detected` and `last_detected` values are retained independently.
- Multi-file imports remove exact duplicate rows found in different files and deduplicate matching unique connections. Differing aggregate rows from partially overlapping windows remain additive because exported CSVs do not carry per-flow event IDs.
- CSV imports have no fixed per-file or combined upload-size cap. An 8 MiB file-memory budget spills larger uploads to the system temporary folder, and raw CSV rows are parsed incrementally. Available temporary disk space and memory for derived analytics still apply; up to 60 CSVs can be selected per batch. Both import screens show upload progress and the analysis phase, and only one CSV import runs at a time.

## License

See [LICENSE](LICENSE).
