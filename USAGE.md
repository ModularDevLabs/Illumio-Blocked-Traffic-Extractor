# User Guide: Illumio Blocked Traffic Extractor

## 1. Getting Started
1.  Launch the executable (`IllumioTrafficTool_Linux`, `.exe`, or `_MacOS`).
2.  By default, your browser will automatically open to `http://localhost:8080`.
3.  Ensure the tool remains running in the background while you use the web interface.
4.  Use the theme toggle in the UI to switch between `Dark`, `Illumio Dark`, and `Illumio Light`. The app remembers the selected theme across pages.

## 2. Local-Only Operation
The tool is deliberately limited to local desktop use until authentication and per-user state are available. It always binds to `127.0.0.1` and rejects non-loopback HTTP hosts.

Examples:

```bash
./IllumioTrafficTool_Linux -port 9090 -open-browser=false
```

```bash
ITT_PORT=9090 ITT_OPEN_BROWSER=false ./IllumioTrafficTool_Linux
```

Notes:
-   Use `-port <number>` to choose the local port.
-   Use `-open-browser=false` when you do not want the browser opened automatically.
-   Remote binding flags are intentionally unavailable. Do not expose the app through a reverse proxy or port-forward.
-   State-changing browser actions require same-origin requests and expected HTTP methods.

## 3. Managing PCE Profiles
The tool allows you to save credentials for multiple Illumio environments.
-   **To Save a Profile:** Enter your PCE URL, Org ID, API Key, and Secret. Enter a name in the "New Profile Name" field and click **Save Current Config**.
-   **To Load a Profile:** Select the desired PCE from the dropdown menu.
-   **Moving between sections:** In the same browser tab, returning to Extractor restores your selected profile and unsaved query settings, including filters, date range, output settings and analysis dimensions. This does not modify the saved profile. App Dependencies lists the same saved profiles and initially selects the Extractor's profile if available. Unsaved API keys and secrets are never stored in the tab.
-   **To Delete a Profile:** Select the profile from the dropdown and click **Delete**.
-   **Credential Storage:** Saved profiles are atomically written under the current user's OS configuration directory with owner-only permissions. Existing executable-directory profile files are migrated automatically and removed after a successful migration. Credentials are omitted from the browser profile-list response, but remain present in the protected local file so profiles can be reused.

Discovery notes:
-   **Load Policy Objects from PCE** now uses Illumio's asynchronous collection workflow so it can load full collections from larger PCEs instead of stopping at the first 500 objects.
-   Discovery now runs up to 3 collection jobs in parallel to reduce wait time on larger PCEs.
-   On large environments, discovery may still take longer because the PCE prepares full collection results before the UI autocomplete cache is populated.
-   Large-PCE discovery is allowed up to 15 minutes before timing out. If it does time out, no new discovery cache is saved.
-   The extractor reuses the most recently loaded discovery cache for the same PCE credentials so a fetch does not need to reload the full object inventory again.
-   Returning to Extractor also restores that inventory for the matching saved connection without another PCE query. Use **Load Policy Objects from PCE** to refresh it, or if the extractor has restarted or another connection's inventory has replaced it.
-   Discovery progress is shown in the main-page log window so you can see each object type load as it completes.
-   Discovery also loads the available label types. These populate the primary and secondary analysis selectors, including custom types such as `BU`.

## 4. Running an Extraction
1.  **Select/Enter Credentials:** Ensure the PCE details are correct.
    -   **Test Connection:** Uses a lightweight authenticated API check instead of loading the full label inventory, so it remains responsive on larger PCEs. It also loads the PCE traffic database metrics panel on the main page, including server flow retention days and the oldest retained server-flow day when the metrics endpoint is available.
2.  **Choose Analysis Label Types:**
    -   Select a **Primary Dimension** and a different **Secondary Dimension** after loading policy objects.
    -   The defaults are `env` and `app`. For a business-unit-led report, select `BU` as primary and, for example, `app` as secondary.
    -   These choices control dashboard matrices, heatmap modes, generated executive findings, and scorecards. They are also saved with PCE profiles.
3.  **Define Filters:**
    -   **Traffic Scope:** Choose **Blocked traffic only** (the default) or **All traffic (all policy decisions)**. All-traffic exports include policy-decision columns so allowed, potentially blocked, blocked, and unknown traffic can be distinguished.
    -   **Sources/Destinations (optional):** Enter discovered label values or IP addresses, separated by commas. A blank side matches any endpoint on that side. Leave both blank to search by traffic scope alone or with just exclusions.
    -   **Services:** Enter specific service names from the PCE (e.g., `SSH, MySQL`) or explicit protocol/port filters (e.g., `TCP:445, UDP:5355`). Leave empty to pull all services.
    -   **Exclusions (Services):** Exclude PCE service names or explicit protocol/port filters (e.g., `TCP:9300, UDP:5355`). These apply alongside source and destination exclusions and are also available in report templates.
    -   **Add Risky Services:** Click this button to append the Illumio ransomware risky-services set to the Services field. Entries marked `TCP/UDP` are added as separate filters.
    - **Exclusions:** Enter labels or IPs you wish to exclude from either the Source or Destination side.
    - **Keep available rows from persistently oversized windows (partial export):** Off by default. Enable this in the form or in a report template only if incomplete data is useful. When splitting no longer reduces the PCE's reported match count or a window cannot be split further, the tool keeps the rows the PCE actually returns for that window. A parent and its children are never both included.
    - **Days To Fetch:** Choose how many days of traffic to query. The default is 90.
    - **Chunk Interval:** Choose how the requested time window is split before querying the PCE. The default is `1 day`, with smaller options down to `5 minutes`.
    - **Start Date / End Date:** Optionally set an explicit query window using `YYYY-MM-DD`. If both dates are provided, the app fetches that exact inclusive date range and ignores `Days To Fetch`.
    - **Unknown filters:** If an include or exclusion cannot be resolved, the extraction log lists the field and value. No traffic query is submitted with missing filters.
4.  **Configure Export:**
    -   **Target Filename:** Choose a name for your CSV (e.g., `march_report.csv`).
    -   **Target Folder:** Enter the **absolute path** to the folder where the file should be saved (e.g., `C:\Users\Admin\Desktop` or `/home/user/Downloads`).
5.  **Start:** Click **Start Fetch**.

### Application dependency sweep (standalone)

Choose **App Dependencies → Start a new sweep**, select a saved PCE profile and an existing absolute output folder, then choose **Sweep length**: **1, 3, 7, 14, 30, 60 or 90 days** or **Custom dates**. The default is 30 days ending yesterday (UTC). Presets calculate the start date from the selected end date. Custom dates let you choose both dates. Both dates are included and must be complete UTC days.

For example, **7 days** ending December 7 covers December 1 through December 7, stopping at midnight UTC at the start of December 8. Check the date preview before starting. **Resume a previous sweep** keeps the original dates, even if you resume weeks later. To switch from a 30-day sweep to a 7-day sweep, start a new sweep.

The sweep discovers the profile's visible `app` labels once, then queries **all policy decisions**. An observed blocked attempt is not proof of successful connectivity; filter the dependency CSV by policy decision when interpreting it.

In **Endpoint exclusions**, choose a saved PCE profile and click **Load policy objects from PCE**. If you already loaded objects in Extractor for the same connection, its list is available here without another load. Search for an object, choose a match from the list, then click **Exclude as source**, **Exclude as destination**, or **Exclude on both sides**. Typing a search doesn’t add an exclusion. Supported objects are labels, label groups, and IP lists. An individual IP address or CIDR range can also be added without loading policy objects. You can run without exclusions. Changes here do not change the saved profile.

For example, to omit traffic **from** scanners and omit Active Directory **in either direction**, select **LG-SCANNERS** (label group) and click **Exclude as source**. Then select **A-ACTIVEDIRECTORY** (app label) and click **Exclude on both sides**. The fields always refer to the source and destination of the traffic, even during an inbound app query. An app excluded on both sides is not queried at all. An app excluded on only one side skips that direction. The selection is checked against the PCE before any traffic queries; a missing or changed object is not silently ignored.

Exclusions already saved on a profile are matched against that profile’s list. If an old name could refer to multiple objects, or no longer exists, remove it or choose the intended object before starting. Other extractor filters are not applied.

- **Max concurrent queries** sets a ceiling of **1–10** on new or resumed sweeps (default **3** in the UI). Increase in small steps only if bandwidth, memory and free disk space allow. More concurrent applications can mean more simultaneous downloads, checkpoints and large temporary files. Each worker processes one application direction and its split windows sequentially. This setting does not change query windows, row caps or CSV contents for the same PCE results. The regular extractor and scheduled jobs still share the extraction slot with the sweep.
- **PCE activity** measures only this run, not other clients using the same key. Active queries count occupied job slots from submission through cleanup. Assigned directions may also be waiting for a slot or saving results. Requests in the last 60 seconds include discovery, submissions, polls, downloads, retries and cleanup. Download rate is decoded result bytes over the last 10 seconds divided by 10, including retries. Average query time runs from submission to completed PCE status, including the PCE queue but excluding downloads. Counters reset on start or resume; the final reading stays visible after the sweep stops.
- **Rate limits** count HTTP 429 responses. The sweep halves its target (rounded down, minimum 1) once per burst, honors the PCE’s retry delay (60 seconds if missing or invalid), and lets jobs already running finish. After the delay, successful jobs raise the target one slot at a time, at most once per minute, up to your selected maximum. Time waiting for a slot does not consume a query's timeout. A capped result is a separate row-count limit: it triggers the normal window splitting, not a reduction in concurrency.
- **Source and destination for each app** (the UI default) handles up to the selected number of apps side by side: each app’s source results are saved before its destination query starts, independently of the other apps. This makes owner reports available sooner and allows earlier cleanup. **All sources first** finishes the outbound phase for every app before starting the inbound phase, so directional files may accumulate while waiting to be combined. You can navigate away and return to see active directions and finished downloads.
- Each direction starts with **up to 30 days per query**. A seven-day sweep starts with the full seven days. Longer ranges use consecutive windows with no overlap (for example, 61 days becomes 30 + 30 + 1). Only windows that exceed the PCE match limit are split further, on a five-minute UTC grid. A subdivided parent's rows are never added to its children. If a five-minute window is still capped, the tool keeps the available rows and marks it **partial**. A failed interval is **missing**, not zero. The cost depends on application density: this does not guarantee a heavily used app can be collected in full or in one query.
- **To share one file with an application owner:** In **Saved results → App reports to share**, download that app's CSV. With traffic detail enabled (the default), for example, `000001-Payments-traffic.csv` contains the normalized PCE rows from both queries, including timestamps, source/destination IPs and labels, protocol/port, policy decisions, and flow counts. A row can represent multiple connections; it is not a packet. With detail off, `000001-Payments-dependencies.csv` instead summarizes dependency relationships from both directions.
- In Excel, filter **Direction = Outbound** to see what Payments contacted or attempted to contact, or **Direction = Inbound** for the reverse. Narrow by **Peer Application**, policy decision, or destination port. Source and destination retain their original orientation. Identifiable same-app traffic is **Internal**: its rows come from the outbound query if complete, otherwise the inbound query if complete. When neither is complete, both views are retained and flagged. Check **Outbound Coverage**, **Inbound Coverage**, and **Overlap Note** before using flow counts; a missing direction is not evidence of zero traffic.
- Each app's combined file appears once its two directions finish, without waiting for other apps. If the sweep stops with usable output for only one side, look for the **_PARTIAL** file (for example `000001-Payments-traffic_PARTIAL.csv`); an unqueried or missing side does not mean zero traffic. Choose **All files** for directional summaries (available as each direction finishes), coverage files, any recovery CSVs or retained directional traffic CSVs, and the final estate report.
- **Recovery CSVs:** If an app's outbound and inbound queries both saw its internal traffic, the owner report can use one view to avoid double counting. The other view’s omitted rows go into a separate recovery CSV (for example, `000001-Payments-destination.overlap.traffic.csv`) with the original directional traffic columns. In **All files**, look for **Internal overlap recovery**. Do not add those counts to the owner or estate totals. No recovery CSV is needed if the report includes every row. To keep the full original directional files instead, enable **Also keep separate inbound and outbound traffic CSVs** before starting.
- **Working files and disk space:** In RC8, a single `.pending-…` traffic file could grow throughout a direction. RC9 saves finished query windows as compressed checkpoints in `.checkpoints-…` folders. A `.pending-…` file is still only a temporary write, not a saved checkpoint. RC9 removes a direction’s checkpoints after its final files and coverage are safely recorded. Allow room for checkpoints, uncompressed directional CSVs, and the combined app and recovery CSVs during finalization. By default, the directional traffic files are removed only after all collected rows are saved in the app report or recovery CSV and that handoff is recorded. Interrupted or one-sided apps keep their originals, as does a failed handoff. Coverage and summaries are not removed. To reduce peak storage, use **Source and destination for each app** with lower concurrency. Cleanup is limited to the current run: it never purges older run folders. Do not delete working files during a sweep or while a stop request is still saving results.
- For estate totals use **`dependencies.csv`** (or **`dependencies_PARTIAL.csv`**), not the sum of the per-app files or the directional exports. For example, Payments → Database appears in both owners' files but belongs to the source view in the estate report. Incoming traffic from a source with no discovered app can be included from the destination view. Ambiguous attribution stays visible in the individual reports and is flagged in coverage; traffic with no discovered application at either end is outside the sweep.
- **`sweep-coverage.json`** tracks which app/directions have finished. Each direction's coverage JSON lists complete, capped and missing windows and reports how many rows were available and retained in capped windows. On cancellation, wait for the save confirmation. Completed files remain usable after exit. Restarting the executable does not automatically run any PCE queries. This mode does not replace the dataset currently loaded in Analytics.

#### Skip a slow application (RC12)

- **While running:** In **App Dependencies → Run progress**, click **Skip app** next to the active label and confirm. Only that application's remaining inbound and outbound queries are skipped. The other workers continue in the same folder. The slot moves on after saving existing results, which can take time for large files.
- **After a stop:** Choose **Resume a previous sweep** and **Preview saved sweep** as described below. Expand **Skip applications this run**, search for one or more applications, check them, then resume. Apps with missing files appear first, followed by started apps. If names repeat, compare the label hrefs. Use **Resume in the same folder** to avoid copying completed applications.
- **To come back later:** Resume from the latest run containing the partial reports, leaving those applications unchecked. Verified windows are reused and missing intervals are eligible for collection. Skip choices apply only to one run.

For example, if one five-minute window was saved at the PCE cap and you skip during the next download, the saved rows stay **capped**. The unfinished download and remaining unqueried intervals are **missing**, not zero traffic. Look for the app's `_PARTIAL.csv` and directional coverage files. Skipping is not an exclusion: other apps' reports can still show this app as a peer. The extractor never automatically skips an app based on its cap count.

#### Resume when an app file is missing (RC16)

Close the previous extractor and its CSVs. Select the original profile and the exact folder containing `sweep-coverage.json`. For a sweep saved by RC9 or later, check **Resume in the same folder** before clicking **Preview saved sweep**.

The preview names missing files, even for an app previously marked complete. Restore the original files and preview again, or check each affected app under **Skip applications this run**. No app is skipped automatically. If files disappear or are restored between preview and resume, preview again.

When you skip an app with missing files, both directions are left out of `dependencies_PARTIAL.csv`. The app may still appear as a peer in another app's results. See `summary_omissions` in `sweep-coverage.json` for the affected labels and filenames. In the same folder, the app's surviving files and references are preserved so you can restore the originals and resume later. This exception does not bypass access errors or validation of the data being reused.

#### If a running sweep loses its PCE connection (RC10)

Leave the extractor running. **Waiting for PCE connection** means new query windows are on hold. The extractor automatically retries with backoff, then continues the interrupted application, direction, and time window in the **same run and output folder**. You don't need to click **Resume**. A failed download does not add partial rows to the retry; committed windows and their reports are not copied again. You can still choose **Stop sweep and keep results** if you need to shut down. Invalid credentials, rejected requests, and disk errors are not network outages.

**Cannot reach the local extractor** is a different message: the browser cannot read the local process's status. Reopen the page to check on the existing run. If the executable exited or the machine restarted, use the manual resume instructions below.

#### Find the best recovery folder after a full disk (RC11)

Stop any extractor still writing there and keep the **entire** set of run folders. Do not rank by last modification time, file size, row counts, or a final CSV's name. Do not rename pending files to CSV, mix files from different runs, or delete a checkpoint to make room.

1. Open **App Dependencies → Compare saved sweeps**. Paste the parent folder containing the `app-dependencies-…` folders (or one specific run), then click **Compare folders (read-only)**. No saved profile or PCE connection is needed. The comparison streams through the files; reading hundreds of GB can take time. **Cancel comparison** stops the inspection without changing files.
2. Look for **Coverage leader for this plan**. It covers the verified time found in the other comparable folders at the same or higher quality for each app and direction. A leader may still be incomplete. **COMPLETE QUERY COVERAGE** means all planned intervals are verified and none are capped. A five-minute window with partial rows never outranks fully covered time; a verified zero-row query counts as covered. For RC8 you must independently confirm the original PCE and organization.
3. If different folders each contain unique coverage, there is **no single leader**. Keep them all. The report names the eligible folder(s) with the most verified time as a practical single-source restart, not a merged data set. Missing windows are queried again. Ties on time coverage do not guarantee identical rows. If a folder could not be verified, don't assume another folder contains its data.
4. Free space **outside** these run folders, or use an existing folder on a different drive. Allow space for a separate copy of verified data, uncompressed CSV assembly, and remaining traffic; lowering concurrency can reduce peak working space. Use **Resume a previous sweep** as described below. If the disk filled during the initial copy before any new traffic queries ran, use its original source, not the incomplete copy.

For a fully offline command-line comparison (prints the report; no output files created):

```powershell
.\IllumioTrafficTool_v1.6.0-rc.13_Windows.exe --inspect-app-sweeps "$env:USERPROFILE\Documents\CVS\TrafficDependency"
```

Anonymous `.pending-…` files are not checkpoints. The comparison reports their disk usage at the top level, but does not read, recover, or delete them. Saved directional data and committed window checkpoints, not anonymous temporary files, determine resume coverage.

#### Resume in the same folder (RC9 and newer saved sweeps)

1. Stop the original sweep, wait for saving to finish and close its executable. Close any CSVs open in Excel. If the machine restarted, keep the whole run folder intact.
2. In **App Dependencies → Resume a previous sweep**, select the original PCE profile and the exact `app-dependencies-…` folder containing `sweep-coverage.json`. Check **Resume in the same folder** before **Preview saved sweep**.
3. Review the folder, dates, filters and optional app skips. Choose **Resume in the same folder** and confirm. For tight disk space, choose **1** concurrent query.

Completed application reports are verified by reading them, without copying them into a second run. The extractor also reuses existing committed window archives. It may take time to verify large files. The original dates, exclusions and five-minute cap handling do not change.

This mode **updates the selected run**, including its coverage and combined summary. Leave space for new traffic, compressed checkpoints and CSV assembly for active apps. A partial report may be converted back into checkpoints before its replacement is assembled. Its previous files are retired only after a recoverable handoff. After another interruption, select this same folder again. Check progress and coverage, not an old summary, until the resumed run finishes.

Do not remove `.sweep-lock`: it is an empty file and its lock is released automatically when the process exits. Older executables do not honor this lock. Never run two extractors against the same folder. If the tool reports a conflicting file, keep it and investigate before retrying. Use a separate folder instead if you need an untouched original or want to switch drives.

#### Resume into a separate folder (including RC8)

1. **If RC8 is still running:** use **Stop sweep and keep results** and wait for **Sweep stopped** and for the results to finish saving before exiting. Keep the entire `app-dependencies-…` folder together. Do not delete `.pending-…` files, rename CSVs, or move only the per-app reports. If the computer already restarted, leave the folder as you found it.
2. Open **App Dependencies**, and set **Sweep action → Resume a previous sweep**. Leave **Resume in the same folder** unchecked. Select the saved profile for the **same PCE and organization** and enter the full path to the source run containing `sweep-coverage.json`. Optionally enter a separate existing **Output location for resumed results**, for example `E:\TrafficRecovery`, then click **Preview saved sweep**. Preview does not write any files or submit traffic queries.
3. Review the original UTC dates, application count, exclusions, and number of directions that may be reusable. **RC8 did not save the PCE identity**. Confirm the selected PCE and organization only if you know this folder came from them and the original run has stopped. If the folder has no verifiable output, or its original exclusions cannot be safely reconstructed, do not combine it with another sweep.
4. Check the destination in the preview, choose concurrency and click **Resume sweep**. This option writes a **new run folder** under the selected output location (next to the source by default). The original dates and filters are restored automatically. Finished directions are verified before reuse, including saved five-minute capped windows, which remain partial. **Run progress** shows work reused from disk.

**What may need to run again:** After a graceful RC8 stop, published directional data and coverage can preserve verified windows even within a partial direction. If RC8 was killed while still writing a direction, an anonymous `.pending-…` file alone is not a checkpoint. RC9 also saves completed query windows while a direction is still running. Missing windows and any query interrupted before its results were saved must be queried again; an old PCE job is not reattached. Never assume that partial or unverifiable traffic represents a complete interval.

Use **Start a new sweep** instead if you intend to change exclusions or cover a different date range. Adding finished apps to the exclusions is **not** a way to resume: that would remove their traffic as peers of the remaining apps.

#### Combine a previously saved sweep without running any new PCE queries

If you already have an `app-dependencies-…` run folder from an earlier standalone build, keep its `sweep-coverage.json` and original directional exports together. Run the new executable with `--combine-app-sweep` and the **absolute path to that run folder**. For example, in Windows PowerShell (substitute your executable name and folder):

```powershell
.\IllumioTrafficTool_v1.6.0-rc.10_Windows.exe --combine-app-sweep "C:\Reports\app-dependencies-20251201-example"
```

The command prints the path to a **new** folder containing just the files to share; it does not overwrite the originals or need credentials. It uses finalized directional exports, or the saved combined app report when redundant directional detail was removed. If the original sweep saved traffic detail, the reports contain those traffic rows. If it saved summaries only, the reports contain dependencies; the original IP-level rows cannot be reconstructed. Offline conversion does not change the original query scope.

## 5. Monitoring & Controls
-   **Long runs:** In the regular Extractor, manual and scheduled extractions have no 24-hour wall-clock cutoff. Individual PCE requests still have timeouts. The browser can be closed or locked; keep the executable running and the host awake. Results are aggregated in memory until finalization: after a restart or power loss a regular Extractor run cannot be resumed. For independently saved results, run separate, non-overlapping date ranges and import their CSVs together. **App Dependencies** has its own window checkpoints and resume action, described above.
-   **Progress:** Original chunks and their smaller query windows are tracked separately. An incomplete chunk is not counted as fully covered. Elapsed time and, once enough chunks finish, estimated time remaining help plan longer extractions. The estimate can change as traffic density changes. Returning to the tab reconnects to running progress; retained rows are not yet a saved CSV.
-   **Log Box:** Provides a detailed, real-time feed of API interactions, download byte/row counts, retries, and errors. Downloaded JSON bytes include repeated endpoint/label metadata and are different from the final, aggregated CSV size.
-   **Discovery Progress:** When loading policy objects, the log box shows staged progress for labels, services, IP lists, and other discovery collections.
-   **Cancel Button:** Requests that in-flight queries stop and completed query windows be saved. Keep the application running until the status confirms that saving is finished.
-   **Partial Results:** If a chunk fails after retries, remaining chunks continue. When at least one query window succeeds, completed data is saved to an `_PARTIAL.csv` with an amber warning and working analytics links. A successful window with no matching rows can produce a header-only partial file. No file is created if every window failed. Partially downloaded or malformed query responses are not included.
-   **Coverage Manifest:** Every saved extraction writes a companion `.extraction.json` file distinguishing fully covered windows, capped windows where some rows were retained, and entirely missing windows. For capped windows it records reported matches, available rows, and rows actually retained. Even a run with only capped data can produce a `_PARTIAL.csv`. A partial CSV also carries an `Extraction Status` column. Its totals are incomplete; never interpret missing activity as zero or use this dataset as a complete reporting baseline.
-   **Large Queries:** Traffic downloads have no fixed total-response-size cutoff. When the PCE reports a query exceeded its result-row limit, the tool splits that window and retries smaller windows. Timeouts, available memory/disk, and PCE limits still apply; splitting can add requests and time. Control/metadata responses retain a safety bound.
-   **Output Safety:** Existing files are not overwritten, filenames cannot contain directory traversal components, and spreadsheet-formula-like cells are neutralized in exported CSVs.

## 6. Analytics Dashboard
After a successful fetch, use the link on the main page to open `/summary`.

Available analytics views:
-   Port / protocol summary
-   Monthly port / protocol breakdown
-   Primary-dimension service pivot table with multi-select source filtering
-   Primary-dimension cross-talk matrix
-   Secondary-dimension matrix
-   Heatmap-style primary and secondary matrices
-   Top talkers
-   External / unmanaged traffic summaries

Notes:
-   Major sections throughout the extractor, analytics, heatmap, executive, and automation workspaces can be collapsed or expanded independently. Each page remembers its section state in the browser.
-   The monthly breakdown groups flows in the selected traffic scope by `YYYY-MM` and then shows the protocol/port rows contributing to each month.
-   `Flows` reflects observed monthly volume. `Unique Connections` reflects connections with observed traffic in that month. `Active Connections` reflects connections whose first/last detected span includes that month, even if the observed flow volume was concentrated in a different month.
-   The primary service pivot lets you select one or more source label values and see destination-label flow totals broken out by protocol and port.
-   Heatmaps exclude the `External/Unmanaged` bucket by default so labeled relationships are easier to read.
-   Labeled unmanaged endpoints are grouped by their actual labels where possible.

## 7. Heatmap Explorer
Use `/heatmaps` for a dedicated full-data heatmap view.

This page provides:
-   primary, secondary, and combined primary + secondary heatmap modes, named for the selected PCE label types
-   pivot-style multi-select source and destination filters
-   full heatmaps built from the complete analytics dataset rather than the reduced top-N dashboard view
-   click-to-drilldown so a selected heatmap cell shows the protocol/port rows that make up that flow total
-   pivot-style multi-select protocol and port filters inside the drilldown panel

Notes:
-   `Hide Empty Rows/Cols` is enabled by default to keep large matrices readable.
-   The drilldown panel updates based on the currently selected heatmap mode and filters.

## 8. Executive Summary
Use `/executive-summary` for a presentation-ready view of the currently loaded dataset.

This page is intended for leadership or slide-friendly review and highlights:
-   headline summary cards
-   latest-month trend cards for observed flows, active connections, and month-over-month change
-   auto-generated top findings
-   risky services by flow volume in the selected scope
-   persistent service patterns across months
-   latest-month new port / protocol pairs
-   top primary-dimension cross-talk relationships
-   external / unmanaged destination spotlight
-   primary-dimension scorecards with simple risk ranking
-   native month-over-month line charts with 6-month, 12-month, and all-data ranges
-   selectable multi-service and primary-relationship trend comparisons
-   comparisons between any two covered months, including newly observed risky services, external destinations, and relationships
-   source-file coverage, missing-month, and overlapping-window warnings

It uses the same underlying analytics dataset as `/summary`, but presents it in a simpler executive format.
It also includes the shared app theme toggle so you can switch between `Dark`, `Illumio Dark`, and `Illumio Light`.
Every workspace shows the running application version in a small fixed footer at the lower left. Release binaries embed the same version that appears in their filename.

Report configuration can add a customer name, title, prepared-by value, notes, and an optional logo. These values stay with a saved dataset. The **Export Composer** lets you include or omit each executive content section from **Export PDF / Print** and **Download HTML** output without hiding it from the live dashboard; the selection is retained with the report settings. Every executive section and each of the four latest-period metric cards has its own **Export PNG** action for presentation-ready image reuse. Chart controls can still download individual SVG and PNG charts, and **Download Monthly Data CSV** exports the trend rows for further analysis.

The self-contained HTML report opens with the theme and dataset identity from its source dashboard. Theme changes redraw the charts immediately and are remembered separately for that offline report. Chart range, service, relationship, collapse, and per-section image controls continue to work without the application running. Sections omitted by the Export Composer remain excluded from that offline report.

### Analysis view choices

Within the current browser tab, navigation and Refresh retain heatmap filters and selected cells, analytics pivot selections, executive chart ranges and service selections, comparison months, export choices, unsaved report edits, and collapsed analysis sections. Each heatmap dimension keeps its own filters. Ports display as identifiers such as `9300`, without thousands separators.

Successfully importing CSVs, explicitly loading a saved dataset (even the same dataset), or completing a new extraction starts a fresh analysis view. Failed imports and saving report settings do not reset it. Theme preferences are separate. View choices last for the browser tab's session; use **Save Report Settings** to retain report metadata with a saved dataset. Downloaded executive HTML captures the current chart selections and report edits.

## 9. CSV Re-Import
The analytics page can rebuild its visuals from one or more previously exported CSVs from this tool. Multiple files are stitched into one analytics dataset, while their timestamp months remain available in the monthly trend views.

1.  Open `/summary`.
2.  Enter the primary and secondary label types represented by the CSV (for example, `BU` and `app`).
3.  Optionally enter a dataset name so the combined analysis can be reopened without re-uploading the files.
4.  Choose one or more CSVs generated by this application.
5.  Click **Import CSVs**.

You can also start this flow directly from the main extractor page:

1.  Use the **Upload Existing CSV** section.
2.  Select the primary and secondary analysis label types above the upload panel.
3.  Choose one or more CSVs generated by this application.
4.  Click **Upload CSVs**.
5.  The app will import the selected files and take you directly to `/summary`.

Notes:
-   Import expects the CSV schema generated by this tool and requires `Src <label type>` / `Dst <label type>` columns for both selected dimensions. Header matching is case-insensitive.
-   Exact duplicate rows found in different files are removed, and matching unique connections are deduplicated across files. If overlapping exports contain differing aggregate rows, their remaining flow totals stay additive because the CSV does not include per-flow event IDs that would make partial-overlap deduplication reliable. Non-overlapping export windows are still recommended.
-   Selecting the same file content twice is rejected. Up to 60 CSVs can be selected, with no fixed per-file or combined upload-size limit. Larger uploads spill from an 8 MiB file-memory budget to the system temporary folder. Available temporary disk space and memory for the resulting analytics still apply.
-   The importer shows the selected file count and total size, upload progress, and the server-analysis phase. One import runs at a time. Keep the page and application open until it finishes; invalid imports leave the previous analytics intact.
-   The coverage panel shows the date span, covered months, missing months, and overlapping source windows. Missing months appear as gaps in line charts rather than as zero traffic.
-   Named dataset collections persist locally in the current user's owner-readable application configuration. They contain derived analytics and report metadata, not PCE credentials or copies of the source CSV files.
-   This is useful if the app was restarted or the original in-memory analytics state is no longer present.
-   After import, `/summary` now forces a fresh analytics reload so the imported dataset appears immediately instead of reusing an older empty-state response.

## 10. Templates, Scheduling, and Delivery

Open `/automation` or click **Templates & Automation** on the extractor page.

### Create a template

1.  Select a saved PCE profile. A new template can copy that profile's current filters and analytics dimensions as a starting point.
2.  Enter the template name, traffic scope, filters (including service exclusions), rolling number of trailing days, chunk interval, and an absolute output folder.
3.  Use a filename pattern. The recommended default is `blocked-{template}-{date}-{time}.csv`; supported tokens are `{template}`, `{date}`, `{time}`, `{timestamp}`, and `{run_id}`.
4.  Set the number of local artifacts to retain. Retention only removes paths previously recorded as successful artifacts for this template.
5.  Select whether the run should also generate self-contained HTML and PDF executive reports, then set their optional title, customer, prepared-by, and notes fields.
6.  Save the template, then use **Queue Manual Run** to verify it. Manual delivery is disabled unless selected in the alert policy.

Templates can be duplicated or exported as JSON. Imported/exported templates contain no PCE credentials, delivery credentials, IDs, or scheduler state. A template cannot be saved without an existing PCE profile, and a profile or delivery destination cannot be deleted while a template references it.

### Configure a schedule

Available frequencies are daily, weekdays, weekly, monthly, and a standard five-field cron expression. Every schedule requires an IANA timezone such as `America/Chicago` or `UTC`.

-   **Run once after startup:** Queues one missed execution when the app was not running at the scheduled time.
-   **Skip missed run:** Advances directly to the next future occurrence.
-   **Queue another:** Preserves every due execution in the single-worker queue.
-   **Skip overlap:** Does not add another job while that template is queued or running.

Schedules run only while the application process is running. Queued jobs persist across restarts; an interrupted running job is marked failed rather than silently retried.

### Configure delivery destinations

-   **Generic Webhook:** Sends summary JSON, JSON with a base64 artifact, or multipart metadata plus an artifact file. Inline base64 is limited to 4 MiB; use multipart for larger reports. HTTPS is required unless private-network access is explicitly enabled.
-   **Slack Webhook:** Sends a formatted notification to the webhook's configured channel. Incoming webhooks do not upload files.
-   **Slack App:** Requires a bot token with `files:write` and a channel ID. The app must be a member of the destination channel. CSV delivery uses Slack's external upload URL and completion APIs.
-   **Teams Workflow:** Posts an Adaptive Card to a `When a Teams webhook request is received` URL. In base64 mode, `file_name`, `file_base64`, and `file_sha256` are added to the request so the Power Automate workflow can validate and create the CSV in SharePoint or OneDrive. Inline files are limited to 4 MiB.
-   **Email / SMTP:** Sends generated artifacts as MIME attachments. TLS can use implicit TLS on port 465 or STARTTLS on other ports such as 587. Authenticated SMTP requires TLS; TLS may be disabled only for an unauthenticated local relay.
-   **Shared Folder:** Copies generated artifacts to an absolute, existing local, mounted, or network-share directory without overwriting an existing file. Create the destination directory before testing or saving it; file operations are confined to that directory.
-   **SFTP:** Uploads generated artifacts using a password or absolute private-key path. The server's public host key is mandatory and pinned; insecure host-key bypass is not supported.

When HTML or PDF generation is enabled, each successful delivery destination receives the CSV and each selected executive artifact. Run history provides a separate download link for every retained format.

Incomplete extractions appear as **partial**, with the retained CSV, a coverage-manifest download, and the failure reason. They do not generate executive artifacts, trigger successful-report delivery, or become comparison baselines; configured failure notifications still apply. Retention covers successful runs, partial runs, and failed runs that retained an artifact. If executive artifact generation fails after a complete CSV was written, that CSV remains available.

Use **Test Saved Destination** before associating a destination with a template. Webhook URLs, tokens, header values, SMTP passwords, and SFTP passwords are stored only in the owner-readable local automation store and are not returned to the browser.

Exported template files omit destination associations. Imported templates keep their query and schedule settings but start with scheduling disabled, so you can select local profiles and destinations and review them before activation.

### Configure alert conditions

Delivery can occur after every successful run, only when the report changes, or when thresholds match. Conditions include:

-   Minimum flow count in the template's selected traffic scope
-   Absolute run-to-run flow percentage change
-   Newly observed primary-dimension relationships
-   Newly observed protocol/port pairs
-   External/unmanaged traffic
-   Extraction failures

The first successful run has no baseline and is eligible for delivery. Run history records why delivery was skipped or the result for every attempted destination.

### Headless and start-at-login operation

Run one template and exit:

```bash
./IllumioTrafficTool_Linux --run-template "Weekly Report"
```

Run the scheduler without the local web server:

```bash
./IllumioTrafficTool_Linux --scheduler-only --open-browser=false
```

Only one application process can use the current user's stores. For normal start-at-login use, the installers run the full application with browser opening disabled, leaving both scheduling and `http://localhost:8080` available:

```bash
./scripts/install_scheduler_linux.sh /absolute/path/IllumioTrafficTool_Linux
./scripts/install_scheduler_macos.sh /absolute/path/IllumioTrafficTool_MacOS_AppleSilicon
```

On Windows, run PowerShell as the intended desktop user:

```powershell
.\scripts\install_scheduler_windows.ps1 -BinaryPath C:\Tools\IllumioTrafficTool_Windows.exe
```

Pass `--uninstall` to the Linux/macOS scripts or `-Uninstall` to the Windows script to remove the startup integration.

## 11. Validation and Smoke Testing
Two test layers are available:

-   `go test ./...`
    - Runs unit tests, including service-filter parsing.
-   `./smoke_test.sh`
    - Runs the unit tests plus a live Illumio API smoke test using `pce_profiles.json`.

Optional environment variables:
-   `PCE_PROFILE_PATH`
    - Override the profile file path for the live smoke test. When omitted, the OS configuration-directory profile store is used.
-   `PCE_PROFILE_NAME`
    - Select a specific profile from the JSON file.
-   `GO_BIN`
    - Override the Go binary path used by `smoke_test.sh`.

The live smoke test validates:
-   PCE authentication
-   discovery calls
-   Explorer acceptance of direct service filters like `TCP:445` and `UDP:5355`

## 12. Troubleshooting
-   **HTTP 401/403:** Your API Key or Secret is incorrect, or the user does not have permission to run traffic queries.
-   **HTTP 404:** The PCE URL or Org ID is incorrect.
-   **Connection Refused:** Ensure your machine has network access to the PCE URL provided.
-   **Remote Users Cannot Reach the App:** This is intentional. The current release is local-only and has no remote hosting mode.
-   **0 Flows Found:** Verify your label names. Labels must match the exact case and spelling used in the PCE.
-   **Partial extraction saved:** Review the log and `.extraction.json` manifest for missing windows. Retry those windows with smaller chunks or narrower filters. Retained data is usable, but incomplete; importing overlapping retries may still add differing aggregate rows, so check coverage warnings.
-   **PCE response exceeded 256 MiB limit:** New builds stream traffic downloads without that cutoff. If this error remains, confirm the running executable's footer version and check which endpoint failed: the bound still protects control/metadata responses, not traffic downloads.
-   **Heatmap looks too large:** Use the source and destination filters or leave `Hide Empty Rows/Cols` enabled.
-   **Live smoke test cannot connect:** Ensure the local machine has network access to the PCE and that the selected saved profile is still valid.
-   **A second copy will not start:** The application intentionally permits one process per local user. Stop the existing UI or scheduler process before using `--run-template` or `--scheduler-only` separately.
-   **Scheduled run was not delivered:** Review `/automation` run history. It records threshold skips and per-destination delivery failures without exposing secrets.
-   **Webhook rejected as private:** Use HTTPS for public services. Enable private-network access only for an intentional internal webhook target.
-   **Slack notification arrived without a CSV:** Slack incoming webhooks are notification-only. Configure the Slack App destination for file upload.
-   **Teams card arrived without a CSV:** Configure base64 mode and add Power Automate actions that decode `file_base64` and create `file_name` in SharePoint or OneDrive.
