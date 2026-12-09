# v1.6.0-rc.6 — Saved profiles and extractor navigation

This standalone testing release fixes two issues in RC5. It does not replace stable v1.5.0 or change the combined Monitoring Dashboard.

- **App Dependencies** now lists your saved PCE profiles. On opening the page, it selects the profile you were using in Extractor if available. You do not need to recreate your profiles.
- **Extractor** remembers your selected profile and unsaved query settings within the same browser tab, including filters, date range, output settings, and analysis dimensions. Navigating does not save over the profile or store unsaved API keys or secrets in the browser.
- Returning to Extractor restores policy objects for the matching saved connection from the running tool’s memory, without another PCE query. After a restart or if another connection has replaced that inventory, use **Load Policy Objects from PCE** again.

**To verify:** Select a saved profile in Extractor, load policy objects, and edit a filter. Open App Dependencies and check the profile list, then return to Extractor. Your filter and policy-object suggestions should still be there.

Download the executable for Windows x64, Linux x64, Intel macOS, or Apple Silicon macOS. Checksums are in `SHA256SUMS.txt`.
