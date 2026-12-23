package main

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

const sweepCoverageName = "sweep-coverage.json"
const sweepOwnershipNote = "Directional views overlap; do not add them. Combined dependencies use the discovered source application's outbound view, or a discovered destination's inbound view when there is no discovered source application in the returned labels. Ambiguous ownership is excluded from the combined file, not from the directional views. Missing or capped source results are not replaced by overlapping destination results. Traffic with no queried application at either end is outside scope."

type sweepFileSet struct {
	CSV      string `json:"csv,omitempty"`
	Coverage string `json:"coverage,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

type sweepDirectionRecord struct {
	// The app CSV plus any recovery CSV contains every stored observation.
	DetailInAppReport string `json:"detail_in_app_report,omitempty"`
	Recovery          string `json:"overlap_recovery_csv,omitempty"`
	RecoveryRows      int64  `json:"overlap_recovery_rows,omitempty"`
	ExcludedByFilter  bool   `json:"excluded_by_filter,omitempty"`
	Application       string `json:"application"`
	LabelHref         string `json:"label_href"`
	Direction         string `json:"direction"`
	Status            string `json:"status"`
	Rows              int64  `json:"retained_pce_rows"`
	Ambiguous         int64  `json:"ownership_uncertain_rows,omitempty"`
	sweepFileSet
}

type sweepRunScope struct {
	Source             string                `json:"exclude_src"`
	Destination        string                `json:"exclude_dst"`
	SourceObjects      []sweepEndpointObject `json:"exclude_src_objects,omitempty"`
	DestinationObjects []sweepEndpointObject `json:"exclude_dst_objects,omitempty"`
	OmittedApps        []string              `json:"apps_excluded_on_both_sides,omitempty"`
}

type sweepAppReportRecord struct {
	Application       string    `json:"application"`
	LabelHref         string    `json:"label_href"`
	CSV               string    `json:"csv"`
	Coverage          string    `json:"coverage"`
	SourceStatus      string    `json:"source_status"`
	DestinationStatus string    `json:"destination_status"`
	CleanupWarning    string    `json:"cleanup_warning,omitempty"`
	IncludedRows      *[2]int64 `json:"included_direction_rows,omitempty"`
}

type sweepArtifacts struct {
	inPlace           bool
	unlock            func()
	previousSummary   string
	omissions         map[string]sweepMissingApp // only this run's explicitly skipped, unverified apps
	summaryInfo       map[string]os.FileInfo
	resume            *sweepResumeBinding
	checkpointWindows bool // live RC9 sweeps; offline conversion never produces checkpoints
	scope             *sweepRunScope
	Dir               string
	root              *os.Root
	apps              []illumio.Label
	byName            map[string]int
	keys              []string
	start, end        time.Time
	detail            bool
	cleanupDetail     bool                   // immutable after workers start; never set in offline conversion
	publishedDetail   map[string]os.FileInfo // run-owned file identities, under pendingMu
	// Each worker owns its direction's unpublished rows and files. Only the
	// progress records and the replacement of the shared manifest serialize.
	manifestMu sync.Mutex
	records    []sweepDirectionRecord
	appReports []sweepAppReportRecord // indexed by the discovered label, not its display name
	pendingMu  sync.Mutex
	pending    map[*sweepOutput]bool
	// Optional file-sync implementation (nil uses os.File.Sync). Scoped to
	// this run so ENOSPC at a particular publication boundary is testable.
	syncOutput func(*os.File, string) error
}

// Every user-selected output directory gets a new private child for each run.
// No label text or URL from the PCE can select a filesystem path.
func newSweepArtifacts(parentDir string, apps []illumio.Label, start, end time.Time, includeDetail bool, extraLabelKeys ...string) (*sweepArtifacts, error) {
	parent, err := openExistingRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return newSweepArtifactsIn(parent, apps, start, end, includeDetail, extraLabelKeys...)
}

// Use the already reviewed and pinned directory. In particular, don't open a
// resume destination by pathname again after contacting a potentially slow PCE.
func newSweepArtifactsIn(parent *os.Root, apps []illumio.Label, start, end time.Time, includeDetail bool, extraLabelKeys ...string) (*sweepArtifacts, error) {
	if len(apps) == 0 || !end.After(start) {
		return nil, fmt.Errorf("sweep requires applications and a nonempty date range")
	}
	name := "app-dependencies-" + time.Now().UTC().Format("20060102T150405Z") + "-" + rand.Text()[:10]
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	a := &sweepArtifacts{Dir: filepath.Join(parent.Name(), name), root: dir, apps: slices.Clone(apps), start: start.UTC(), end: end.UTC(), detail: includeDetail, byName: map[string]int{}, pending: map[*sweepOutput]bool{}}
	seen := map[string]bool{}
	for _, key := range append([]string{"role", "app", "env", "loc"}, extraLabelKeys...) {
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "" && !seen[key] {
			a.keys = append(a.keys, key)
			seen[key] = true
		}
	}
	sort.Strings(a.keys)
	a.appReports = make([]sweepAppReportRecord, len(apps))
	for _, app := range apps {
		a.byName[app.Value]++
		for _, d := range []string{"source", "destination"} {
			a.records = append(a.records, sweepDirectionRecord{Application: app.Value, LabelHref: app.Href, Direction: d, Status: "not started"})
		}
	}
	if err := a.writeRunManifest("in progress", "", false); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

func (a *sweepArtifacts) Close() {
	// The coordinator joins all workers before closing the run. discard
	// unregisters each file from pending as it closes it.
	for p := range a.pending {
		p.discard()
	}
	_ = a.root.Close()
	if a.unlock != nil {
		a.unlock()
	}
}

type sweepOutput struct {
	a    *sweepArtifacts
	name string
	f    *os.File
}

func (a *sweepArtifacts) newOutput() (*sweepOutput, error) {
	name := ".pending-" + rand.Text()
	f, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	p := &sweepOutput{a: a, name: name, f: f}
	a.pendingMu.Lock()
	a.pending[p] = true
	a.pendingMu.Unlock()
	return p, nil
}

func (p *sweepOutput) unregister() bool {
	p.a.pendingMu.Lock()
	defer p.a.pendingMu.Unlock()
	_, ok := p.a.pending[p]
	delete(p.a.pending, p)
	return ok
}

func (p *sweepOutput) discard() {
	if p.f != nil {
		_ = p.f.Close()
		p.f = nil
	}
	if p.unregister() {
		_ = p.a.root.Remove(p.name)
	}
}

// Publish only fully flushed, closed artifacts. A crash before the manifest
// handoff can leave an unindexed file in an in-place destination.
func (p *sweepOutput) publish(final string, replace bool) error {
	if !replace {
		if _, err := p.a.root.Lstat(final); err == nil && !p.a.inPlace {
			return os.ErrExist
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var syncErr error
	if p.a.syncOutput == nil {
		syncErr = p.f.Sync()
	} else {
		syncErr = p.a.syncOutput(p.f, final)
	}
	if syncErr != nil {
		return syncErr
	}
	var info os.FileInfo
	if p.a.cleanupDetail && !replace && (strings.HasSuffix(final, ".traffic.csv") || strings.HasSuffix(final, "-traffic.csv") || strings.HasSuffix(final, "-traffic_PARTIAL.csv")) {
		info, _ = p.f.Stat() // optional cleanup metadata; failure must preserve originals
	}
	if err := p.f.Close(); err != nil {
		return err
	}
	p.f = nil
	if p.a.inPlace && isSweepSummary(final) {
		if err := p.a.verifySummaryTarget(final); err != nil {
			return err
		}
	} else if p.a.inPlace && !replace {
		if err := p.checkInterruptedOutput(final); err != nil {
			return err
		}
	}
	if err := p.a.root.Rename(p.name, final); err != nil {
		return err
	}
	p.unregister()
	if info != nil {
		// Some filesystems only finalize the modification time on close.
		// The post-rename stat must still identify the original open file.
		current, err := p.a.root.Lstat(final)
		if err != nil {
			return nil // already published; cannot confirm ownership for cleanup
		}
		if !current.Mode().IsRegular() || !os.SameFile(current, info) {
			return fmt.Errorf("artifact changed while publishing %s", final)
		}
		p.a.pendingMu.Lock()
		if p.a.publishedDetail == nil {
			p.a.publishedDetail = make(map[string]os.FileInfo)
		}
		p.a.publishedDetail[final] = current
		p.a.pendingMu.Unlock()
	}
	return nil
}
func (a *sweepArtifacts) writeJSON(name string, v any, replace bool) error {
	p, err := a.newOutput()
	if err != nil {
		return err
	}
	defer p.discard()
	enc := json.NewEncoder(p.f)
	enc.SetIndent("", "  ")
	if err = enc.Encode(v); err != nil {
		return err
	}
	return p.publish(name, replace)
}
func (a *sweepArtifacts) writeRunManifest(status, combined string, replace bool) error {
	if a.inPlace && status == "in progress" && combined == "" {
		combined = a.previousSummary
	}
	version := 1
	for _, r := range a.records {
		if r.DetailInAppReport != "" || r.Recovery != "" {
			// Older converters must not mistake cleaned traffic for a summary-only sweep.
			version = 2
			break
		}
	}
	var reports []sweepAppReportRecord
	for _, report := range a.appReports {
		if report.CSV != "" {
			reports = append(reports, report)
		}
	}
	return a.writeJSON(sweepCoverageName, struct {
		Version    int                        `json:"version"`
		Start      time.Time                  `json:"start"`
		End        time.Time                  `json:"end_exclusive"`
		Status     string                     `json:"status"`
		Canonical  string                     `json:"combined_csv,omitempty"`
		Ownership  string                     `json:"ownership"`
		Directions []sweepDirectionRecord     `json:"directions"`
		AppReports []sweepAppReportRecord     `json:"app_reports,omitempty"`
		Scope      *sweepRunScope             `json:"query_scope,omitempty"`
		Resume     *sweepResumeBinding        `json:"resume,omitempty"`
		Omissions  map[string]sweepMissingApp `json:"summary_omissions,omitempty"`
	}{version, a.start, a.end, status, combined, sweepOwnershipNote, a.records, reports, a.scope, a.resume, a.omissions}, replace)
}

// Called for an app immediately after its destination scan (the plan always
// finishes its source first), or during salvage after all workers have joined.
// Do not hold the manifest lock while copying potentially very large CSVs.
func (a *sweepArtifacts) finishAppReport(i int, normalFinish bool) (sweepAppReportRecord, error) {
	a.manifestMu.Lock()
	existing := a.appReports[i]
	src, dst := a.records[2*i], a.records[2*i+1]
	a.manifestMu.Unlock()
	if existing.CSV != "" || (src.CSV == "" && dst.CSV == "") {
		return sweepAppReportRecord{}, nil
	}
	audit := sweepOverlapAudit{capture: a.cleanupDetail && a.detail && normalFinish && src.Detail != "" && dst.Detail != ""}
	defer audit.discard()
	name, err := a.mergeAppReport(a.root, i, src, dst, &audit)
	if err != nil {
		return sweepAppReportRecord{}, fmt.Errorf("creating shareable CSV for %s: %w", src.Application, err)
	}
	coverage := "complete"
	if src.Status != "complete" || dst.Status != "complete" {
		coverage = "partial"
	}
	record := sweepAppReportRecord{Application: src.Application, LabelHref: src.LabelHref, CSV: name, Coverage: coverage, SourceStatus: src.Status, DestinationStatus: dst.Status}
	a.manifestMu.Lock()
	defer a.manifestMu.Unlock()
	a.appReports[i] = record
	if !audit.capture {
		return record, a.writeRunManifest("in progress", "", true)
	}
	var warnings []string
	inputs := [2]sweepDirectionRecord{src, dst}
	var syncFiles = []string{name}
	for side, rec := range inputs {
		axis := [2]string{sweepSource, sweepDestination}[side]
		stem := sweepAppStem(i, a.apps[i].Value) + "-" + axis
		if rec.Status == "partial" {
			stem += "_PARTIAL"
		}
		if (rec.Status != "complete" && rec.Status != "partial") || rec.LabelHref != a.apps[i].Href || rec.Direction != axis || rec.Detail != stem+".traffic.csv" || !a.ownsDetail(rec.Detail) || !a.ownsDetail(name) {
			warnings = append(warnings, "Could not verify the current run's files; skipped cleanup for "+axis+".")
			continue
		}
		if count := audit.suppressed[side]; count != 0 {
			recovery := stem + ".overlap.traffic.csv"
			if err := audit.sinks[side].finish(recovery, count); err != nil {
				if isSweepDiskFull(err) {
					// Both full directional files still exist. Never publish a
					// compacted handoff or continue querying on a full disk.
					a.records[2*i], a.records[2*i+1] = src, dst
					a.appReports[i] = existing
					return sweepAppReportRecord{}, err
				}
				warnings = append(warnings, "Directional traffic retained: could not save "+recovery+": "+err.Error())
				continue
			}
			// Even if a later unlink fails, keep the published recovery indexed.
			inputs[side].Recovery, inputs[side].RecoveryRows = recovery, count
			a.records[2*i+side] = inputs[side]
			if !a.ownsDetail(recovery) {
				warnings = append(warnings, "Directional traffic retained: could not verify "+recovery+".")
				continue
			}
			syncFiles = append(syncFiles, recovery)
		}
		a.records[2*i+side].DetailInAppReport = name
		a.records[2*i+side].Detail = ""
	}
	record.CleanupWarning = strings.Join(warnings, " ")
	record.IncludedRows = &[2]int64{src.Rows - audit.suppressed[0], dst.Rows - audit.suppressed[1]}
	a.appReports[i] = record
	// Commit the recovery location before unlinking anything. A crash in
	// between can leave an extra copy, never an index pointing at a missing one.
	if err := a.writeRunManifest("in progress", "", true); err != nil {
		a.records[2*i], a.records[2*i+1] = inputs[0], inputs[1]
		return record, err
	}
	if a.records[2*i].DetailInAppReport == "" && a.records[2*i+1].DetailInAppReport == "" {
		return record, nil
	}
	if err := a.syncHandoff(syncFiles); err != nil {
		a.records[2*i], a.records[2*i+1] = inputs[0], inputs[1]
		warnings = append(warnings, "Directional traffic retained: could not flush the published artifacts: "+err.Error())
		record.CleanupWarning = strings.Join(warnings, " ")
		a.appReports[i] = record
		rewriteErr := a.writeRunManifest("in progress", "", true)
		if isSweepDiskFull(err) {
			return record, errors.Join(err, rewriteErr)
		}
		return record, rewriteErr
	}
	rewrite := false
	for side, rec := range inputs {
		slot := 2*i + side
		if a.records[slot].DetailInAppReport == "" {
			continue
		}
		if !a.ownsDetail(name) || !a.ownsDetail(rec.Detail) || (rec.Recovery != "" && !a.ownsDetail(rec.Recovery)) || a.root.Remove(rec.Detail) != nil {
			warnings = append(warnings, "Unable to remove "+rec.Detail+"; no further cleanup attempted for this file.")
			a.records[slot] = rec
			rewrite = true
		}
	}
	if rewrite {
		record.CleanupWarning = strings.Join(warnings, " ")
		a.appReports[i] = record
		return record, a.writeRunManifest("in progress", "", true)
	}
	return record, nil
}

// Commit the published names as well as their already-synced contents before
// removing originals. Windows does not allow FlushFileBuffers on directories;
// flush both files through their final names on that platform.
func (a *sweepArtifacts) syncHandoff(traffic []string) error {
	names, flags := []string{"."}, os.O_RDONLY
	if runtime.GOOS == "windows" {
		names, flags = append(slices.Clone(traffic), sweepCoverageName), os.O_RDWR
	}
	for _, n := range names {
		f, err := a.root.OpenFile(n, flags, 0)
		if err != nil {
			return err
		}
		syncErr := f.Sync()
		if err := errors.Join(syncErr, f.Close()); err != nil {
			return err
		}
	}
	return nil
}

// Only consider known files published by this process inside this run. A
// replaced file, link, modified original, or unrelated neighbor is not ours.
func (a *sweepArtifacts) ownsDetail(name string) bool {
	a.pendingMu.Lock()
	info := a.publishedDetail[name]
	a.pendingMu.Unlock()
	now, err := a.root.Lstat(name)
	return info != nil && err == nil && now.Mode().IsRegular() && now.Size() == info.Size() && now.ModTime().Equal(info.ModTime()) && os.SameFile(now, info)
}

func (a *sweepArtifacts) retainedDetails(i int) []sweepDirectionRecord {
	a.manifestMu.Lock()
	defer a.manifestMu.Unlock()
	var out []sweepDirectionRecord
	for _, rec := range a.records[2*i : 2*i+2] {
		if rec.Detail != "" && (!a.cleanupDetail || a.ownsDetail(rec.Detail)) {
			full := rec
			full.Recovery, full.RecoveryRows = "", 0
			out = append(out, full)
		}
		if rec.Recovery != "" && a.ownsDetail(rec.Recovery) {
			rec.Detail = rec.Recovery
			out = append(out, rec)
		}
	}
	return out
}

type sweepEndpoint struct{ Name, Class string }
type sweepEdge struct {
	Src, Dst                 sweepEndpoint
	Proto, Port              int
	Policy, Draft, Ownership string
}
type sweepCounts struct {
	Rows, Flows int64
	First, Last time.Time
}

type sweepDirectionWriter struct {
	checkpoints      *sweepWindowStore
	a                *sweepArtifacts
	slot             int
	record           *sweepDirectionRecord
	base             string
	edges            map[sweepEdge]sweepCounts
	complete, capped []ExtractionWindow
	raw              *sweepOutput
	csv              *csv.Writer
	err              error
}

func (a *sweepArtifacts) beginDirection(index int, direction string) *sweepDirectionWriter {
	w := &sweepDirectionWriter{a: a, edges: map[sweepEdge]sweepCounts{}}
	if index < 0 || index >= len(a.apps) || (direction != "source" && direction != "destination") {
		w.err = fmt.Errorf("invalid sweep direction")
		return w
	}
	offset := 2 * index
	if direction == "destination" {
		offset++
	}
	a.manifestMu.Lock()
	defer a.manifestMu.Unlock()
	rec := a.records[offset]
	if rec.Status != "not started" {
		w.err = fmt.Errorf("sweep direction already started")
		return w
	}
	rec.Status = "in progress"
	a.records[offset] = rec
	w.slot = offset
	w.record = &rec // private until finish; other writers may be serializing a manifest
	w.base = sweepAppStem(index, rec.Application) + "-" + direction
	return w
}

func sweepAppStem(index int, name string) string {
	var slug strings.Builder
	for _, c := range name {
		if slug.Len() >= 36 {
			break
		}
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
			slug.WriteRune(c)
		default:
			slug.WriteByte('_')
		}
	}
	return fmt.Sprintf("%06d-%s", index+1, slug.String())
}

func endpointForSweep(labels []illumio.FlowLabel, managed bool) (sweepEndpoint, []string) {
	values := []string{}
	for _, l := range labels {
		if strings.EqualFold(l.Key, "app") && l.Value != "" && !slices.Contains(values, l.Value) {
			values = append(values, l.Value)
		}
	}
	sort.Strings(values)
	switch len(values) {
	case 0:
		if managed {
			return sweepEndpoint{"", "No application label"}, values
		}
		return sweepEndpoint{"", "External/unmanaged"}, values
	case 1:
		return sweepEndpoint{values[0], "Application label"}, values
	default:
		encoded, _ := json.Marshal(values)
		return sweepEndpoint{string(encoded), "Multiple application labels"}, values
	}
}
func (w *sweepDirectionWriter) edge(f illumio.TrafficFlow) sweepEdge {
	s, sv := endpointForSweep(f.SrcLabels, endpointHasClassification(f, true))
	d, dv := endpointForSweep(f.DstLabels, endpointHasClassification(f, false))
	ownership := "other direction owns"
	// Choose from the returned labels, NOT guesses from the current query.
	// Consequently the same row cannot be owned by both projections.
	if len(sv) > 1 || (len(sv) == 1 && w.a.byName[sv[0]] > 1) {
		ownership = "uncertain"
	} else if len(sv) == 1 && w.a.byName[sv[0]] == 1 {
		if w.record.Direction == "source" {
			if sv[0] == w.record.Application {
				ownership = "owned"
			} else {
				ownership = "uncertain"
			}
		}
	} else if len(dv) == 1 && w.a.byName[dv[0]] == 1 {
		if w.record.Direction == "destination" {
			if dv[0] == w.record.Application {
				ownership = "owned"
			} else {
				ownership = "uncertain"
			}
		}
	} else {
		ownership = "uncertain"
	}
	// A missing or contradictory label on the scoped endpoint is useful in
	// the view (the PCE matched the query), but cannot establish combined
	// ownership. Surface this discrepancy instead of claiming a full estate.
	if w.record.Direction == "source" && (len(sv) != 1 || sv[0] != w.record.Application) ||
		w.record.Direction == "destination" && (len(dv) != 1 || dv[0] != w.record.Application) {
		ownership = "uncertain"
	}
	if len(sv) == 0 && w.record.Direction == "source" {
		s = sweepEndpoint{w.record.Application, "Query label (not returned)"}
	}
	if len(dv) == 0 && w.record.Direction == "destination" {
		d = sweepEndpoint{w.record.Application, "Query label (not returned)"}
	}
	return sweepEdge{s, d, f.Proto, f.DstPort, f.PolicyDecision, f.DraftDecision, ownership}
}

func sweepTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
func sweepCells(fields []string) []string {
	for i := range fields {
		fields[i] = safeCSVCell(fields[i])
	}
	return fields
}
func (w *sweepDirectionWriter) startDetail() error {
	if !w.a.detail || w.raw != nil {
		return nil
	}
	p, err := w.a.newOutput()
	if err != nil {
		return err
	}
	w.raw = p
	w.csv = csv.NewWriter(p.f)
	return w.csv.Write(w.a.detailHeader())
}

func (a *sweepArtifacts) detailHeader() []string {
	header := []string{"First Detected", "Last Detected", "Source IP", "Destination IP", "FQDN", "Port", "Protocol", "Process Name", "Policy Decision", "Draft Policy Decision", "Traffic Scope", "Flows", "Source Workload Href", "Destination Workload Href", "Source Labels JSON", "Destination Labels JSON", "Window Start UTC", "Window End Exclusive UTC", "Extraction Status"}
	for _, k := range a.keys {
		header = append(header, "Src "+k, "Dst "+k)
	}
	return header
}
func (w *sweepDirectionWriter) detailRow(win ExtractionWindow, f illumio.TrafficFlow) error {
	src, err := json.Marshal(f.SrcLabels)
	if err != nil {
		return err
	}
	dst, err := json.Marshal(f.DstLabels)
	if err != nil {
		return err
	}
	quality := "complete"
	if win.RetainedRows > 0 {
		quality = "partial"
	}
	fields := []string{sweepTime(f.FirstDetected), sweepTime(f.LastDetected), f.SrcIP, f.DstIP, f.DstFQDN, strconv.Itoa(f.DstPort), strconv.Itoa(f.Proto), f.ProcessName, f.PolicyDecision, f.DraftDecision, trafficScopeAll, strconv.Itoa(f.NumConnections), f.SrcWorkloadHref, f.DstWorkloadHref, string(src), string(dst), sweepTime(win.Start), sweepTime(win.EndExclusive), quality}
	for _, key := range w.a.keys {
		fields = append(fields, uniqueJoinedLabelValues(f.SrcLabels, key), uniqueJoinedLabelValues(f.DstLabels, key))
	}
	return w.csv.Write(sweepCells(fields))
}
func (w *sweepDirectionWriter) commit(win ExtractionWindow, rows []illumio.TrafficFlow) error {
	if w.err != nil {
		return w.err
	}
	if w.a.checkpointWindows {
		w.err = w.commitCheckpoint(win, rows)
		return w.err
	}
	if err := w.startDetail(); err != nil {
		w.err = err
		return err
	}
	if win.RetainedRows > 0 {
		w.capped = append(w.capped, win)
	} else {
		w.complete = append(w.complete, win)
	}
	for _, f := range rows {
		if w.csv != nil {
			if err := w.detailRow(win, f); err != nil {
				w.err = err
				return err
			}
		}
		key := w.edge(f)
		v := w.edges[key]
		v.Rows++
		v.Flows += int64(f.NumConnections)
		if v.First.IsZero() || !f.FirstDetected.IsZero() && f.FirstDetected.Before(v.First) {
			v.First = f.FirstDetected
		}
		if f.LastDetected.After(v.Last) {
			v.Last = f.LastDetected
		}
		w.edges[key] = v
		w.record.Rows++
		if key.Ownership == "uncertain" {
			w.record.Ambiguous++
		}
	}
	if w.csv != nil {
		w.csv.Flush()
		w.err = w.csv.Error()
	}
	return w.err
}

var sweepEdgeHeader = []string{"Queried Application", "Queried Label Href", "Query Direction", "Source Application", "Source Classification", "Destination Application", "Destination Classification", "Protocol Number", "Destination Port", "Policy Decision", "Draft Policy Decision", "PCE Result Rows", "Flows", "First Detected UTC", "Last Detected UTC", "Direction Coverage", "Combined Ownership"}

func (w *sweepDirectionWriter) edgeRow(e sweepEdge, v sweepCounts, status string) []string {
	return sweepCells([]string{w.record.Application, w.record.LabelHref, w.record.Direction, e.Src.Name, e.Src.Class, e.Dst.Name, e.Dst.Class, strconv.Itoa(e.Proto), strconv.Itoa(e.Port), e.Policy, e.Draft, strconv.FormatInt(v.Rows, 10), strconv.FormatInt(v.Flows, 10), sweepTime(v.First), sweepTime(v.Last), status, e.Ownership})
}

// A write failure is not a missing PCE interval: discard the unfinished
// detail file and never advertise it as a valid partial traffic report.
func (w *sweepDirectionWriter) abort() {
	w.closeCheckpoints(false)
	if w.raw != nil {
		w.raw.discard()
	}
	// After the directional file set is complete, only publication of the
	// shared manifest may have failed. Preserve this valid record in memory:
	// another worker may yet publish it. The prior durable manifest can
	// recover the direction from its retained window archives in either case.
	if w.record != nil && w.record.CSV == "" {
		w.record.Status = "artifact error"
		w.a.manifestMu.Lock()
		w.a.records[w.slot] = *w.record
		w.a.manifestMu.Unlock()
	}
}

func (w *sweepDirectionWriter) finish(missing []ExtractionWindow, interruption error) (files sweepFileSet, err error) {
	if w.record == nil {
		return files, w.err
	}
	defer func() {
		if err != nil {
			w.abort()
		}
	}()
	if w.raw != nil {
		defer w.raw.discard()
	}
	if w.err != nil {
		return files, w.err
	}
	status := "complete"
	warning := ""
	if interruption != nil {
		warning = interruption.Error()
	}
	cursor := w.a.start
	sortExtractionWindows(w.complete)
	sortExtractionWindows(w.capped)
	sortExtractionWindows(missing)
	for _, win := range w.complete {
		if !win.Start.Equal(cursor) || !win.EndExclusive.After(cursor) {
			break
		}
		cursor = win.EndExclusive
	}
	if len(missing) > 0 || len(w.capped) > 0 || warning != "" || !cursor.Equal(w.a.end) {
		status = "partial"
	}
	stem := w.base
	if status == "partial" {
		stem += "_PARTIAL"
	}
	out, err := w.a.newOutput()
	if err != nil {
		return files, err
	}
	defer out.discard()
	writer := csv.NewWriter(out.f)
	if err = writer.Write(sweepEdgeHeader); err != nil {
		return files, err
	}
	records := make([][]string, 0, len(w.edges))
	for k, v := range w.edges {
		records = append(records, w.edgeRow(k, v, status))
	}
	sort.Slice(records, func(i, j int) bool { return slices.Compare(records[i], records[j]) < 0 })
	if err = writer.WriteAll(records); err != nil {
		return files, err
	}
	files.CSV = stem + ".csv"
	if err = out.publish(files.CSV, false); err != nil {
		return files, err
	}
	if w.a.detail {
		if err = w.startDetail(); err != nil {
			return files, err
		}
		defer w.raw.discard()
		w.csv.Flush()
		if err = w.csv.Error(); err != nil {
			return files, err
		}
		if err = w.materializeCheckpointDetails(); err != nil {
			return files, err
		}
		files.Detail = stem + ".traffic.csv"
		if err = w.raw.publish(files.Detail, false); err != nil {
			return files, err
		}
	}
	files.Coverage = stem + ".coverage.json"
	rec := *w.record
	rec.Status = status
	rec.sweepFileSet = files
	detailNote := ""
	if w.a.cleanupDetail && files.Detail != "" {
		detailNote = "The detail filename is the initial directional export. See sweep-coverage.json for its current location after the application report is published."
	}
	err = w.a.writeJSON(files.Coverage, struct {
		sweepDirectionRecord
		RequestedStart time.Time          `json:"requested_start"`
		RequestedEnd   time.Time          `json:"requested_end_exclusive"`
		Complete       []ExtractionWindow `json:"complete_windows"`
		Capped         []ExtractionWindow `json:"capped_windows"`
		Missing        []ExtractionWindow `json:"missing_windows"`
		Interruption   string             `json:"interruption,omitempty"`
		DetailNote     string             `json:"detail_location_note,omitempty"`
	}{rec, w.a.start, w.a.end, w.complete, w.capped, missing, warning, detailNote}, false)
	if err != nil {
		return files, err
	}
	// Publish the manifest last, after every artifact it names is durable.
	// A concurrent finisher must not replace it with an older snapshot.
	w.a.manifestMu.Lock()
	defer w.a.manifestMu.Unlock()
	*w.record = rec
	w.a.records[w.slot] = rec
	if err = w.a.writeRunManifest("in progress", "", true); err != nil {
		return files, err
	}
	// Do not discard the last durable representation of a committed window
	// if the process dies before the final CSV/coverage names are persisted.
	if w.checkpoints != nil {
		names := []string{files.CSV, files.Coverage}
		if files.Detail != "" {
			names = append(names, files.Detail)
		}
		if w.a.syncHandoff(names) == nil {
			w.closeCheckpoints(true)
		} else {
			w.closeCheckpoints(false)
		}
	}
	return files, nil
}

// Compose from finished direction files one row at a time. No estate-wide
// flow map is held, and the inbound and outbound observations are never summed.
func (a *sweepArtifacts) finishRun() (string, error) {
	status, name := a.summaryTarget()
	p, err := a.newOutput()
	if err != nil {
		return "", err
	}
	defer p.discard()
	if err := a.writeSweepSummary(p.f, status); err != nil {
		return "", err
	}
	if err := p.publish(name, a.inPlace && a.summaryInfo[name] != nil); err != nil {
		return "", err
	}
	if err := a.writeRunManifest(status, name, true); err != nil {
		return "", err
	}
	if a.inPlace {
		if err := a.retireOldSummary(name); err != nil {
			return "", err
		}
	}
	return name, nil
}

func (a *sweepArtifacts) writeSweepSummary(out io.Writer, status string) error {
	w := csv.NewWriter(out)
	if err := w.Write(append(slices.Clone(sweepEdgeHeader), "Sweep Coverage")); err != nil {
		return err
	}
	for _, rec := range a.records {
		if _, omitted := a.omissions[rec.LabelHref]; omitted || rec.CSV == "" {
			continue
		}
		err := func() error {
			f, err := openSweepInput(a.root, rec.CSV)
			if err != nil {
				return err
			}
			defer f.Close()
			r := csv.NewReader(f)
			header, err := r.Read()
			if err != nil {
				return err
			}
			if !slices.Equal(header, sweepEdgeHeader) {
				return fmt.Errorf("invalid sweep dependency header for %s", rec.CSV)
			}
			for {
				row, err := r.Read()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				if row[len(row)-1] == "owned" {
					if err := w.Write(append(row, status)); err != nil {
						return err
					}
				}
			}
		}()
		if err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
