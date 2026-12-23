package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// The explicitly selected source is pinned for the entire import. Inputs are
// never edited, moved, linked, advertised directly, or selected by filename glob.
type sweepResumeInput struct {
	savedSweep
	root         *os.Root
	Apps         []illumio.Label
	Keys         []string
	Detail       bool
	DetailKnown  bool
	Candidates   int // finalized directional datasets; exact coverage checked before reuse
	ManifestHash string
	missing      map[string]sweepMissingApp // recomputed for each preview and resume, keyed by label href
	reports      []sweepAppReportRecord     // indexed identically to Apps in the old manifest
	shape        *sweepArtifacts
	copyTarget   *sweepResumeCopyTap // only set in a private copy while validating one output
}

type sweepResumeCopyTap struct {
	name   string
	writer io.Writer
	opened bool
}

func (r *sweepResumeInput) Close() error { return r.root.Close() }

func decodeResumeFile(root *os.Root, name string, value any, digest io.Writer) error {
	f, err := openSweepInput(root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	var input io.Reader = f
	if digest != nil {
		input = io.TeeReader(input, digest)
	}
	d := json.NewDecoder(input)
	if err := d.Decode(value); err != nil {
		return fmt.Errorf("invalid %s: %w", name, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("unexpected trailing content in %s", name)
	}
	return verifyResumeInput(root, name, before)
}

func verifyResumeInput(root *os.Root, name string, before os.FileInfo) error {
	now, err := root.Lstat(name)
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(now, before) || now.Size() != before.Size() || !now.ModTime().Equal(before.ModTime()) {
		return fmt.Errorf("%s changed while reading; stop the previous extractor and keep its run folder unchanged", name)
	}
	return nil
}

func openSweepResume(dir string) (*sweepResumeInput, error) {
	root, err := openExistingRoot(dir)
	if err != nil {
		return nil, err
	}
	return openSweepResumeRoot(root)
}

// Takes ownership of an already pinned run directory, including on error.
func openSweepResumeRoot(root *os.Root) (*sweepResumeInput, error) {
	r := &sweepResumeInput{root: root, shape: &sweepArtifacts{byName: map[string]int{}}}
	ok := false
	defer func() {
		if !ok {
			root.Close()
		}
	}()
	hash := sha256.New()
	if err := decodeResumeFile(root, sweepCoverageName, &r.savedSweep, hash); err != nil {
		return nil, err
	}
	r.ManifestHash = hex.EncodeToString(hash.Sum(nil))
	r.Start, r.End = r.Start.UTC(), r.End.UTC()
	if r.Start.Year() < 2 || !r.End.After(r.Start) || !r.Start.Equal(r.Start.Truncate(24*time.Hour)) || !r.End.Equal(r.End.Truncate(24*time.Hour)) {
		return nil, errors.New("expected a nonempty range of complete UTC days in sweep-coverage.json")
	}
	// Legacy runs without a saved PCE identity could only span 30 days.
	if r.Resume == nil && !r.End.Equal(r.Start.AddDate(0, 0, 30)) {
		return nil, errors.New("expected the original 30 complete UTC days in the legacy sweep-coverage.json")
	}
	if err := r.normalizeFailedSweepHandoffs(); err != nil {
		return nil, err
	}
	if err := r.configureSavedInventory(r.shape, true); err != nil {
		return nil, err
	}
	r.Apps, r.reports, r.Detail = r.shape.apps, r.shape.appReports, r.shape.detail
	reportCount := 0
	for i, app := range r.Apps {
		report := r.reports[i]
		if report.CSV == "" {
			if report.LabelHref != "" {
				return nil, fmt.Errorf("missing saved application report name for %s", app.Value)
			}
			continue
		}
		reportCount++
		src, dst := r.Directions[2*i], r.Directions[2*i+1]
		coverage := "complete"
		stem := sweepAppStem(i, app.Value)
		if r.Detail {
			stem += "-traffic"
		} else {
			stem += "-dependencies"
		}
		if src.Status != "complete" || dst.Status != "complete" {
			coverage = "partial"
			stem += "_PARTIAL"
		}
		// A one-sided salvage report for a formerly unstarted direction is not
		// reused if a later checkpoint says that side still needs work.
		if report.CSV != stem+".csv" || report.Application != app.Value || report.Coverage != coverage || report.SourceStatus != src.Status || report.DestinationStatus != dst.Status {
			return nil, fmt.Errorf("unexpected saved application report for %s", app.Value)
		}
	}
	if reportCount != len(r.AppReports) {
		return nil, errors.New("run manifest contains a report for an unknown application")
	}
	for _, rec := range r.Directions {
		if rec.CSV == "" {
			continue
		}
		r.Candidates++
		r.DetailKnown = true
		if !r.Detail || len(r.Keys) != 0 {
			continue
		}
		file := rec.Detail
		if file == "" {
			file = rec.DetailInAppReport
		}
		h, e := readSweepCSVHeader(root, file)
		if errors.Is(e, os.ErrNotExist) {
			// A missing first detail/owner file must not block preview. Try
			// another direction or use the original RC9+ schema binding below.
			continue
		}
		if e != nil {
			return nil, e
		}
		if file == rec.DetailInAppReport {
			if len(h) < len(sweepAppColumns) || !slices.Equal(h[:len(sweepAppColumns)], sweepAppColumns) {
				return nil, fmt.Errorf("unexpected app columns in %s", file)
			}
			h = h[len(sweepAppColumns):]
		}
		fixed := r.shape.detailHeader()
		if len(h) < len(fixed) || !slices.Equal(h[:len(fixed)], fixed) || (len(h)-len(fixed))%2 != 0 {
			return nil, fmt.Errorf("unsupported detail columns in %s", file)
		}
		for j := len(fixed); j < len(h); j += 2 {
			key, ok := strings.CutPrefix(h[j], "Src ")
			if !ok || key == "" || h[j+1] != "Dst "+key || (len(r.Keys) > 0 && key <= r.Keys[len(r.Keys)-1]) {
				return nil, fmt.Errorf("invalid label columns in %s", file)
			}
			r.Keys = append(r.Keys, key)
		}
		if !slices.Contains(r.Keys, "app") {
			return nil, fmt.Errorf("missing application columns in %s", file)
		}
		r.shape.keys = r.Keys
	}
	if binding := r.Resume; binding != nil {
		if r.DetailKnown && r.Detail != binding.Detail {
			return nil, errors.New("saved traffic detail setting disagrees with resume metadata")
		}
		if !slices.IsSorted(binding.Keys) || !slices.Contains(binding.Keys, "app") {
			return nil, errors.New("invalid saved label dimensions in resume metadata")
		}
		for i, key := range binding.Keys {
			if key == "" || strings.ToLower(strings.TrimSpace(key)) != key || (i > 0 && key == binding.Keys[i-1]) {
				return nil, errors.New("invalid or duplicate saved label dimension in resume metadata")
			}
		}
		if len(r.Keys) != 0 && !slices.Equal(r.Keys, binding.Keys) {
			return nil, errors.New("saved traffic columns disagree with resume metadata")
		}
		r.Keys = slices.Clone(binding.Keys)
		r.Detail, r.DetailKnown = binding.Detail, true
		r.shape.keys, r.shape.detail = r.Keys, r.Detail
	}
	if r.Detail && len(r.Keys) == 0 {
		return nil, errors.New("no saved traffic header or label schema is available; restore the original detail files before resuming")
	}
	ok = true
	return r, nil
}

type sweepResumeCoverage struct {
	sweepDirectionRecord
	RequestedStart time.Time          `json:"requested_start"`
	RequestedEnd   time.Time          `json:"requested_end_exclusive"`
	Complete       []ExtractionWindow `json:"complete_windows"`
	Capped         []ExtractionWindow `json:"capped_windows"`
	Missing        []ExtractionWindow `json:"missing_windows"`
	Interruption   string             `json:"interruption,omitempty"`
	DetailNote     string             `json:"detail_location_note,omitempty"`
}

func (r *sweepResumeInput) coverage(ctx context.Context, slot int) (*sweepResumeCoverage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if slot < 0 || slot >= len(r.Directions) {
		return nil, errors.New("invalid saved direction")
	}
	rec := r.Directions[slot]
	if rec.CSV == "" {
		return nil, nil
	}
	var c sweepResumeCoverage
	if err := decodeResumeFile(r.root, rec.Coverage, &c, nil); err != nil {
		return nil, err
	}
	originalDetail := rec.Detail
	if r.Detail && rec.DetailInAppReport != "" {
		originalDetail = strings.TrimSuffix(rec.CSV, ".csv") + ".traffic.csv"
	}
	if c.Application != rec.Application || c.LabelHref != rec.LabelHref || c.Direction != rec.Direction || c.Status != rec.Status ||
		c.Rows != rec.Rows || c.Ambiguous != rec.Ambiguous || c.ExcludedByFilter != rec.ExcludedByFilter || c.CSV != rec.CSV || c.Coverage != rec.Coverage || c.Detail != originalDetail ||
		!c.RequestedStart.Equal(r.Start) || !c.RequestedEnd.Equal(r.End) {
		return nil, fmt.Errorf("direction metadata does not match %s", rec.Coverage)
	}
	windows := make([]ExtractionWindow, 0, len(c.Complete)+len(c.Capped)+len(c.Missing))
	var retained int64
	for i, group := range [][]ExtractionWindow{c.Complete, c.Capped, c.Missing} {
		for _, w := range group {
			if !w.Start.Equal(w.Start.Truncate(sweepMinWindow)) || !w.EndExclusive.Equal(w.EndExclusive.Truncate(sweepMinWindow)) || !w.EndExclusive.After(w.Start) {
				return nil, fmt.Errorf("invalid query interval in %s", rec.Coverage)
			}
			switch i {
			case 0:
				if w.Reason != "" || w.RetainedRows != 0 {
					return nil, fmt.Errorf("invalid complete interval in %s", rec.Coverage)
				}
			case 1:
				if w.Reason == "" || w.RetainedRows <= 0 || w.EndExclusive.Sub(w.Start) != sweepMinWindow || int64(w.RetainedRows) > rec.Rows-retained {
					return nil, fmt.Errorf("invalid capped interval in %s", rec.Coverage)
				}
				retained += int64(w.RetainedRows)
			case 2:
				if w.Reason == "" || w.RetainedRows != 0 {
					return nil, fmt.Errorf("invalid missing interval in %s", rec.Coverage)
				}
			}
			windows = append(windows, w)
		}
	}
	sortExtractionWindows(windows)
	cursor := r.Start
	for _, w := range windows {
		if !w.Start.Equal(cursor) || w.EndExclusive.After(r.End) {
			return nil, fmt.Errorf("overlapping or unaccounted query intervals in %s", rec.Coverage)
		}
		cursor = w.EndExclusive
	}
	if !cursor.Equal(r.End) || (rec.Status == "complete") != (len(c.Capped) == 0 && len(c.Missing) == 0 && c.Interruption == "") ||
		(rec.ExcludedByFilter && (len(c.Capped) != 0 || rec.Rows != 0)) {
		return nil, fmt.Errorf("coverage and direction status do not agree in %s", rec.Coverage)
	}
	return &c, nil
}

// Read one logical CSV record at a time, including quoted multiline cells.
// Never copy formula-like cells that did not come through the safe CSV writer.
func (r *sweepResumeInput) visitCSV(ctx context.Context, name string, header []string, fn func([]string) error) error {
	f, err := openSweepInput(r.root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var input io.Reader = f
	if tap := r.copyTarget; tap != nil && tap.name == name {
		if tap.opened {
			return fmt.Errorf("duplicate read during validated copy of %s", name)
		}
		tap.opened = true
		input = io.TeeReader(input, tap.writer)
	}
	cr := csv.NewReader(bufio.NewReaderSize(input, 128*1024))
	cr.ReuseRecord = true
	actual, err := cr.Read()
	if err != nil || !slices.Equal(actual, header) {
		return fmt.Errorf("unexpected or unreadable CSV header in %s", name)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, s := range row {
			if s != safeCSVCell(s) {
				return fmt.Errorf("unsafe or edited cell in %s", name)
			}
		}
		if fn != nil {
			if err := fn(row); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return verifyResumeInput(r.root, name, info)
}

func (r *sweepResumeInput) readDirectionSummary(ctx context.Context, slot int, consume func([]string) error) error {
	rec := r.Directions[slot]
	var n, ambiguous int64
	err := r.visitCSV(ctx, rec.CSV, sweepEdgeHeader, func(row []string) error {
		if row[0] != safeCSVCell(rec.Application) || row[1] != safeCSVCell(rec.LabelHref) || row[2] != rec.Direction || row[15] != rec.Status {
			return errors.New("application, direction, or coverage mismatch")
		}
		rows, err := strconv.ParseInt(row[11], 10, 64)
		if err != nil || rows < 1 || rows > rec.Rows-n {
			return errors.New("invalid PCE result row count")
		}
		flows, err := strconv.ParseInt(row[12], 10, 64)
		if err != nil || flows < 0 {
			return errors.New("invalid flow total")
		}
		n += rows
		switch row[16] {
		case "uncertain":
			ambiguous += rows
		case "owned", "other direction owns":
		default:
			return errors.New("invalid combined ownership")
		}
		if consume != nil {
			return consume(row)
		}
		return nil
	})
	if err == nil && (n != rec.Rows || ambiguous != rec.Ambiguous) {
		return fmt.Errorf("row total does not match manifest for %s", rec.CSV)
	}
	return err
}

type sweepResumeWindowAudit struct {
	accepted        map[[2]int64]int64 // -1 complete, otherwise capped and expected rows
	capped          map[[2]int64]int64
	expected, total int64
}

func windowAudit(c *sweepResumeCoverage) *sweepResumeWindowAudit {
	a := &sweepResumeWindowAudit{expected: c.Rows, accepted: map[[2]int64]int64{}, capped: map[[2]int64]int64{}}
	for _, w := range c.Complete {
		a.accepted[[2]int64{w.Start.Unix(), w.EndExclusive.Unix()}] = -1
	}
	for _, w := range c.Capped {
		a.accepted[[2]int64{w.Start.Unix(), w.EndExclusive.Unix()}] = int64(w.RetainedRows)
	}
	return a
}

func (a *sweepResumeWindowAudit) add(row []string) error {
	s, e1 := time.Parse(time.RFC3339, row[16])
	e, e2 := time.Parse(time.RFC3339, row[17])
	k := [2]int64{s.Unix(), e.Unix()}
	count, ok := a.accepted[k]
	if e1 != nil || e2 != nil || s.Nanosecond() != 0 || e.Nanosecond() != 0 || !ok || row[10] != trafficScopeAll || (count == -1 && row[18] != "complete") || (count != -1 && row[18] != "partial") {
		return errors.New("traffic row does not match a retained query window")
	}
	if count != -1 {
		a.capped[k]++
		if a.capped[k] > count {
			return errors.New("capped window contains too many rows")
		}
	}
	a.total++
	if a.total > a.expected {
		return errors.New("too many traffic rows")
	}
	return nil
}
func (a *sweepResumeWindowAudit) finish() error {
	if a.total != a.expected {
		return errors.New("traffic row count does not match manifest")
	}
	for k, n := range a.accepted {
		if n != -1 && a.capped[k] != n {
			return errors.New("capped traffic row count does not match coverage")
		}
	}
	return nil
}

// Validate provenance of the combined owner CSV. Absent IncludedRows is legal
// only when both originals still exist and may be used to regenerate the owner.
func (r *sweepResumeInput) readOwner(ctx context.Context, index int, consume func(int, []string) error) error {
	rep := r.reports[index]
	if rep.CSV == "" || rep.IncludedRows == nil {
		return errors.New("missing indexed application traffic report")
	}
	header := append(slices.Clone(sweepAppColumns), r.shape.detailHeader()...)
	var n [2]int64
	err := r.visitCSV(ctx, rep.CSV, header, func(row []string) error {
		side := 0
		switch row[3] {
		case "Source":
		case "Destination":
			side = 1
		default:
			return errors.New("invalid observation side")
		}
		n[side]++
		if row[0] != safeCSVCell(rep.Application) || row[4] != rep.Coverage || row[6] != rep.SourceStatus || row[7] != rep.DestinationStatus || n[side] > rep.IncludedRows[side] {
			return errors.New("application, coverage or row count mismatch")
		}
		return consume(side, row)
	})
	if err == nil && n != *rep.IncludedRows {
		return fmt.Errorf("%s: saved report has missing rows", rep.CSV)
	}
	return err
}

func (r *sweepResumeInput) readRecovery(ctx context.Context, slot int, consume func([]string) error) error {
	rec := r.Directions[slot]
	if rec.Recovery == "" {
		return nil
	}
	app := r.Apps[slot/2]
	unique := r.shape.byName[app.Value] == 1
	matches := [2]func(string) (sweepAppMatch, error){sweepDetailMatcher(app, unique), sweepDetailMatcher(app, unique)}
	var n int64
	err := r.visitCSV(ctx, rec.Recovery, r.shape.detailHeader(), func(row []string) error {
		n++
		if n > rec.RecoveryRows {
			return errors.New("too many recovered rows")
		}
		for i := range matches {
			m, e := matches[i](row[14+i])
			if e != nil || m != sweepThisApp {
				return errors.New("invalid internal overlap observation")
			}
		}
		return consume(row)
	})
	if err == nil && n != rec.RecoveryRows {
		return fmt.Errorf("%s: missing overlap observations", rec.Recovery)
	}
	return err
}

func (r *sweepResumeInput) readDirectionDetail(ctx context.Context, slot int, consume func([]string) error) error {
	rec := r.Directions[slot]
	c, err := r.coverage(ctx, slot)
	if err != nil {
		return err
	}
	if c == nil || !r.Detail {
		return errors.New("no finalized traffic detail")
	}
	audit := windowAudit(c)
	add := func(row []string) error {
		if err := audit.add(row); err != nil {
			return err
		}
		if consume != nil {
			return consume(row)
		}
		return nil
	}
	if rec.Detail != "" {
		err = r.visitCSV(ctx, rec.Detail, r.shape.detailHeader(), add)
	} else {
		err = r.readOwner(ctx, slot/2, func(side int, row []string) error {
			if side != slot%2 {
				return nil
			}
			return add(row[len(sweepAppColumns):])
		})
		if err == nil {
			err = r.readRecovery(ctx, slot, add)
		}
	}
	if err != nil {
		return err
	}
	return audit.finish()
}

// Publish validated copies of CSVs through the same atomic writer as new
// query output. Tee the original bytes during validation; do not re-encode large
// files, alter quoted newlines, or share writable inodes with the source.
func (r *sweepResumeInput) copyVerifiedCSV(a *sweepArtifacts, name string, verify func(*sweepResumeInput) error) error {
	out, err := a.newOutput()
	if err != nil {
		return err
	}
	defer out.discard()
	reader := *r
	reader.copyTarget = &sweepResumeCopyTap{name: name, writer: out.f}
	if err = verify(&reader); err != nil {
		return err
	}
	if !reader.copyTarget.opened {
		return fmt.Errorf("source not validated for %s", name)
	}
	return out.publish(name, false)
}

// Copy the already compacted pair in one streaming pass over the owner file,
// avoiding construction of enormous duplicate raw files just to regenerate it.
// Other pairs can seed their directions independently; they need no traffic
// queries for finalized windows even when an owner was never published.
func (r *sweepResumeInput) importFinishedApp(ctx context.Context, a *sweepArtifacts, index int) (bool, error) {
	if index < 0 || index >= len(r.Apps) || index >= len(a.apps) || r.Apps[index] != a.apps[index] || !r.Start.Equal(a.start) || !r.End.Equal(a.end) {
		return false, errors.New("resume destination does not match original scope")
	}
	offset := 2 * index
	recs := [2]sweepDirectionRecord{r.Directions[offset], r.Directions[offset+1]}
	if recs[0].CSV == "" || recs[1].CSV == "" {
		return false, nil
	}
	coverage := [2]*sweepResumeCoverage{}
	for i := range recs {
		c, err := r.coverage(ctx, offset+i)
		if err != nil {
			return false, err
		}
		if len(c.Missing) != 0 || c.Interruption != "" {
			return false, nil
		}
		coverage[i] = c
	}
	if r.Detail != a.detail || (a.detail && !slices.Equal(a.keys, r.Keys)) {
		return false, errors.New("original detail settings or CSV label columns differ")
	}
	rep := r.reports[index]
	cleaned := recs[0].DetailInAppReport != "" || recs[1].DetailInAppReport != ""
	if cleaned && (!a.cleanupDetail || rep.CSV == "") {
		return false, nil
	} // reconstruct originals via per-direction path
	var audits [2]*sweepResumeWindowAudit
	for i := range recs {
		audits[i] = windowAudit(coverage[i])
	}
	for side, rec := range recs {
		if err := r.copyVerifiedCSV(a, rec.CSV, func(input *sweepResumeInput) error { return input.readDirectionSummary(ctx, offset+side, nil) }); err != nil {
			return false, err
		}
		if err := a.writeJSON(rec.Coverage, coverage[side], false); err != nil {
			return false, err
		}
		if rec.Detail != "" {
			if err := r.copyVerifiedCSV(a, rec.Detail, func(input *sweepResumeInput) error { return input.readDirectionDetail(ctx, offset+side, nil) }); err != nil {
				return false, err
			}
		}
		if rec.Recovery != "" {
			if err := r.copyVerifiedCSV(a, rec.Recovery, func(input *sweepResumeInput) error {
				return input.readRecovery(ctx, offset+side, func(row []string) error {
					if rec.DetailInAppReport != "" {
						return audits[side].add(row)
					}
					return nil
				})
			}); err != nil {
				return false, err
			}
		}
	}
	if cleaned {
		if err := r.copyVerifiedCSV(a, rep.CSV, func(input *sweepResumeInput) error {
			if err := input.readOwner(ctx, index, func(side int, row []string) error {
				if recs[side].DetailInAppReport != "" {
					return audits[side].add(row[len(sweepAppColumns):])
				}
				return nil
			}); err != nil {
				return err
			}
			for i := range audits {
				if recs[i].DetailInAppReport != "" {
					if err := audits[i].finish(); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return false, err
		}
	}
	a.manifestMu.Lock()
	a.records[offset], a.records[offset+1] = recs[0], recs[1]
	if cleaned {
		a.appReports[index] = rep
	}
	err := a.writeRunManifest("in progress", "", true)
	a.manifestMu.Unlock()
	if err != nil {
		return false, err
	}
	if !cleaned {
		// Do not copy the old handoff blindly: an old version may not have
		// recorded suppressed row counts. Rebuild it from the verified local copies.
		if _, err := a.finishAppReport(index, true); err != nil {
			return false, err
		}
	}
	return true, nil
}
