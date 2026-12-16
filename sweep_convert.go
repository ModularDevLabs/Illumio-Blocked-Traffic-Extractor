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
	"slices"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Only plain files directly in the selected run directory are inputs.
// Lstat before opening rejects pipes and links (including links inside
// the run folder); os.Root confines the operation even if paths move.
func openSweepInput(root *os.Root, name string) (*os.File, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return nil, errors.New("invalid sweep input filename")
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(opened, info) {
		f.Close()
		return nil, fmt.Errorf("%s changed while opening", name)
	}
	return f, nil
}

type savedSweep struct {
	Canonical  string                 `json:"combined_csv,omitempty"`
	Version    int                    `json:"version"`
	Start      time.Time              `json:"start"`
	End        time.Time              `json:"end_exclusive"`
	Status     string                 `json:"status"`
	Directions []sweepDirectionRecord `json:"directions"`
	AppReports []sweepAppReportRecord `json:"app_reports"`
	Scope      *sweepRunScope         `json:"query_scope"`
	Resume     *sweepResumeBinding    `json:"resume"`
}

// Rebuild the table of discovered labels, including labels whose directions
// never started. Name-based identity must use the full original inventory.
func (m *savedSweep) configure(a *sweepArtifacts) error {
	return m.configureSavedInventory(a, false)
}

func (m *savedSweep) configureSavedInventory(a *sweepArtifacts, allowUnfinished bool) error {
	if (m.Version != 1 && m.Version != 2) || m.Start.IsZero() || !m.End.After(m.Start) ||
		(m.Status != "in progress" && m.Status != "partial" && m.Status != "complete") ||
		len(m.Directions) == 0 || len(m.Directions)%2 != 0 {
		return errors.New("invalid or unsupported sweep manifest")
	}
	seen := map[string]bool{}
	owners := make(map[string]sweepAppReportRecord, len(m.AppReports))
	for _, report := range m.AppReports {
		if _, duplicate := owners[report.LabelHref]; duplicate {
			return errors.New("duplicate application report in manifest")
		}
		owners[report.LabelHref] = report
	}
	published := 0
	for i, rec := range m.Directions {
		index := i / 2
		axis := [2]string{sweepSource, sweepDestination}[i%2]
		if rec.Direction != axis || rec.Rows < 0 || rec.Ambiguous < 0 || rec.Ambiguous > rec.Rows ||
			strings.TrimSpace(rec.Application) == "" || strings.TrimSpace(rec.LabelHref) == "" {
			return fmt.Errorf("invalid direction at manifest entry %d", i+1)
		}
		if i%2 == 0 {
			if seen[rec.LabelHref] {
				return fmt.Errorf("duplicate label at manifest entry %d", i+1)
			}
			seen[rec.LabelHref] = true
			a.byName[rec.Application]++
			a.apps = append(a.apps, illumio.Label{Key: "app", Value: rec.Application, Href: rec.LabelHref})
			a.appReports = append(a.appReports, owners[rec.LabelHref])
		} else if rec.Application != a.apps[index].Value || rec.LabelHref != a.apps[index].Href {
			return fmt.Errorf("unpaired directions at manifest entry %d", i+1)
		}

		stem := sweepAppStem(index, rec.Application) + "-" + axis
		switch rec.Status {
		case "partial":
			stem += "_PARTIAL"
		case "complete":
		case "not started", "in progress", "artifact error":
			if rec.sweepFileSet != (sweepFileSet{}) || rec.DetailInAppReport != "" || rec.Recovery != "" || rec.RecoveryRows != 0 {
				return fmt.Errorf("unfinalized direction claims published files at manifest entry %d", i+1)
			}
			continue
		default:
			return fmt.Errorf("invalid direction status at manifest entry %d", i+1)
		}
		if rec.CSV != stem+".csv" || rec.Coverage != stem+".coverage.json" || (rec.Detail != "" && rec.Detail != stem+".traffic.csv") {
			return fmt.Errorf("unexpected filename at manifest entry %d", i+1)
		}
		if rec.RecoveryRows < 0 || rec.RecoveryRows > rec.Rows || (rec.Recovery == "") != (rec.RecoveryRows == 0) ||
			(rec.Recovery != "" && rec.Recovery != stem+".overlap.traffic.csv") {
			return fmt.Errorf("invalid overlap recovery at manifest entry %d", i+1)
		}
		if rec.DetailInAppReport != "" || rec.Recovery != "" {
			src, dst := m.Directions[2*index], m.Directions[2*index+1]
			name := sweepAppStem(index, rec.Application) + "-traffic"
			coverage := "complete"
			if src.Status != "complete" || dst.Status != "complete" {
				coverage = "partial"
				name += "_PARTIAL"
			}
			report := owners[rec.LabelHref]
			if m.Version != 2 || ((rec.Detail != "") == (rec.DetailInAppReport != "")) ||
				(rec.DetailInAppReport != "" && rec.DetailInAppReport != name+".csv") || report.CSV != name+".csv" ||
				report.Application != rec.Application || report.SourceStatus != src.Status || report.DestinationStatus != dst.Status || report.Coverage != coverage ||
				report.IncludedRows == nil || report.IncludedRows[i%2] != rec.Rows-rec.RecoveryRows ||
				report.IncludedRows[0] < 0 || report.IncludedRows[0] > src.Rows || report.IncludedRows[1] < 0 || report.IncludedRows[1] > dst.Rows ||
				src.CSV == "" || dst.CSV == "" {
				return fmt.Errorf("invalid application traffic replacement at manifest entry %d", i+1)
			}
		}
		hasDetail := rec.Detail != "" || rec.DetailInAppReport != ""
		if published == 0 {
			a.detail = hasDetail
		} else if a.detail != hasDetail {
			return errors.New("inconsistent traffic-detail setting across published directions")
		}
		published++
	}
	if published == 0 && !allowUnfinished {
		return errors.New("no finalized directions in the sweep manifest")
	}
	return nil
}

func readSweepCSVHeader(root *os.Root, name string) ([]string, error) {
	f, err := openSweepInput(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	header, err := csv.NewReader(f).Read()
	if err != nil {
		return nil, fmt.Errorf("cannot read CSV header of %s", name)
	}
	return header, nil
}

// The schema of detail exports depends on the PCE's discovered dimensions.
// Learn it from the first header without loading any traffic rows into RAM.
func (a *sweepArtifacts) inspectSavedInputs(root *os.Root, records []sweepDirectionRecord) error {
	for _, rec := range records {
		if rec.CSV == "" {
			continue
		}
		summary, err := readSweepCSVHeader(root, rec.CSV)
		if err != nil {
			return err
		}
		if !slices.Equal(summary, sweepEdgeHeader) {
			return fmt.Errorf("unexpected summary columns in %s", rec.CSV)
		}
		// Coverage comes from the direction records in the run manifest.
		// Verify the referenced companion exists; its per-window arrays
		// are not inputs to the CSV merge.
		coverage, err := openSweepInput(root, rec.Coverage)
		if err != nil {
			return err
		}
		coverage.Close()
		if !a.detail {
			continue
		}
		file := rec.Detail
		if rec.DetailInAppReport != "" {
			file = rec.DetailInAppReport
		}
		header, err := readSweepCSVHeader(root, file)
		if err != nil {
			return err
		}
		if rec.DetailInAppReport != "" {
			if len(header) < len(sweepAppColumns) || !slices.Equal(header[:len(sweepAppColumns)], sweepAppColumns) {
				return fmt.Errorf("unexpected application report columns in %s", file)
			}
			header = header[len(sweepAppColumns):]
		}
		if len(a.keys) == 0 {
			fixed := a.detailHeader()
			if len(header) < len(fixed) || !slices.Equal(fixed, header[:len(fixed)]) || (len(header)-len(fixed))%2 != 0 {
				return fmt.Errorf("unsupported traffic schema in %s", file)
			}
			for j := len(fixed); j < len(header); j += 2 {
				key, ok := strings.CutPrefix(header[j], "Src ")
				if !ok || key == "" || header[j+1] != "Dst "+key || (len(a.keys) > 0 && key <= a.keys[len(a.keys)-1]) {
					return fmt.Errorf("invalid traffic label columns in %s", file)
				}
				a.keys = append(a.keys, key)
			}
			if !slices.Contains(a.keys, "app") {
				return fmt.Errorf("missing application label columns in %s", file)
			}
		}
		if !slices.Equal(header, a.detailHeader()) {
			return fmt.Errorf("inconsistent traffic columns in %s", file)
		}
		if rec.Recovery != "" {
			if err := a.inspectRecovery(root, rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *sweepArtifacts) inspectRecovery(root *os.Root, rec sweepDirectionRecord) error {
	f, err := openSweepInput(root, rec.Recovery)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.ReuseRecord = true
	h, err := r.Read()
	schema := a.detailHeader()
	if err != nil || !slices.Equal(h, schema) {
		return fmt.Errorf("unexpected recovery columns in %s", rec.Recovery)
	}
	cols := [2]int{slices.Index(schema, "Source Labels JSON"), slices.Index(schema, "Destination Labels JSON")}
	app := illumio.Label{Key: "app", Value: rec.Application, Href: rec.LabelHref}
	matchers := [2]func(string) (sweepAppMatch, error){sweepDetailMatcher(app, a.byName[app.Value] == 1), sweepDetailMatcher(app, a.byName[app.Value] == 1)}
	var n int64
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		n++
		if n > rec.RecoveryRows {
			return fmt.Errorf("unexpected overlap traffic in %s", rec.Recovery)
		}
		for i, col := range cols {
			match, err := matchers[i](row[col])
			if err != nil || match != sweepThisApp {
				return fmt.Errorf("non-internal observation in %s", rec.Recovery)
			}
		}
	}
	if n != rec.RecoveryRows {
		return fmt.Errorf("missing overlap traffic in %s", rec.Recovery)
	}
	return nil
}

// No query client, profile, or running server is required for conversion.
// The source root is never used for output files; each conversion writes
// under a fresh private subdirectory, without changing the original manifest.
func convertSweepFolder(dir string) (outputDir string, reportCount int, err error) {
	root, err := openExistingRoot(dir)
	if err != nil {
		return "", 0, err
	}
	defer root.Close()
	f, err := openSweepInput(root, sweepCoverageName)
	if err != nil {
		return "", 0, fmt.Errorf("open sweep manifest: %w", err)
	}
	defer f.Close()
	var manifest savedSweep
	dec := json.NewDecoder(f)
	if err := dec.Decode(&manifest); err != nil {
		return "", 0, errors.New("cannot parse sweep-coverage.json")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", 0, errors.New("unexpected trailing content in sweep manifest")
	}
	a := &sweepArtifacts{byName: map[string]int{}, pending: map[*sweepOutput]bool{}}
	if err := manifest.configure(a); err != nil {
		return "", 0, err
	}
	if err := a.inspectSavedInputs(root, manifest.Directions); err != nil {
		return "", 0, err
	}
	name := "app-handoff-" + time.Now().UTC().Format("20060102T150405Z") + "-" + rand.Text()[:10]
	if err := root.Mkdir(name, 0700); err != nil {
		return "", 0, err
	}
	a.root, err = root.OpenRoot(name)
	if err != nil {
		return "", 0, err
	}
	defer a.Close()
	outputDir = filepath.Join(root.Name(), name)
	for i := range a.apps {
		src, dst := manifest.Directions[2*i], manifest.Directions[2*i+1]
		report := src.DetailInAppReport
		if report == "" {
			report = dst.DetailInAppReport
		}
		if report != "" {
			err = a.copySavedAppTraffic(root, report, src, dst, *a.appReports[i].IncludedRows)
		} else {
			report, err = a.writeAppReportFrom(root, i, src, dst)
		}
		if err != nil {
			return outputDir, reportCount, fmt.Errorf("convert application %d: %w", i+1, err)
		}
		if report != "" {
			reportCount++
		}
	}
	return outputDir, reportCount, nil
}

// The owner's CSV is now the authoritative traffic artifact. Never rebuild
// it from the remaining summaries. Check provenance, schema, and that every
// superseded directional row is present; process one row at a time.
func (a *sweepArtifacts) copySavedAppTraffic(root *os.Root, name string, src, dst sweepDirectionRecord, expected [2]int64) error {
	f, err := openSweepInput(root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.ReuseRecord = true
	h, err := r.Read()
	if err != nil || !slices.Equal(h, append(slices.Clone(sweepAppColumns), a.detailHeader()...)) {
		return fmt.Errorf("invalid traffic report header in %s", name)
	}
	p, err := a.newOutput()
	if err != nil {
		return err
	}
	defer p.discard()
	w := csv.NewWriter(p.f)
	if err := w.Write(h); err != nil {
		return err
	}
	counts := [2]int64{}
	recs := [2]sweepDirectionRecord{src, dst}
	coverage := "complete"
	if src.Status != "complete" || dst.Status != "complete" {
		coverage = "partial"
	}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		side := 0
		switch row[3] {
		case "Source":
		case "Destination":
			side = 1
		default:
			return fmt.Errorf("invalid observation side in %s", name)
		}
		counts[side]++
		if row[0] != safeCSVCell(src.Application) || row[4] != coverage || row[6] != src.Status || row[7] != dst.Status || counts[side] > recs[side].Rows {
			return fmt.Errorf("traffic in %s does not match its application or coverage", name)
		}
		if err := w.Write(sweepCells(row)); err != nil {
			return err
		}
	}
	for side, rec := range recs {
		if counts[side] != expected[side] {
			return fmt.Errorf("traffic in %s does not contain all retained %s rows", name, rec.Direction)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return p.publish(name, false)
}
