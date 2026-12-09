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
	Version    int                    `json:"version"`
	Start      time.Time              `json:"start"`
	End        time.Time              `json:"end_exclusive"`
	Status     string                 `json:"status"`
	Directions []sweepDirectionRecord `json:"directions"`
}

// Rebuild the table of discovered labels, including labels whose directions
// never started. Name-based identity must use the full original inventory.
func (m *savedSweep) configure(a *sweepArtifacts) error {
	if m.Version != 1 || m.Start.IsZero() || !m.End.After(m.Start) ||
		(m.Status != "in progress" && m.Status != "partial" && m.Status != "complete") ||
		len(m.Directions) == 0 || len(m.Directions)%2 != 0 {
		return errors.New("invalid or unsupported sweep manifest")
	}
	seen := map[string]bool{}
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
		} else if rec.Application != a.apps[index].Value || rec.LabelHref != a.apps[index].Href {
			return fmt.Errorf("unpaired directions at manifest entry %d", i+1)
		}

		stem := sweepAppStem(index, rec.Application) + "-" + axis
		switch rec.Status {
		case "partial":
			stem += "_PARTIAL"
		case "complete":
		case "not started", "in progress", "artifact error":
			if rec.sweepFileSet != (sweepFileSet{}) {
				return fmt.Errorf("unfinalized direction claims published files at manifest entry %d", i+1)
			}
			continue
		default:
			return fmt.Errorf("invalid direction status at manifest entry %d", i+1)
		}
		if rec.CSV != stem+".csv" || rec.Coverage != stem+".coverage.json" || (rec.Detail != "" && rec.Detail != stem+".traffic.csv") {
			return fmt.Errorf("unexpected filename at manifest entry %d", i+1)
		}
		if published == 0 {
			a.detail = rec.Detail != ""
		} else if a.detail != (rec.Detail != "") {
			return errors.New("inconsistent traffic-detail setting across published directions")
		}
		published++
	}
	if published == 0 {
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
		header, err := readSweepCSVHeader(root, rec.Detail)
		if err != nil {
			return err
		}
		if len(a.keys) == 0 {
			fixed := a.detailHeader()
			if len(header) < len(fixed) || !slices.Equal(fixed, header[:len(fixed)]) || (len(header)-len(fixed))%2 != 0 {
				return fmt.Errorf("unsupported traffic schema in %s", rec.Detail)
			}
			for j := len(fixed); j < len(header); j += 2 {
				key, ok := strings.CutPrefix(header[j], "Src ")
				if !ok || key == "" || header[j+1] != "Dst "+key || (len(a.keys) > 0 && key <= a.keys[len(a.keys)-1]) {
					return fmt.Errorf("invalid traffic label columns in %s", rec.Detail)
				}
				a.keys = append(a.keys, key)
			}
			if !slices.Contains(a.keys, "app") {
				return fmt.Errorf("missing application label columns in %s", rec.Detail)
			}
		}
		if !slices.Equal(header, a.detailHeader()) {
			return fmt.Errorf("inconsistent traffic columns in %s", rec.Detail)
		}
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
		report, err := a.writeAppReportFrom(root, i, manifest.Directions[i*2], manifest.Directions[i*2+1])
		if err != nil {
			return outputDir, reportCount, fmt.Errorf("convert application %d: %w", i+1, err)
		}
		if report != "" {
			reportCount++
		}
	}
	return outputDir, reportCount, nil
}
