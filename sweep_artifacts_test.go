package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func testSweepFiles(t *testing.T, details bool) (*sweepArtifacts, ExtractionWindow) {
	t.Helper()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(30 * 24 * time.Hour)
	apps := []illumio.Label{{Key: "app", Value: "=A/../../x", Href: "/orgs/1/labels/1"}, {Key: "app", Value: "B", Href: "/orgs/1/labels/2"}}
	a, err := newSweepArtifacts(t.TempDir(), apps, start, end, details, "BU", "app")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, ExtractionWindow{Start: start, EndExclusive: end}
}

// Concurrent workers must publish completed files independently, without
// changing the bytes a serial sweep would have written.
func TestSweepArtifactsConcurrentDirections(t *testing.T) {
	a, win := testSweepFiles(t, true)
	serial, _ := testSweepFiles(t, true)
	row := testSweepFlow(a.apps[0].Value, "B", 17, win)
	row2 := row
	row2.NumConnections = 23
	type job struct {
		app  int
		axis string
		rows []illumio.TrafficFlow
	}
	jobs := []job{{0, "source", []illumio.TrafficFlow{row, row2}}, {1, "source", nil},
		{1, "destination", []illumio.TrafficFlow{row, row2}}, {0, "destination", nil}}
	finish := func(s *sweepArtifacts, j job, wait <-chan struct{}) error {
		w := s.beginDirection(j.app, j.axis)
		if err := w.commit(win, j.rows); err != nil {
			return err
		}
		if wait != nil {
			<-wait
		}
		_, err := w.finish(nil, nil)
		return err
	}
	for _, j := range jobs {
		if err := finish(serial, j, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := serial.finishRun(); err != nil {
		t.Fatal(err)
	}

	fast := make(chan error, 2)
	slow := make(chan error, 1)
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	var wg sync.WaitGroup
	defer func() { release(); wg.Wait() }()
	// The first direction in scan order is held back while two others
	// write and finalize in parallel.
	for i, j := range jobs[:3] {
		wg.Go(func() {
			if i == 0 {
				slow <- finish(a, j, hold)
			} else {
				fast <- finish(a, j, nil)
			}
		})
	}
	for range 2 {
		if err := <-fast; err != nil {
			t.Fatal(err)
		}
	}
	var manifest struct{ Directions []sweepDirectionRecord }
	readSweepJSON(t, a.Dir, sweepCoverageName, &manifest)
	if len(manifest.Directions) != 4 || manifest.Directions[0].CSV != "" {
		t.Fatalf("early manifest published unfinished output: %+v", manifest)
	}
	for _, record := range manifest.Directions[2:] {
		if record.Status != "complete" || record.Detail == "" || int64(len(readSweepCSV(t, a.Dir, record.Detail))) != record.Rows {
			t.Fatalf("finished direction not ready independently: %+v", record)
		}
	}
	release()
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if err := finish(a, jobs[3], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.finishRun(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(serial.Dir)
	if err != nil {
		t.Fatal(err)
	}
	parallelFiles, err := os.ReadDir(a.Dir)
	if err != nil || len(parallelFiles) != len(files) {
		t.Fatalf("unexpected file set: %v %v", parallelFiles, err)
	}
	for _, f := range files {
		want, err := os.ReadFile(filepath.Join(serial.Dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(a.Dir, f.Name()))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("parallel artifact %s differs from serial artifact: %v", f.Name(), err)
		}
	}
}
func testSweepFlow(src, dst string, flows int, win ExtractionWindow) illumio.TrafficFlow {
	f := illumio.TrafficFlow{SrcIP: "192.0.2.1", DstIP: "203.0.113.2", Proto: 6, DstPort: 9300, PolicyDecision: "allowed", DraftDecision: "blocked", ProcessName: "svc", NumConnections: flows, FirstDetected: win.Start.Add(time.Minute), LastDetected: win.Start.Add(2 * time.Minute)}
	if src != "" {
		f.SrcLabels = []illumio.FlowLabel{{Key: "app", Value: src}, {Key: "BU", Value: "AA"}}
		f.SrcWorkloadHref = "/workloads/src"
	}
	if dst != "" {
		f.DstLabels = []illumio.FlowLabel{{Key: "app", Value: dst}}
		f.DstWorkloadHref = "/workloads/dst"
	}
	return f
}
func readSweepCSV(t *testing.T, dir, name string) []map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rr, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]string{}
	for _, r := range rr[1:] {
		m := map[string]string{}
		for j, s := range r {
			m[rr[0][j]] = s
		}
		rows = append(rows, m)
	}
	return rows
}
func readSweepJSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func TestSweepArtifactsIndependentViewsAndOwnedCombined(t *testing.T) {
	a, win := testSweepFiles(t, true)
	ab := testSweepFlow(a.apps[0].Value, "B", 9, win)
	ab2 := ab
	ab2.NumConnections = 3
	ab2.LastDetected = ab.LastDetected.Add(time.Hour)
	ba := testSweepFlow("B", a.apps[0].Value, 11, win)
	self := testSweepFlow("B", "B", 22, win)
	ext := testSweepFlow("", "B", 7, win)
	unlabeled := ext
	unlabeled.NumConnections = 4
	unlabeled.SrcWorkloadHref = "/workloads/known-no-app"
	var srcFiles sweepFileSet
	// Both orderings are valid (all source views first, or source+destination per app).
	cases := []struct {
		i    int
		d    string
		rows []illumio.TrafficFlow
	}{
		{0, "source", []illumio.TrafficFlow{ab, ab2}},
		{1, "source", []illumio.TrafficFlow{ba, self}},
		{0, "destination", []illumio.TrafficFlow{ba}},
		{1, "destination", []illumio.TrafficFlow{ab, ab2, self, ext, unlabeled}},
	}
	for j, c := range cases {
		w := a.beginDirection(c.i, c.d)
		if err := w.commit(win, c.rows); err != nil {
			t.Fatal(err)
		}
		files, err := w.finish(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var status struct {
			Status     string
			Directions []sweepDirectionRecord
		}
		readSweepJSON(t, a.Dir, sweepCoverageName, &status)
		if status.Status != "in progress" || len(status.Directions) != 4 {
			t.Fatal(status)
		}
		if j == 0 {
			srcFiles = files
			if status.Directions[0].CSV != files.CSV || status.Directions[1].Status != "not started" {
				t.Fatal(status)
			}
			if filepath.Base(files.CSV) != files.CSV || strings.Contains(files.CSV, "=") {
				t.Fatal("unsafe output filename", files.CSV)
			}
			info, err := os.Stat(filepath.Join(a.Dir, files.CSV))
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
				t.Fatalf("world-readable CSV: %v", info.Mode())
			}
		}
	}
	got := readSweepCSV(t, a.Dir, srcFiles.CSV)
	if len(got) != 1 || got[0]["Flows"] != "12" || got[0]["PCE Result Rows"] != "2" || got[0]["First Detected UTC"] != sweepTime(ab.FirstDetected) || got[0]["Last Detected UTC"] != sweepTime(ab2.LastDetected) || got[0]["Source Application"] != "'"+a.apps[0].Value {
		t.Fatal(got)
	}
	detail := readSweepCSV(t, a.Dir, srcFiles.Detail)
	if len(detail) != 2 || detail[0]["Source Workload Href"] != ab.SrcWorkloadHref || detail[0]["Window Start UTC"] != sweepTime(win.Start) || detail[0]["Dst app"] != "B" || detail[0]["Src bu"] != "AA" || detail[0]["Src app"] != "'"+a.apps[0].Value {
		t.Fatal(detail)
	}
	f, err := os.Open(filepath.Join(a.Dir, srcFiles.Detail))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	summary, _, err := parseCSVAnalyticsWithDimensions(f, "bu", "app")
	if err != nil || len(summary) != 1 || summary[0].FlowCount != 12 || summary[0].ProtocolNumber != 6 {
		t.Fatal(summary, err)
	}
	name, err := a.finishRun()
	if err != nil {
		t.Fatal(err)
	}
	combined := readSweepCSV(t, a.Dir, name)
	if name != "dependencies.csv" || len(combined) != 5 {
		t.Fatal(name, combined)
	}
	total := 0
	classes := map[string]bool{}
	for _, row := range combined {
		n, err := strconv.Atoi(row["Flows"])
		if err != nil {
			t.Fatal(err)
		}
		total += n
		classes[row["Source Classification"]] = true
		if row["Sweep Coverage"] != "complete" || row["Combined Ownership"] != "owned" {
			t.Fatal(row)
		}
	}
	if total != 56 || !classes["No application label"] || !classes["External/unmanaged"] {
		t.Fatal(total, classes)
	}
	var status struct {
		Status    string
		Canonical string `json:"combined_csv"`
	}
	readSweepJSON(t, a.Dir, sweepCoverageName, &status)
	if status.Status != "complete" || status.Canonical != name {
		t.Fatal(status)
	}
}

func TestSweepCoverageIndicatesCappedMissingAndUnstarted(t *testing.T) {
	a, win := testSweepFiles(t, false)
	w := a.beginDirection(0, "source")
	capped := ExtractionWindow{Start: win.Start, EndExclusive: win.Start.Add(5 * time.Minute), RetainedRows: 1, Matches: 220000, Available: 1, Reason: "5-minute PCE cap"}
	missing := ExtractionWindow{Start: capped.EndExclusive, EndExclusive: win.EndExclusive, Reason: "cancelled"}
	if err := w.commit(capped, []illumio.TrafficFlow{testSweepFlow(a.apps[0].Value, "B", 1, capped)}); err != nil {
		t.Fatal(err)
	}
	files, err := w.finish([]ExtractionWindow{missing}, context.Canceled)
	if err != nil {
		t.Fatal(err)
	}
	if files.Detail != "" || !strings.Contains(files.CSV, "_PARTIAL") {
		t.Fatal(files)
	}
	var m struct {
		Status  string
		Capped  []ExtractionWindow `json:"capped_windows"`
		Missing []ExtractionWindow `json:"missing_windows"`
	}
	readSweepJSON(t, a.Dir, files.Coverage, &m)
	if m.Status != "partial" || len(m.Capped) != 1 || m.Capped[0] != capped || len(m.Missing) != 1 || m.Missing[0] != missing {
		t.Fatal(m)
	}
	name, err := a.finishRun()
	if err != nil || name != "dependencies_PARTIAL.csv" {
		t.Fatal(name, err)
	}
	rows := readSweepCSV(t, a.Dir, name)
	if len(rows) != 1 || rows[0]["Sweep Coverage"] != "partial" || rows[0]["Direction Coverage"] != "partial" {
		t.Fatal(rows)
	}
	var status struct{ Directions []sweepDirectionRecord }
	readSweepJSON(t, a.Dir, sweepCoverageName, &status)
	if status.Directions[0].Status != "partial" || status.Directions[1].Status != "not started" {
		t.Fatal(status)
	}
}

func TestSweepUncertainLabelRetainedOnlyInDirection(t *testing.T) {
	a, win := testSweepFiles(t, true)
	w := a.beginDirection(0, "source")
	row := testSweepFlow("", "B", 42, win)
	if err := w.commit(win, []illumio.TrafficFlow{row}); err != nil {
		t.Fatal(err)
	}
	files, err := w.finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := readSweepCSV(t, a.Dir, files.CSV)[0]
	if r["Source Application"] != "'"+a.apps[0].Value || r["Source Classification"] != "Query label (not returned)" || r["Combined Ownership"] != "uncertain" {
		t.Fatal(r)
	}
	for _, c := range []struct {
		i int
		d string
	}{{1, "source"}, {0, "destination"}, {1, "destination"}} {
		w := a.beginDirection(c.i, c.d)
		if err := w.commit(win, nil); err != nil {
			t.Fatal(err)
		}
		files, err := w.finish(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(readSweepCSV(t, a.Dir, files.Detail)) != 0 {
			t.Fatal("zero-row window yielded data")
		}
	}
	name, err := a.finishRun()
	if err != nil {
		t.Fatal(err)
	}
	if name != "dependencies_PARTIAL.csv" || len(readSweepCSV(t, a.Dir, name)) != 0 {
		t.Fatal(name)
	}
	entries, err := os.ReadDir(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pending-") {
			t.Fatal(e.Name())
		}
	}
}

func TestSweepAbortDiscardsOnlyDamagedDirection(t *testing.T) {
	a, win := testSweepFiles(t, true)
	bad := a.beginDirection(0, "source")
	good := a.beginDirection(1, "destination")
	row := testSweepFlow(a.apps[0].Value, "B", 16, win)
	for _, w := range []*sweepDirectionWriter{bad, good} {
		if err := w.commit(win, []illumio.TrafficFlow{row}); err != nil {
			t.Fatal(err)
		}
	}
	bad.abort()
	if _, err := a.root.Stat(bad.raw.name); !os.IsNotExist(err) {
		t.Fatalf("damaged staging file was not discarded: %v", err)
	}
	f, err := good.finish(nil, nil)
	if err != nil || len(readSweepCSV(t, a.Dir, f.Detail)) != 1 {
		t.Fatal("unrelated traffic file was not preserved", err)
	}
	var manifest struct{ Directions []sweepDirectionRecord }
	readSweepJSON(t, a.Dir, sweepCoverageName, &manifest)
	failed := manifest.Directions[0]
	if failed.Status != "artifact error" || failed.Detail != "" || failed.CSV != "" {
		t.Fatalf("damaged report was advertised: %+v", failed)
	}
}

func TestSweepArtifactCollisionDoesNotOverwriteAndDiscardsStaging(t *testing.T) {
	a, win := testSweepFiles(t, true)
	w := a.beginDirection(1, "source")
	if err := w.commit(win, []illumio.TrafficFlow{testSweepFlow("B", a.apps[0].Value, 1, win)}); err != nil {
		t.Fatal(err)
	}
	// A file has appeared in this run directory since the sweep began.
	path := filepath.Join(a.Dir, w.base+".csv")
	if err := os.WriteFile(path, []byte("preserve this file"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.finish(nil, nil); !os.IsExist(err) {
		t.Fatalf("wanted a non-overwrite error, got %v", err)
	}
	v, err := os.ReadFile(path)
	if err != nil || string(v) != "preserve this file" {
		t.Fatal(string(v), err)
	}
	if w.record.Status != "artifact error" {
		t.Fatal(w.record)
	}
	entries, err := os.ReadDir(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pending-") || strings.HasSuffix(e.Name(), ".traffic.csv") {
			t.Fatal("published unfinished file", e.Name())
		}
	}
}
