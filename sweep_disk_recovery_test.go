package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

// No disk is filled. Inject an ENOSPC on fsync immediately before the commit's
// atomic rename, the last point at which a dirty file can still be rejected.
func diskFullOn(match func(string) bool) func(*os.File, string) error {
	return func(f *os.File, name string) error {
		if match(name) {
			return &os.PathError{Op: "sync", Path: name, Err: syscall.ENOSPC}
		}
		return f.Sync()
	}
}

func TestSweepDiskFullRecoveryAtWindowCommit(t *testing.T) {
	prev, span := checkpointFixture(t, true)
	idx := 0
	prev.syncOutput = diskFullOn(func(s string) bool {
		if strings.HasSuffix(s, ".zip") {
			idx++
			return idx == 2
		}
		return false
	})
	w := prev.beginDirection(0, sweepSource)
	mid := span.Start.Add(sweepMaxWindow / 2)
	left, right := ExtractionWindow{Start: span.Start, EndExclusive: mid}, ExtractionWindow{Start: mid, EndExclusive: span.EndExclusive}
	commitWindow(t, w, left, testSweepFlow("App", "Peer", 5, left))
	if err := w.commit(right, nil); !isSweepDiskFull(err) {
		t.Fatal(err)
	}
	w.abort()
	r, err := openSweepResume(prev.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	next, _ := checkpointFixture(t, true)
	nw := next.beginDirection(0, sweepSource)
	gaps, err := r.seedDirection(t.Context(), nw)
	if err != nil || len(gaps) != 1 || gaps[0] != right || nw.record.Rows != 1 {
		t.Fatalf("expected only the failed interval to retry: %+v %v", gaps, err)
	}
	commitWindow(t, nw, right, testSweepFlow("App", "Peer", 3, right))
	files, err := nw.finish(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rows := readSweepCSV(t, next.Dir, files.CSV); len(rows) != 1 || rows[0]["Flows"] != "8" {
		t.Fatal("lost or duplicated saved windows", rows)
	}
}

func TestSweepDiskFullFinalizingDirection(t *testing.T) {
	for _, suffix := range []string{"-source.csv", ".traffic.csv", ".coverage.json", sweepCoverageName} {
		t.Run(suffix, func(t *testing.T) {
			old, span := checkpointFixture(t, true)
			w := old.beginDirection(0, sweepSource)
			commitWindow(t, w, span, testSweepFlow("App", "Peer", 11, span))
			old.syncOutput = diskFullOn(func(name string) bool { return strings.HasSuffix(name, suffix) })
			if _, err := w.finish(nil, nil); !isSweepDiskFull(err) {
				t.Fatal(err)
			}
			// First open simulates permanent ENOSPC: no more writes by the
			// failed process. Second open simulates concurrent salvage later
			// succeeding in persisting its in-memory snapshot.
			for i := 0; i < 2; i++ {
				r, err := openSweepResume(old.Dir)
				if err != nil {
					t.Fatal(err)
				}
				next, _ := checkpointFixture(t, true)
				nw := next.beginDirection(0, sweepSource)
				gaps, err := r.seedDirection(t.Context(), nw)
				r.Close()
				if err != nil || len(gaps) != 0 || nw.record.Rows != 1 {
					t.Fatal(gaps, err, nw.record.Rows)
				}
				if _, err := nw.finish(nil, nil); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					old.syncOutput = nil
					if err := old.writeRunManifest("partial", "", true); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestSweepDiskFullCompactingApp(t *testing.T) {
	for _, suffix := range []string{"-traffic.csv", ".overlap.traffic.csv", sweepCoverageName} {
		t.Run(suffix, func(t *testing.T) {
			old, span := checkpointFixture(t, true)
			old.cleanupDetail = true
			for _, axis := range []string{sweepSource, sweepDestination} {
				w := old.beginDirection(0, axis)
				commitWindow(t, w, span, testSweepFlow("App", "App", 13, span))
				if _, err := w.finish(nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			raw := [2]string{old.records[0].Detail, old.records[1].Detail}
			old.syncOutput = diskFullOn(func(name string) bool { return strings.HasSuffix(name, suffix) })
			if _, err := old.finishAppReport(0, true); !errors.Is(err, syscall.ENOSPC) {
				t.Fatal(err)
			}
			for _, name := range raw {
				if _, err := old.root.Stat(name); err != nil {
					t.Fatal("deleted source before recovery was saved", err)
				}
			}
			r, err := openSweepResume(old.Dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			next, _ := checkpointFixture(t, true)
			next.cleanupDetail = true
			if ok, err := r.importFinishedApp(t.Context(), next, 0); err != nil || !ok {
				t.Fatal("could not reuse both directions", err)
			}
			report := readSweepCSV(t, next.Dir, next.appReports[0].CSV)
			if len(report) != 1 || report[0]["Flows"] != "13" {
				t.Fatal(report)
			}
			original := readSweepCSV(t, next.Dir, next.records[1].Recovery)
			if len(original) != 1 || original[0]["Flows"] != "13" {
				t.Fatal(original)
			}
		})
	}
}

func TestResumeLegacyDiskFullContradictoryManifest(t *testing.T) {
	for _, mode := range []string{"no salvage", "salvaged", "invalid row count", "invalid coverage path"} {
		t.Run(mode, func(t *testing.T) {
			old, span := checkpointFixture(t, true)
			w := old.beginDirection(0, sweepSource)
			commitWindow(t, w, span, testSweepFlow("App", "Peer", 17, span))
			if _, err := w.finish(nil, nil); err != nil {
				t.Fatal(err)
			}
			// Recreate the exact contradictory RC10 manifest (published
			// file set + post-failure status), without relying on any
			// checkpoints, manual file moves, or arbitrary disk names.
			old.records[0].Status = "artifact error"
			switch mode {
			case "salvaged":
				if _, err := old.finishAppReport(0, false); err != nil {
					t.Fatal(err)
				}
			case "invalid row count":
				old.records[0].Rows++
			case "invalid coverage path":
				old.records[0].Coverage = "../outside.json"
			}
			if err := old.writeRunManifest("partial", "", true); err != nil {
				t.Fatal(err)
			}
			before, err := old.root.ReadFile(sweepCoverageName)
			if err != nil {
				t.Fatal(err)
			}
			r, err := openSweepResume(old.Dir)
			if strings.HasPrefix(mode, "invalid") {
				if err == nil {
					r.Close()
					t.Fatal("accepted contradictory or unsafe handoff")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			next, _ := checkpointFixture(t, true)
			nw := next.beginDirection(0, sweepSource)
			gaps, err := r.seedDirection(t.Context(), nw)
			if err != nil || len(gaps) != 0 || nw.record.Rows != 1 {
				t.Fatal(gaps, err, nw.record.Rows)
			}
			files, err := nw.finish(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if rows := readSweepCSV(t, next.Dir, files.Detail); len(rows) != 1 || rows[0]["Flows"] != "17" {
				t.Fatal(rows)
			}
			after, err := old.root.ReadFile(sweepCoverageName)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("changed original manifest", err)
			}
		})
	}
}

func TestSweepDiskFullOnlyEstateFileMissing(t *testing.T) {
	for _, target := range []string{"dependencies.csv", sweepCoverageName} {
		t.Run(target, func(t *testing.T) {
			old, span := checkpointFixture(t, true)
			old.cleanupDetail = true
			ref, _ := checkpointFixture(t, true)
			ref.cleanupDetail = true
			for _, a := range []*sweepArtifacts{old, ref} {
				for i, app := range a.apps {
					for _, axis := range []string{sweepSource, sweepDestination} {
						w := a.beginDirection(i, axis)
						commitWindow(t, w, span, testSweepFlow(app.Value, app.Value, 23, span))
						if _, err := w.finish(nil, nil); err != nil {
							t.Fatal(err)
						}
					}
					if _, err := a.finishAppReport(i, true); err != nil {
						t.Fatal(err)
					}
				}
			}
			control, err := ref.finishRun()
			if err != nil {
				t.Fatal(err)
			}
			old.syncOutput = diskFullOn(func(name string) bool { return name == target })
			if _, err := old.finishRun(); !isSweepDiskFull(err) {
				t.Fatal(err)
			}
			input, err := openSweepResume(old.Dir)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			next, _ := checkpointFixture(t, true)
			next.cleanupDetail = true
			for i := range next.apps {
				if ok, err := input.importFinishedApp(t.Context(), next, i); err != nil || !ok {
					t.Fatal("complete app required a new query", err)
				}
			}
			name, err := next.finishRun()
			if err != nil {
				t.Fatal(err)
			}
			want, err := ref.root.ReadFile(control)
			if err != nil {
				t.Fatal(err)
			}
			got, err := next.root.ReadFile(name)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("regenerated estate CSV differs", err)
			}
		})
	}
}
