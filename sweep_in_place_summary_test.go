package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func addSummaryDirection(t *testing.T, a *sweepArtifacts, span ExtractionWindow, slot int) {
	t.Helper()
	rec := a.records[slot]
	w := a.beginDirection(slot/2, rec.Direction)
	source, dest := rec.Application, "Other"
	if rec.Direction == sweepDestination {
		source, dest = dest, source
	}
	commitWindow(t, w, span, testSweepFlow(source, dest, 22, span))
	if _, err := w.finish(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func makePartialSummary(t *testing.T) (*sweepArtifacts, ExtractionWindow) {
	t.Helper()
	a, span := checkpointFixture(t, false)
	addSummaryDirection(t, a, span, 0)
	if name, err := a.finishRun(); err != nil || name != partialSweepSummary {
		t.Fatal(name, err)
	}
	a.inPlace = true
	return a, span
}

func TestInPlaceSummaryCrashBeforeManifest(t *testing.T) {
	a, span := makePartialSummary(t)
	if err := a.checkOldSummary(partialSweepSummary); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(a.records); i++ {
		addSummaryDirection(t, a, span, i)
	}
	// The new summary is on disk, but publishing the manifest failed. The
	// indexed summary must not be retired until the next successful handoff.
	a.syncOutput = diskFullOn(func(name string) bool { return name == sweepCoverageName })
	if _, err := a.finishRun(); !isSweepDiskFull(err) {
		t.Fatal(err)
	}
	if _, err := a.root.Stat(partialSweepSummary); err != nil {
		t.Fatal(err)
	}
	r, err := openSweepResume(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Canonical != partialSweepSummary {
		t.Fatal("in-progress manifest lost its summary reference", r.Canonical)
	}
	next, err := r.continueInPlace()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if name, err := next.finishRun(); err != nil || name != fullSweepSummary {
		t.Fatal(name, err)
	}
	if _, err := next.root.Stat(partialSweepSummary); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale partial summary retained", err)
	}
	var saved savedSweep
	readSweepJSON(t, next.Dir, sweepCoverageName, &saved)
	if saved.Canonical != fullSweepSummary || saved.Status != "complete" {
		t.Fatal("wrong final manifest", saved.Canonical, saved.Status)
	}
}

func TestInPlaceSummaryRecoverUnindexed(t *testing.T) {
	a, span := makePartialSummary(t)
	if err := a.checkOldSummary(""); err != nil {
		t.Fatal(err)
	}
	addSummaryDirection(t, a, span, 2)
	if name, err := a.finishRun(); err != nil || name != partialSweepSummary {
		t.Fatal(name, err)
	}
	if rows := readSweepCSV(t, a.Dir, partialSweepSummary); len(rows) != 2 {
		t.Fatal(rows)
	}
}

func TestInPlaceSummaryRejectsUnrelatedOrReplaced(t *testing.T) {
	for _, scenario := range []string{"wrong name", "wrong header", "unindexed", "symlink", "replaced during flush"} {
		t.Run(scenario, func(t *testing.T) {
			a, _ := makePartialSummary(t)
			name := partialSweepSummary
			other := []byte("not a sweep\n")
			switch scenario {
			case "wrong name":
				if err := a.checkOldSummary("../dependencies.csv"); err == nil {
					t.Fatal("accepted unexpected manifest name")
				}
				return
			case "unindexed":
				old, err := a.root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				other = append(old, other...) // matching header is insufficient
				name = ""
			case "symlink":
				if err := a.root.Rename(name, "neighbor"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("neighbor", filepath.Join(a.Dir, name)); err != nil {
					t.Skip(err)
				}
				if err := a.checkOldSummary(name); err == nil {
					t.Fatal("accepted a symbolic link")
				}
				return
			}
			if scenario == "replaced during flush" {
				if err := a.checkOldSummary(name); err != nil {
					t.Fatal(err)
				}
				a.syncOutput = func(f *os.File, output string) error {
					if output == name {
						if err := a.root.Rename(name, "untouched"); err != nil {
							t.Fatal(err)
						}
						if err := a.root.WriteFile(name, other, 0600); err != nil {
							t.Fatal(err)
						}
					}
					return f.Sync()
				}
				if _, err := a.finishRun(); err == nil {
					t.Fatal("overwrote a file replaced during flush")
				}
			} else {
				if err := a.root.WriteFile(partialSweepSummary, other, 0600); err != nil {
					t.Fatal(err)
				}
				if err := a.checkOldSummary(name); err == nil {
					t.Fatal("accepted unrelated file")
				}
			}
			if got, err := a.root.ReadFile(partialSweepSummary); err != nil || !bytes.Equal(got, other) {
				t.Fatal("unrelated file changed", err)
			}
		})
	}
}

func TestInPlaceSummaryMissingIsRegenerated(t *testing.T) {
	a, _ := checkpointFixture(t, false)
	a.inPlace = true
	if err := a.checkOldSummary(partialSweepSummary); err != nil {
		t.Fatal(err)
	}
	if name, err := a.finishRun(); err != nil || name != partialSweepSummary {
		t.Fatal(name, err)
	}
}
