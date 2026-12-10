package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

func TestAppSweepDetailCleanupAndConversion(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		complete, internal, retain, cancel bool
		clean                              [2]bool
	}{
		{"complete", true, false, false, false, [2]bool{true, true}},
		{"two partial directions", false, true, false, false, [2]bool{true, true}},
		{"suppressed internal observation preserved separately", true, true, false, false, [2]bool{true, true}},
		{"retention opt out", true, false, true, false, [2]bool{}},
		{"stopped sweep", false, false, false, true, [2]bool{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, win := handoffFixture(t, true, "Alpha", "Beta")
			a.cleanupDetail = !tc.retain
			out, in := testSweepFlow("Alpha", "Beta", 5, win), testSweepFlow("Beta", "Alpha", 11, win)
			if tc.internal {
				out, in = testSweepFlow("Alpha", "Alpha", 15, win), testSweepFlow("Alpha", "Alpha", 75, win)
			}
			handoffDirection(t, a, win, sweepSource, tc.complete, out)
			handoffDirection(t, a, win, sweepDestination, tc.complete, in)
			originals := [2]sweepDirectionRecord{a.records[0], a.records[1]}
			report, err := a.finishAppReport(0, !tc.cancel)
			if err != nil || report.CSV == "" || report.CleanupWarning != "" {
				t.Fatalf("finish: %+v, %v", report, err)
			}
			for i, original := range originals {
				if _, err := a.root.Stat(original.Detail); tc.clean[i] != errors.Is(err, os.ErrNotExist) {
					t.Errorf("cleanup=%v, stat(%s): %v", tc.clean[i], original.Detail, err)
				}
				if (a.records[i].DetailInAppReport == report.CSV) != tc.clean[i] {
					t.Fatal("incorrect replacement in manifest")
				}
				for _, file := range []string{original.CSV, original.Coverage} {
					if _, err := a.root.Stat(file); err != nil {
						t.Error(err)
					}
				}
			}
			estate, err := a.finishRun()
			if err != nil || estate == "" {
				t.Fatalf("estate output: %v, %s", err, estate)
			}
			var saved savedSweep
			manifest, err := a.root.ReadFile(sweepCoverageName)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(manifest, &saved); err != nil {
				t.Fatal(err)
			}
			if (saved.Version == 2) != (tc.clean[0] || tc.clean[1]) {
				t.Fatalf("unexpected manifest version %d", saved.Version)
			}
			dir, n, err := convertSweepFolder(a.Dir)
			if err != nil || n != 1 {
				t.Fatalf("convert: n=%d, %v", n, err)
			}
			want, err := a.root.ReadFile(report.CSV)
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, report.CSV))
			if err != nil || !bytes.Equal(want, got) {
				t.Fatalf("offline owner report differs: %v", err)
			}
			if tc.clean[0] {
				// Even if schema and label metadata still match, reject truncated traffic.
				firstLine := bytes.IndexByte(want, '\n')
				if err := os.WriteFile(filepath.Join(a.Dir, report.CSV), want[:firstLine+1], 0600); err != nil {
					t.Fatal(err)
				}
				if _, count, err := convertSweepFolder(a.Dir); err == nil || count != 0 {
					t.Fatal("accepted an incomplete handoff")
				}
			}
		})
	}
}

func TestAppSweepCleanupDoesNotRemoveReplacementOrUncommittedDetail(t *testing.T) {
	for _, failure := range []string{"replaced original", "manifest cannot publish", "owner cannot publish"} {
		t.Run(failure, func(t *testing.T) {
			a, win := handoffFixture(t, true, "Alpha")
			a.cleanupDetail = true
			handoffDirection(t, a, win, sweepSource, true)
			handoffDirection(t, a, win, sweepDestination, true)
			src, dst := a.records[0].Detail, a.records[1].Detail
			switch failure {
			case "replaced original":
				data, err := a.root.ReadFile(src)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.root.Rename(src, "original-source-backup"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(a.Dir, src), data, 0600); err != nil {
					t.Fatal(err)
				}
			case "manifest cannot publish":
				if err := a.root.Rename(sweepCoverageName, "manifest-backup"); err != nil {
					t.Fatal(err)
				}
				if err := a.root.Mkdir(sweepCoverageName, 0700); err != nil {
					t.Fatal(err)
				}
			case "owner cannot publish":
				if err := a.root.Mkdir(sweepAppStem(0, "Alpha")+"-traffic.csv", 0700); err != nil {
					t.Fatal(err)
				}
			}
			r, err := a.finishAppReport(0, true)
			if failure == "replaced original" {
				if err != nil || r.CleanupWarning == "" {
					t.Fatalf("missing nonfatal cleanup warning: %+v, %v", r, err)
				}
				if files := a.retainedDetails(0); len(files) != 0 {
					t.Fatal("offered changed input for download:", files)
				}
			} else {
				if err == nil {
					t.Fatal("missing publication error")
				}
				if _, err := a.root.Stat(dst); err != nil {
					t.Fatal("lost destination before both publications", err)
				}
			}
			if _, err := a.root.Stat(src); err != nil {
				t.Fatal("lost source", err)
			}
		})
	}
}

func TestAppSweepSingleOverlapDoesNotPinWholeDirection(t *testing.T) {
	for _, tc := range []string{"clean", "recovery conflict"} {
		t.Run(tc, func(t *testing.T) {
			a, win := handoffFixture(t, true, "Alpha", "Beta")
			a.cleanupDetail = true
			self := testSweepFlow("Alpha", "Alpha", 79, win)
			in := testSweepFlow("Beta", "Alpha", 23, win)
			rows := make([]illumio.TrafficFlow, 1025)
			for i := range rows {
				rows[i] = in
			}
			rows[512] = self
			handoffDirection(t, a, win, sweepSource, true, in)
			handoffDirection(t, a, win, sweepDestination, true, rows...)
			original := a.records[1].Detail
			expected := readSweepCSV(t, a.Dir, original)[512]
			recovery := strings.TrimSuffix(original, ".traffic.csv") + ".overlap.traffic.csv"
			if tc == "recovery conflict" {
				if err := os.WriteFile(filepath.Join(a.Dir, recovery), []byte("previous file"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			report, err := a.finishAppReport(0, true)
			if err != nil || report.CSV == "" {
				t.Fatal(report, err)
			}
			if omit := report.IncludedRows; omit == nil || *omit != [2]int64{1, 1024} {
				t.Fatal("incorrect canonical counts", omit)
			}
			links := a.retainedDetails(0)
			if tc == "recovery conflict" {
				if report.CleanupWarning == "" || len(links) != 1 || links[0].Detail != original || links[0].Recovery != "" {
					t.Fatal("should retain the full original", report, links)
				}
				if data, err := a.root.ReadFile(recovery); err != nil || string(data) != "previous file" {
					t.Fatal("unrelated file changed")
				}
				if n := len(readSweepCSV(t, a.Dir, original)); n != 1025 {
					t.Fatal("incomplete original", n)
				}
			} else {
				if report.CleanupWarning != "" || len(links) != 1 || links[0].Detail != recovery || links[0].RecoveryRows != 1 {
					t.Fatal("expected one recovery file", report, links)
				}
				got := readSweepCSV(t, a.Dir, recovery)
				if len(got) != 1 || !reflect.DeepEqual(got[0], expected) {
					t.Fatal("lost or altered overlap", got)
				}
				if _, err := a.root.Stat(original); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("large original remains", err)
				}
				if data, err := a.root.ReadFile(recovery); err == nil {
					if err := os.WriteFile(filepath.Join(a.Dir, recovery), data[:bytes.IndexByte(data, '\n')+1], 0600); err != nil {
						t.Fatal(err)
					}
					if _, _, err := convertSweepFolder(a.Dir); err == nil {
						t.Fatal("accepted a truncated overlap file")
					}
				} else {
					t.Fatal(err)
				}
			}
		})
	}
}
