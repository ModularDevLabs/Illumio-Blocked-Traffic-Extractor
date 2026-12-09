package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Finish the directional files and v1 manifest only, as standalone RC6
// did. No per-app handoff CSV or new manifest field is needed as input.
func legacySweepForConversion(t *testing.T, detail, sourceOnly bool) *sweepArtifacts {
	t.Helper()
	a, win := handoffFixture(t, detail, "Alpha")
	out := testSweepFlow("Alpha", "Beta", 17, win)
	self := testSweepFlow("Alpha", "Alpha", 10, win)
	in := testSweepFlow("Gamma", "Alpha", 7, win)
	handoffDirection(t, a, win, "source", true, out, self)
	if !sourceOnly {
		handoffDirection(t, a, win, "destination", true, in, self)
	}
	if _, err := a.finishRun(); err != nil {
		t.Fatal(err)
	}
	return a
}

func conversionInputBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte)
	for _, entry := range entries {
		if !entry.IsDir() {
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = data
		}
	}
	return files
}

func TestConvertSweepFolderMatchesLiveAppCSV(t *testing.T) {
	for _, tc := range []struct {
		format  string
		detail  bool
		partial bool
	}{
		{"traffic", true, false}, {"dependencies", false, false}, {"traffic", true, true},
	} {
		suffix := ""
		if tc.partial {
			suffix = "_PARTIAL"
		}
		t.Run(tc.format+suffix, func(t *testing.T) {
			legacy := legacySweepForConversion(t, tc.detail, tc.partial)
			live := legacySweepForConversion(t, tc.detail, tc.partial)
			file, err := live.writeAppReport(0, live.records[0], live.records[1])
			if err != nil || file != "000001-Alpha-"+tc.format+suffix+".csv" {
				t.Fatalf("live filename: %s %v", file, err)
			}
			want, err := os.ReadFile(filepath.Join(live.Dir, file))
			if err != nil {
				t.Fatal(err)
			}
			// A previous operator file with this name must not be replaced.
			if err := os.WriteFile(filepath.Join(legacy.Dir, file), []byte("do not overwrite"), 0600); err != nil {
				t.Fatal(err)
			}
			originals := conversionInputBytes(t, legacy.Dir)
			if bytes.Contains(originals[sweepCoverageName], []byte(`"app_reports"`)) {
				t.Fatal("fixture should match a pre-handoff manifest")
			}
			if tc.detail && !bytes.Contains(want, []byte("Src bu")) {
				t.Fatal("fixture is missing its custom label dimension")
			}
			for range 2 {
				dir, n, err := convertSweepFolder(legacy.Dir)
				if err != nil || n != 1 || dir == "" || filepath.Clean(dir) == filepath.Clean(legacy.Dir) {
					t.Fatalf("conversion result: dir=%q count=%d err=%v", dir, n, err)
				}
				got, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("offline %s differs from live per-app CSV: %v\n%s", file, err, got)
				}
			}
			for name, data := range originals {
				got, err := os.ReadFile(filepath.Join(legacy.Dir, name))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("original file %s changed: %v", name, err)
				}
			}
		})
	}
}

func TestConvertSweepFolderRejectsUnusableInputs(t *testing.T) {
	for _, tc := range []string{"missing", "escape"} {
		t.Run(tc, func(t *testing.T) {
			a := legacySweepForConversion(t, true, false)
			before := conversionInputBytes(t, a.Dir)
			var manifest map[string]any
			if err := json.Unmarshal(before[sweepCoverageName], &manifest); err != nil {
				t.Fatal(err)
			}
			src := manifest["directions"].([]any)[0].(map[string]any)
			original := src["detail"].(string)
			if tc == "missing" {
				// Referenced by the manifest but not present on disk.
				if err := os.Remove(filepath.Join(a.Dir, original)); err != nil {
					t.Fatal(err)
				}
			} else {
				// The outside file is valid CSV. A failure cannot be due only
				// to a missing file or a malformed header.
				if err := os.WriteFile(filepath.Join(filepath.Dir(a.Dir), "unrelated.csv"), before[original], 0600); err != nil {
					t.Fatal(err)
				}
				src["detail"] = "../unrelated.csv"
				data, err := json.Marshal(manifest)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(a.Dir, sweepCoverageName), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := convertSweepFolder(a.Dir); err == nil {
				t.Fatal("conversion reported success for " + tc)
			}
			for name := range conversionInputBytes(t, a.Dir) {
				if strings.HasPrefix(name, ".pending-") {
					t.Fatal("unfinished file left among input files:", name)
				}
			}
		})
	}
}

func TestConvertSweepFolderKeepsDistinctLabelsAndSkipsUnstartedApps(t *testing.T) {
	a, win := handoffFixture(t, true, "Alpha", "Alpha", "Unstarted")
	for i := range 2 {
		for _, axis := range []string{"source", "destination"} {
			w := a.beginDirection(i, axis)
			if err := w.commit(win, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := w.finish(nil, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := a.finishRun(); err != nil {
		t.Fatal(err)
	}
	dir, n, err := convertSweepFolder(a.Dir)
	if err != nil || n != 2 {
		t.Fatalf("expected two distinct label exports, got %d (%v)", n, err)
	}
	files := conversionInputBytes(t, dir)
	for _, name := range []string{"000001-Alpha-traffic.csv", "000002-Alpha-traffic.csv"} {
		if len(files[name]) == 0 {
			t.Fatalf("missing header-only report %s", name)
		}
	}
	for name := range files {
		if strings.Contains(name, "Unstarted") {
			t.Fatalf("unstarted label reported: %s", name)
		}
	}
}
