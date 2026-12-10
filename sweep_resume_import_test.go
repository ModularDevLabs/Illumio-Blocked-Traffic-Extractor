package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

func makeRC8ResumePair(t *testing.T, detail, cleanup, withCap bool) *sweepArtifacts {
	t.Helper()
	old, win := handoffFixture(t, detail, "Payments", "Database")
	old.cleanupDetail = cleanup && detail
	for _, side := range []string{sweepSource, sweepDestination} {
		w := old.beginDirection(0, side)
		first := win
		if withCap {
			first.EndExclusive = first.Start.Add(sweepMinWindow)
			first.RetainedRows, first.Matches, first.Available, first.Reason = 1, 220000, 1, "capped at five-minute floor"
		}
		flow := testSweepFlow("Payments", "Payments", 50, first)
		if err := w.commit(first, []illumio.TrafficFlow{flow}); err != nil {
			t.Fatal(err)
		}
		if withCap {
			rest := ExtractionWindow{Start: first.EndExclusive, EndExclusive: win.EndExclusive}
			if err := w.commit(rest, nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := w.finish(nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.finishAppReport(0, true); err != nil {
		t.Fatal(err)
	}
	return old
}

func TestRC8SweepResumeImportsOwnerAndAcceptedCapsWithoutTraffic(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		detail, cleanup, cap bool
	}{
		{"summary", false, false, false}, {"uncleaned detail", true, false, false},
		{"compacted with internal overlap", true, true, false}, {"compacted with accepted floor caps", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := makeRC8ResumePair(t, tc.detail, tc.cleanup, tc.cap)
			if tc.cleanup {
				// Copy the original CSV bytes, including record separators.
				name := old.appReports[0].CSV
				body, err := old.root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err = old.root.WriteFile(name, bytes.ReplaceAll(body, []byte("\n"), []byte("\r\n")), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := old.root.ReadFile(sweepCoverageName)
			if err != nil {
				t.Fatal(err)
			}
			r, err := openSweepResume(old.Dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if r.Candidates != 2 || len(r.Apps) != 2 || r.Detail != tc.detail || len(r.ManifestHash) != 64 || !r.DetailKnown {
				t.Fatalf("wrong inferred settings: %+v", r)
			}
			fresh, err := newSweepArtifacts(filepath.Dir(old.Dir), r.Apps, r.Start, r.End, r.Detail, r.Keys...)
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			fresh.cleanupDetail = r.Detail
			ok, err := r.importFinishedApp(t.Context(), fresh, 0)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			if ok, err := r.importFinishedApp(t.Context(), fresh, 1); err != nil || ok {
				t.Fatal("unstarted app imported", err)
			}
			check := func(name string) {
				t.Helper()
				newBytes, e := fresh.root.ReadFile(name)
				if e != nil {
					t.Fatal(e)
				}
				oldBytes, e := old.root.ReadFile(name)
				if e != nil {
					t.Fatal(e)
				}
				if !bytes.Equal(oldBytes, newBytes) {
					t.Fatalf("%s contents changed", name)
				}
				s1, _ := old.root.Stat(name)
				s2, _ := fresh.root.Stat(name)
				if os.SameFile(s1, s2) {
					t.Fatal("resume wrote a hardlink to source")
				}
			}
			check(old.appReports[0].CSV)
			for i := 0; i < 2; i++ {
				check(old.records[i].CSV)
				if old.records[i].Recovery != "" {
					check(old.records[i].Recovery)
				}
				if old.records[i].Status != fresh.records[i].Status {
					t.Fatal("changed coverage")
				}
			}
			if after, e := old.root.ReadFile(sweepCoverageName); e != nil || !bytes.Equal(before, after) {
				t.Fatal("resume modified original")
			}
			// Re-importing later must see a complete index, not .pending-* files.
			next, e := openSweepResume(fresh.Dir)
			if e != nil {
				t.Fatal(e)
			}
			defer next.Close()
			if next.reports[0].CSV != r.reports[0].CSV || next.Candidates != 2 {
				t.Fatal("resumed folder is not self-contained")
			}
		})
	}
}

func TestRC8SweepResumeRejectsInconsistentCoverageOrTraffic(t *testing.T) {
	for _, bad := range []string{"window gap", "overlap", "owner truncation", "unsafe owner path", "missing recovery", "row outside coverage", "missing manifest"} {
		t.Run(bad, func(t *testing.T) {
			old := makeRC8ResumePair(t, true, true, false)
			rec := old.records[0]
			patch := func(name string, edit func([]byte) []byte) {
				t.Helper()
				b, e := old.root.ReadFile(name)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(old.Dir, name), edit(b), 0600); e != nil {
					t.Fatal(e)
				}
			}
			switch bad {
			case "window gap", "overlap":
				patch(rec.Coverage, func(b []byte) []byte {
					var c sweepResumeCoverage
					if e := json.Unmarshal(b, &c); e != nil {
						t.Fatal(e)
					}
					if bad == "window gap" {
						c.Complete[0].Start = c.Complete[0].Start.Add(sweepMinWindow)
					} else {
						c.Missing = append(c.Missing, ExtractionWindow{Start: c.Complete[0].Start, EndExclusive: c.Complete[0].EndExclusive, Reason: "duplicate"})
					}
					b, e := json.Marshal(c)
					if e != nil {
						t.Fatal(e)
					}
					return b
				})
			case "owner truncation":
				patch(old.appReports[0].CSV, func(b []byte) []byte { return b[:bytes.IndexByte(b, '\n')+1] })
			case "unsafe owner path":
				patch(sweepCoverageName, func(b []byte) []byte {
					return bytes.ReplaceAll(b, []byte(old.appReports[0].CSV), []byte("../outside.csv"))
				})
			case "missing recovery":
				if e := old.root.Remove(old.records[1].Recovery); e != nil {
					t.Fatal(e)
				}
			case "row outside coverage":
				patch(old.appReports[0].CSV, func(b []byte) []byte {
					return bytes.ReplaceAll(b, []byte("2026-01-31T00:00:00Z"), []byte("2026-02-20T00:00:00Z"))
				})
			case "missing manifest":
				if e := old.root.Remove(sweepCoverageName); e != nil {
					t.Fatal(e)
				}
			}
			r, e := openSweepResume(old.Dir)
			if e != nil {
				return
			}
			defer r.Close()
			dst, e := newSweepArtifacts(t.TempDir(), r.Apps, r.Start, r.End, true, r.Keys...)
			if e != nil {
				t.Fatal(e)
			}
			defer dst.Close()
			dst.cleanupDetail = true
			ok, e := r.importFinishedApp(t.Context(), dst, 0)
			if ok || e == nil {
				t.Fatal("did not reject corrupt artifact", bad)
			}
			if dst.records[0].CSV != "" || dst.appReports[0].CSV != "" {
				t.Fatal("unverified traffic advertised as reusable")
			}
		})
	}
}

func TestRC8ResumeReconstructsDirectionRowsFromCompactedReport(t *testing.T) {
	old := makeRC8ResumePair(t, true, true, false)
	r, e := openSweepResume(old.Dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	for slot, rec := range r.Directions[:2] {
		if rec.Detail != "" || rec.DetailInAppReport == "" {
			t.Fatal("fixture not cleaned")
		}
		var ports []string
		if err := r.readDirectionDetail(t.Context(), slot, func(row []string) error { ports = append(ports, row[5]); return nil }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ports, []string{"9300"}) {
			t.Fatal("missing data for side", slot, ports)
		}
	}
}

func TestRC8ResumeIgnoresAnonymousPendingOnCrash(t *testing.T) {
	a, _ := handoffFixture(t, true, "Payments")
	if err := os.WriteFile(filepath.Join(a.Dir, ".pending-unknown"), []byte("not a checkpoint"), 0600); err != nil {
		t.Fatal(err)
	}
	r, e := openSweepResume(a.Dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if r.Candidates != 0 || r.DetailKnown || r.Resume != nil || len(r.Apps) != 1 {
		t.Fatalf("unexpected legacy inference: %+v", r)
	}
	for i := range r.Directions {
		c, e := r.coverage(t.Context(), i)
		if e != nil || c != nil {
			t.Fatal(i, c, e)
		}
	}
}

func TestResumePortableBindingMatchesCSVSchema(t *testing.T) {
	a := makeRC8ResumePair(t, true, false, false)
	// A signed-in profile/PCE is validated by the manager. The importer alone
	// must reject a schema binding that disagrees with on-disk traffic detail.
	manifest, e := a.root.ReadFile(sweepCoverageName)
	if e != nil {
		t.Fatal(e)
	}
	var m map[string]any
	if e := json.Unmarshal(manifest, &m); e != nil {
		t.Fatal(e)
	}
	m["resume"] = sweepResumeBinding{Detail: true, Keys: []string{"app", "wrong"}}
	if e = a.writeJSON(sweepCoverageName, m, true); e != nil {
		t.Fatal(e)
	}
	if r, e := openSweepResume(a.Dir); e == nil {
		r.Close()
		t.Fatal("accepted conflicting shape")
	} else if !strings.Contains(e.Error(), "columns") {
		t.Fatal(e)
	}
}
