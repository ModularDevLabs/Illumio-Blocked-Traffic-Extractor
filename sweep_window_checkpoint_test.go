package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func checkpointFixture(t *testing.T, detail bool) (*sweepArtifacts, ExtractionWindow) {
	t.Helper()
	a, win := handoffFixture(t, detail, "App", "Peer")
	a.checkpointWindows = true
	a.resume = newSweepResumeBinding(Config{PCEURL: "https://example.test", OrgID: "1"}, appSweepRequest{Profile: "fixture", Detail: detail}, a.keys, sweepExclusions{})
	if err := a.writeRunManifest("in progress", "", true); err != nil {
		t.Fatal(err)
	}
	return a, win
}

func commitWindow(t *testing.T, w *sweepDirectionWriter, v ExtractionWindow, rows ...illumio.TrafficFlow) {
	t.Helper()
	if err := w.commit(v, rows); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointHardRestartAndLegacyStop(t *testing.T) {
	for _, detail := range []bool{false, true} {
		for _, mode := range []string{"RC8-stop", "RC9-kill"} {
			t.Run(mode+map[bool]string{true: "-detail", false: "-summary"}[detail], func(t *testing.T) {
				var prev *sweepArtifacts
				var span ExtractionWindow
				if mode == "RC8-stop" {
					prev, span = handoffFixture(t, detail, "App", "Peer")
				} else {
					prev, span = checkpointFixture(t, detail)
				}
				s := span.Start
				left := ExtractionWindow{Start: s, EndExclusive: s.Add(sweepMinWindow)}
				empty := ExtractionWindow{Start: left.EndExclusive, EndExclusive: s.Add(2 * sweepMinWindow)}
				cap := ExtractionWindow{Start: empty.EndExclusive, EndExclusive: s.Add(3 * sweepMinWindow), Reason: "fixture capped", RetainedRows: 1, Matches: 220000, Available: 1}
				w := prev.beginDirection(0, sweepSource)
				out := testSweepFlow("App", "Peer", 321, left)
				out.ProcessName = "=multi,\nline"
				out.DstFQDN = "example.test"
				crow := testSweepFlow("App", "Peer", 987, cap)
				commitWindow(t, w, left, out)
				commitWindow(t, w, empty)
				commitWindow(t, w, cap, crow)
				if mode == "RC8-stop" {
					if _, err := w.finish([]ExtractionWindow{{Start: cap.EndExclusive, EndExclusive: span.EndExclusive, Reason: "stopped"}}, context.Canceled); err != nil {
						t.Fatal(err)
					}
				} else {
					// No call to w.finish, no direction files or updated manifest.
					// A killed writer can leave an arbitrary uncommitted tempfile.
					if err := os.WriteFile(filepath.Join(prev.Dir, w.checkpointDir(), ".pending-unfinished"), []byte("half a row"), 0600); err != nil {
						t.Fatal(err)
					}
					w.closeCheckpoints(false)
				}
				input, err := openSweepResume(prev.Dir)
				if err != nil {
					t.Fatal(err)
				}
				defer input.root.Close()
				next, _ := checkpointFixture(t, detail)
				nw := next.beginDirection(0, sweepSource)
				gaps, err := input.seedDirection(t.Context(), nw)
				if err != nil {
					t.Fatal(err)
				}
				if len(nw.complete) != 2 || len(nw.capped) != 1 || nw.record.Rows != 2 || len(gaps) == 0 {
					t.Fatal(nw.record, nw.complete, nw.capped, gaps)
				}
				base, _ := handoffFixture(t, detail, "App", "Peer")
				bw := base.beginDirection(0, sweepSource)
				commitWindow(t, bw, left, out)
				commitWindow(t, bw, empty)
				commitWindow(t, bw, cap, crow)
				cursor := cap.EndExclusive
				for _, g := range gaps {
					if !g.Start.Equal(cursor) {
						t.Fatal("retried or omitted saved interval", g, cursor)
					}
					row := testSweepFlow("App", "Peer", 11, g)
					commitWindow(t, nw, g, row)
					commitWindow(t, bw, g, row)
					cursor = g.EndExclusive
				}
				if cursor != span.EndExclusive {
					t.Fatal("tail not covered", cursor)
				}
				nf, err := nw.finish(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				bf, err := bw.finish(nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, pair := range [][2]string{{bf.CSV, nf.CSV}, {bf.Detail, nf.Detail}} {
					if pair[0] == "" {
						continue
					}
					orig, err := base.root.ReadFile(pair[0])
					if err != nil {
						t.Fatal(err)
					}
					got, err := next.root.ReadFile(pair[1])
					if err != nil || !bytes.Equal(orig, got) {
						t.Fatalf("legacy/uninterrupted and resumed CSV differ: %v", err)
					}
				}
				if stat, err := next.root.Lstat(nw.checkpointDir()); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("checkpoint dir not cleaned", stat, err)
				}
			})
		}
	}
}

func TestCheckpointFailureAndUnexpectedInterval(t *testing.T) {
	for _, tc := range []string{"corrupt", "cross-run", "renamed", "overlap"} {
		t.Run(tc, func(t *testing.T) {
			a, span := checkpointFixture(t, true)
			w := a.beginDirection(0, sweepDestination)
			first := ExtractionWindow{Start: span.Start, EndExclusive: span.Start.Add(sweepMinWindow)}
			commitWindow(t, w, first, testSweepFlow("Peer", "App", 9, first))
			file := w.checkpoints.commits[0].name
			if tc == "overlap" {
				commitWindow(t, w, span)
			}
			w.closeCheckpoints(false)
			dir := filepath.Join(a.Dir, w.checkpointDir())
			switch tc {
			case "corrupt":
				if err := os.WriteFile(filepath.Join(dir, file), []byte("truncated"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cross-run":
				a.resume.RunID = "unrelated"
				if err := a.writeRunManifest("in progress", "", true); err != nil {
					t.Fatal(err)
				}
			case "renamed":
				if err := os.Rename(filepath.Join(dir, file), filepath.Join(dir, "leaf-123-456.zip")); err != nil {
					t.Fatal(err)
				}
			}
			orig, err := openSweepResume(a.Dir)
			if err != nil {
				t.Fatal(err)
			}
			defer orig.root.Close()
			next, _ := checkpointFixture(t, true)
			nw := next.beginDirection(0, sweepDestination)
			if _, err = orig.seedDirection(t.Context(), nw); err == nil {
				t.Fatal("trusted invalid checkpoint")
			}
			nw.abort()
			if _, err := os.Stat(dir); err != nil {
				t.Fatal("modified old run", err)
			}
		})
	}
}

func TestRemainingSweepWindowsPreservesOriginalSplitTree(t *testing.T) {
	start := sweepTestStart
	end := start.Add(7 * sweepMinWindow)
	// 7 bins split into 3 + 4, then the right half into 2+2.
	first := ExtractionWindow{Start: start, EndExclusive: start.Add(3 * sweepMinWindow)}
	last := ExtractionWindow{Start: start.Add(5 * sweepMinWindow), EndExclusive: end}
	got, err := remainingSweepWindows(start, end, []ExtractionWindow{first, last}, nil)
	if err != nil || !reflect.DeepEqual(got, []ExtractionWindow{{Start: first.EndExclusive, EndExclusive: last.Start}}) {
		t.Fatalf("wrong gap: %v %v", got, err)
	}
	if _, err = remainingSweepWindows(start, end, slices.Repeat([]ExtractionWindow{first}, 2), nil); err == nil {
		t.Fatal("accepted duplicate")
	}
	tail := ExtractionWindow{Start: end, EndExclusive: end.Add(time.Hour)}
	if _, err = remainingSweepWindows(start, end, []ExtractionWindow{tail}, nil); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatal(err)
	}
}
