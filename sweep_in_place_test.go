package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func openInPlaceTest(t *testing.T, dir string) (*sweepResumeInput, *sweepArtifacts) {
	t.Helper()
	r, err := openSweepResume(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	a, err := r.continueInPlace()
	if err != nil {
		t.Fatal(err)
	}
	a.cleanupDetail = a.detail
	t.Cleanup(a.Close)
	return r, a
}

func TestInPlaceAppHandoffFullDisk(t *testing.T) {
	for _, fail := range []string{".zip", sweepCoverageName} {
		t.Run(fail, func(t *testing.T) {
			prev, span := checkpointFixture(t, true)
			prev.cleanupDetail = true
			handoffDirection(t, prev, span, sweepSource, false, testSweepFlow("App", "App", 31, span))
			handoffDirection(t, prev, span, sweepDestination, true, testSweepFlow("App", "App", 37, span))
			rep, err := prev.finishAppReport(0, true)
			if err != nil || prev.records[0].Recovery == "" {
				t.Fatal(rep, err)
			}
			before, err := prev.root.ReadFile(sweepCoverageName)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			r, a := openInPlaceTest(t, prev.Dir)
			a.syncOutput = diskFullOn(func(name string) bool { return strings.HasSuffix(name, fail) })
			if err := r.prepareInPlaceApp(ctx, a, 0, false); !isSweepDiskFull(err) {
				t.Fatal("did not fail before handoff", err)
			}
			after, err := prev.root.ReadFile(sweepCoverageName)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failed preparation changed original manifest")
			}
			if ok, err := r.reuseInPlace(ctx, 0, true); !ok || err != nil {
				t.Fatal("failed preparation damaged old reports", err)
			}
			a.syncOutput = nil
			if err := r.prepareInPlaceApp(ctx, a, 0, false); err != nil {
				t.Fatal(err)
			}
			a.Close()
			// Restart immediately after handoff, before either worker runs.
			again, next := openInPlaceTest(t, prev.Dir)
			for side, axis := range []string{sweepSource, sweepDestination} {
				w := next.beginDirection(0, axis)
				gaps, err := again.seedDirection(ctx, w)
				if err != nil || w.record.Rows != 1 || len(w.complete) != 1 ||
					(side == 0 && (len(gaps) == 0 || !gaps[0].Start.Equal(span.Start.Add(sweepMinWindow)))) ||
					(side == 1 && len(gaps) != 0) {
					t.Fatal(axis, w.record, gaps, err)
				}
				w.abort()
			}
		})
	}
}

func TestInPlaceOrphanAfterDiskFull(t *testing.T) {
	old, span := checkpointFixture(t, true)
	old.cleanupDetail = true
	w := old.beginDirection(0, sweepSource)
	commitWindow(t, w, span, testSweepFlow("App", "Peer", 12, span))
	old.syncOutput = diskFullOn(func(name string) bool { return name == sweepCoverageName })
	if _, err := w.finish(nil, nil); !isSweepDiskFull(err) {
		t.Fatal(err)
	}
	r, a := openInPlaceTest(t, old.Dir)
	if err := r.prepareInPlaceApp(t.Context(), a, 0, false); err != nil {
		t.Fatal(err)
	}
	n := a.beginDirection(0, sweepSource)
	gaps, err := r.seedDirection(t.Context(), n)
	if err != nil || len(gaps) != 0 || n.record.Rows != 1 {
		t.Fatal(gaps, err)
	}
	if _, err := n.finish(nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestInPlaceRejectChangedManifestAndUnknownOutput(t *testing.T) {
	old, _ := checkpointFixture(t, true)
	r, a := openInPlaceTest(t, old.Dir)
	name := "000001-App-source_PARTIAL.csv"
	f, err := a.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("unrelated")
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	w := a.beginDirection(0, sweepSource)
	if _, err := w.finish(nil, nil); err == nil {
		t.Fatal("unexpected file overwritten")
	}
	if data, err := a.root.ReadFile(name); err != nil || string(data) != "unrelated" {
		t.Fatal(string(data), err)
	}
	a.Close()
	if err := old.writeRunManifest("partial", "", true); err != nil {
		t.Fatal(err)
	}
	if stale, err := r.continueInPlace(); err == nil {
		stale.Close()
		t.Fatal("manifest changed between preview and lock")
	}
}
