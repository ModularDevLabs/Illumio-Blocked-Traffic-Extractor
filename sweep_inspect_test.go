package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func inspectFileSnapshot(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	ret := map[string][32]byte{}
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			ret[p] = [32]byte{}
			return nil
		}
		b, e := os.ReadFile(filepath.Join(dir, p))
		if e != nil {
			return e
		}
		ret[p] = sha256.Sum256(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

func TestInspectCompactedRC8AndPending(t *testing.T) {
	a := makeRC8ResumePair(t, true, true, true)
	data := []byte("old intermediate is neither validated nor useful coverage")
	if err := a.root.WriteFile(".pending-uncommitted", data, 0600); err != nil {
		t.Fatal(err)
	}
	before := inspectFileSnapshot(t, a.Dir)
	v, err := inspectSavedSweepRoot(t.Context(), a.root)
	if err != nil {
		t.Fatal(err)
	}
	if v.PendingFiles != 1 || v.PendingBytes != int64(len(data)) || v.Apps != 2 || !v.Legacy || v.ResumeWarning != "" || v.PlanID == "" {
		t.Fatalf("bad inspection: %+v", v)
	}
	for i, d := range v.Directions {
		if d.Error != "" {
			t.Fatal(d)
		}
		if i < 2 && (len(d.Complete) != 1 || len(d.Capped) != 1 || d.Rows != 1 || d.Source != "finalized") {
			t.Fatal(d)
		}
		if i >= 2 && (d.Source != "none" || len(d.Complete)+len(d.Capped) != 0) {
			t.Fatal(d)
		}
	}
	if !reflect.DeepEqual(before, inspectFileSnapshot(t, a.Dir)) {
		t.Fatal("inspection changed the run")
	}
	b, err := a.root.ReadFile(a.appReports[0].CSV)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.root.WriteFile(a.appReports[0].CSV, b[:bytes.IndexByte(b, '\n')+1], 0600); err != nil {
		t.Fatal(err)
	}
	v, err = inspectSavedSweep(t.Context(), a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range v.Directions[:2] {
		if d.Error == "" || len(d.Complete)+len(d.Capped) > 0 {
			t.Fatal("credited truncated owner CSV", d)
		}
	}
}

func TestInspectCommittedCheckpointsWithoutPublishingFiles(t *testing.T) {
	a, span := checkpointFixture(t, true)
	w := a.beginDirection(0, sweepSource)
	left := ExtractionWindow{Start: span.Start, EndExclusive: span.Start.Add(sweepMaxWindow / 2)}
	commitWindow(t, w, left, testSweepFlow("App", "Peer", 43, left))
	win := ExtractionWindow{Start: left.EndExclusive, EndExclusive: left.EndExclusive.Add(sweepMinWindow), Reason: "capped", RetainedRows: 1}
	commitWindow(t, w, win, testSweepFlow("App", "Peer", 17, win))
	file := w.checkpoints.commits[0].name
	w.closeCheckpoints(false)
	if err := a.root.WriteFile(filepath.Join(w.checkpointDir(), ".pending-test"), []byte("not a valid zip"), 0600); err != nil {
		t.Fatal(err)
	}
	before := inspectFileSnapshot(t, a.Dir)
	v, err := inspectSavedSweep(t.Context(), a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	d := v.Directions[0]
	if d.Source != "checkpoint" || d.Error != "" || len(d.Complete) != 1 || len(d.Capped) != 1 || d.Rows != 2 || v.Legacy || v.OrgID != "1" || v.ResumeWarning != "" || v.PlanID == "" {
		t.Fatal(v, d)
	}
	if !reflect.DeepEqual(before, inspectFileSnapshot(t, a.Dir)) {
		t.Fatal("checkpoint inspection wrote to source")
	}
	p := filepath.Join(w.checkpointDir(), file)
	if err := a.root.WriteFile(p, []byte("out of space"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err = inspectSavedSweep(t.Context(), a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if d := v.Directions[0]; d.Error == "" || len(d.Complete)+len(d.Capped) != 0 || d.Rows != 0 {
		t.Fatal("counted corrupt checkpoint as recovered", d)
	}
}

func TestInspectPlanComparabilityAndCancel(t *testing.T) {
	legacy := makeRC8ResumePair(t, false, false, false)
	a, err := inspectSavedSweep(t.Context(), legacy.Dir)
	if err != nil {
		t.Fatal(err)
	}
	legacy.resume = newSweepResumeBinding(Config{PCEURL: "https://pce.test", OrgID: "1"}, appSweepRequest{Profile: "test", Detail: false}, legacy.keys, sweepExclusions{})
	if err := legacy.writeRunManifest("in progress", "", true); err != nil {
		t.Fatal(err)
	}
	b, err := inspectSavedSweep(t.Context(), legacy.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.PlanID == "" || a.PlanID != b.PlanID || !a.Legacy || b.Legacy {
		t.Fatal(a, b)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := inspectSavedSweep(ctx, legacy.Dir); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
