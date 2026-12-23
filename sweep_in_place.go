package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
)

// A crash after an artifact rename, but before its manifest commit, leaves
// an unindexed file. Do not overwrite an unrelated file at the same path.
func (p *sweepOutput) checkInterruptedOutput(name string) error {
	info, err := p.a.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	digest := func(file string) ([]byte, error) {
		f, err := openSweepInput(p.a.root, file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		h := sha256.New()
		_, err = io.Copy(h, f)
		return h.Sum(nil), err
	}
	got, err := digest(name)
	if err != nil {
		return err
	}
	want, err := digest(p.name)
	if err != nil {
		return err
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("unexpected file %s differs from recovered data; preserve it outside the sweep folder before resuming", name)
	}
	return verifyResumeInput(p.a.root, name, info)
}

// A same-folder resume borrows the old run identity, not the UI session ID:
// all surviving checkpoint archives are bound to this exact inventory and ID.
func (r *sweepResumeInput) continueInPlace() (*sweepArtifacts, error) {
	if r == nil || r.Resume == nil || r.Resume.RunID == "" {
		return nil, errors.New("same-folder resume requires a saved run identity")
	}
	root, err := r.root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	a := &sweepArtifacts{
		Dir: r.root.Name(), root: root, inPlace: true, resume: r.Resume, scope: r.Scope, omissions: r.missing,
		apps: r.Apps, byName: r.shape.byName, start: r.Start, end: r.End, detail: r.Detail, keys: r.Keys,
		records: slices.Clone(r.Directions), appReports: slices.Clone(r.reports),
		pending: map[*sweepOutput]bool{}, checkpointWindows: true,
	}
	ok := false
	defer func() {
		if !ok {
			a.Close()
		}
	}()
	a.unlock, err = acquireSweepLock(root)
	if err != nil {
		return nil, err
	}
	// Discovery can wait for a PCE outage. Recheck both the visible folder
	// and the pinned manifest after acquiring the writer lock.
	id, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if now, e := os.Stat(a.Dir); e != nil || !os.SameFile(id, now) {
		return nil, errors.New("the run folder changed after preview")
	}
	hash := sha256.New()
	if err := decodeResumeFile(root, sweepCoverageName, &savedSweep{}, hash); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != r.ManifestHash {
		return nil, errors.New("the sweep changed since preview; check the folder and preview again")
	}
	if err := a.checkOldSummary(r.Canonical); err != nil {
		return nil, err
	}
	r.shape.start, r.shape.end = r.Start, r.End
	ok = true
	return a, nil
}

func (a *sweepArtifacts) startSweepManifest() error {
	if a.inPlace {
		return nil // do not reset or replace the old manifest during verification
	}
	var err error
	a.unlock, err = acquireSweepLock(a.root)
	if err != nil {
		return err
	}
	return a.writeRunManifest("in progress", "", true)
}

// Validate the files where they live. In particular, don't copy, link or
// rebuild a 100 GB owner file just to mark an application as already done.
func (r *sweepResumeInput) reuseInPlace(ctx context.Context, index int, skip bool) (bool, error) {
	rep := r.reports[index]
	if rep.CSV == "" {
		return false, nil
	}
	for side := range 2 {
		c, err := r.coverage(ctx, 2*index+side)
		if err != nil {
			return false, err
		}
		if c == nil && skip {
			// A graceful stop may have saved just the outbound CSV. A
			// skipped app need not rewrite it unless the other side has
			// additional committed windows that should appear in the report.
			has, err := r.hasSweepCheckpoint(ctx, 2*index+side)
			if err != nil || has {
				return false, err
			}
			continue
		}
		if c == nil || (!skip && (len(c.Missing) > 0 || c.Interruption != "")) {
			return false, nil
		}
	}
	var pair [2]sweepInspectedDirection
	inspectSavedApp(ctx, r, index, pair[:])
	for _, d := range pair {
		if d.Error != "" {
			return false, errors.New(d.Error)
		}
	}
	// The inspection above reads compacted owner reports as traffic inputs.
	// Reports made from retained originals are separate, derived outputs.
	if r.Directions[2*index].DetailInAppReport == "" && r.Directions[2*index+1].DetailInAppReport == "" {
		if err := r.checkDerivedReport(ctx, index); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (r *sweepResumeInput) checkDerivedReport(ctx context.Context, index int) error {
	return r.shape.compareSavedAppReport(ctx, r.root, r.reports[index].CSV, index, r.Directions[2*index], r.Directions[2*index+1])
}

// A compacted app report may be the only copy of BOTH directions. Before
// retiring one, commit its accepted rows as ordinary RC9+ window archives,
// then switch both manifest entries together. A crash on either side of the
// manifest rename leaves a complete recovery source. Only the current app
// needs this handoff; untouched apps never pass through the checkpoint writer.
func (r *sweepResumeInput) prepareInPlaceApp(ctx context.Context, a *sweepArtifacts, index int, skip bool) error {
	first := 2 * index
	rep := r.reports[index]
	old := r.Directions[first : first+2]
	retire := make(map[string]os.FileInfo)
	remember := func(names ...string) error {
		for _, name := range names {
			if name == "" {
				continue
			}
			info, err := a.root.Lstat(name)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("expected regular sweep file %s", name)
			}
			retire[name] = info
		}
		return nil
	}
	if err := remember(rep.CSV); err != nil {
		return err
	}
	if rep.CSV != "" && old[0].DetailInAppReport == "" && old[1].DetailInAppReport == "" {
		if err := r.checkDerivedReport(ctx, index); err != nil {
			return err
		}
	}
	next := [2]sweepDirectionRecord{old[0], old[1]}
	var staged []*sweepDirectionWriter
	// On a normal failure before the manifest swap, discard only this
	// attempt's own checkpoint writes. Never touch pre-existing archives.
	switched := false
	defer func() {
		for _, w := range staged {
			w.closeCheckpoints(!switched)
		}
	}()
	for side, rec := range old {
		slot := first + side
		empty := sweepDirectionRecord{Application: rec.Application, LabelHref: rec.LabelHref, Direction: rec.Direction,
			Status: "not started", ExcludedByFilter: rec.ExcludedByFilter}
		if rec.CSV == "" {
			next[side] = empty // existing ZIPs are adopted directly on begin
			continue
		}
		c, err := r.coverage(ctx, slot)
		if err != nil {
			return err
		}
		if rec.DetailInAppReport == "" && rec.Recovery == "" && (skip || len(c.Missing) == 0) {
			// A standalone direction remains a valid input to the app report.
			if err := r.readDirectionSummary(ctx, slot, nil); err != nil {
				return err
			}
			if r.Detail {
				info, err := a.root.Lstat(rec.Detail)
				if err != nil {
					return err
				}
				if err := r.readDirectionDetail(ctx, slot, nil); err != nil {
					return err
				}
				if a.cleanupDetail {
					if err := a.claimSavedDetail(rec.Detail, info); err != nil {
						return err
					}
				}
			}
			continue
		}
		if err := remember(rec.CSV, rec.Coverage, rec.Detail, rec.Recovery); err != nil {
			return err
		}
		if rec.Detail != "" && rec.Recovery != "" {
			// If a prior cleanup failed, both files can still be indexed.
			// The raw input contains all rows, but verify the redundant file too.
			if err := r.readRecovery(ctx, slot, func([]string) error { return nil }); err != nil {
				return err
			}
		}
		next[side] = empty
		if len(c.Complete)+len(c.Capped) == 0 {
			// seedPublished needs no input rows for an entirely missing
			// range, but we must still verify the files before retirement.
			if err := r.readDirectionSummary(ctx, slot, nil); err != nil {
				return err
			}
			if r.Detail {
				if err := r.readDirectionDetail(ctx, slot, nil); err != nil {
					return err
				}
			}
		}
		w := &sweepDirectionWriter{a: a, slot: slot, record: &empty, edges: make(map[sweepEdge]sweepCounts)}
		staged = append(staged, w)
		if err := r.parkInterruptedStage(ctx, w); err != nil {
			return err
		}
		if err := r.seedPublished(ctx, w, rec); err != nil {
			return err
		}
		if w.record.Rows != rec.Rows || len(w.complete) != len(c.Complete) || len(w.capped) != len(c.Capped) {
			return errors.New("cannot safely reconstruct this partial report in place; use a separate output folder")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for name, info := range retire {
		if err := verifyResumeInput(a.root, name, info); err != nil {
			return err
		}
	}
	a.manifestMu.Lock()
	defer a.manifestMu.Unlock()
	copy(a.records[first:first+2], next[:])
	a.appReports[index] = sweepAppReportRecord{}
	if len(retire) == 0 {
		return nil
	}
	if err := a.writeRunManifest("in progress", "", true); err != nil {
		copy(a.records[first:first+2], old)
		a.appReports[index] = rep
		return err
	}
	switched = true
	if err := a.syncHandoff(nil); err != nil {
		return err
	}
	for name, info := range retire {
		if err := verifyResumeInput(a.root, name, info); err != nil {
			return err
		}
		if err := a.root.Remove(name); err != nil {
			return fmt.Errorf("close files open in other programs and resume this folder: %w", err)
		}
	}
	return nil
}

// A published direction is authoritative until the manifest switch.
// A hard stop during conversion (or the previous writer's cleanup) can
// leave an earlier checkpoint directory beside it. Never mix these with
// new windows, nor erase anything that might be a recovery copy.
func (r *sweepResumeInput) parkInterruptedStage(ctx context.Context, w *sweepDirectionWriter) error {
	name := w.checkpointDir()
	before, err := r.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := inspectCheckpoints(ctx, r, w.slot, &sweepInspectedDirection{}); err != nil {
		return err
	}
	if now, err := r.root.Lstat(name); err != nil || !now.IsDir() || !os.SameFile(before, now) {
		return errors.New("previous checkpoint directory changed; preview again")
	}
	saved := ".interrupted-" + rand.Text() + name
	if err := r.root.Rename(name, saved); err != nil {
		return err
	}
	log.Printf("Preserved checkpoints left beside a published direction as %s", saved)
	return nil
}

func (a *sweepArtifacts) claimSavedDetail(name string, info os.FileInfo) error {
	if err := verifyResumeInput(a.root, name, info); err != nil {
		return err
	}
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	if a.publishedDetail == nil {
		a.publishedDetail = make(map[string]os.FileInfo)
	}
	a.publishedDetail[name] = info
	return nil
}
