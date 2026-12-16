package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Hints for choosing which remaining work to defer. Only published
// directional coverage contributes counts. Opening thousands of checkpoint
// archives or reading gigabytes of traffic during preview would defeat the
// purpose; seedDirection verifies those files before consuming anything.
type sweepSkipCandidate struct {
	App            string `json:"app"`
	LabelHref      string `json:"label_href"`
	Started        bool   `json:"started"`
	HasCheckpoints bool   `json:"has_checkpoints"`
	Complete       int    `json:"complete_windows"`
	Capped         int    `json:"capped_windows"`
}

// A nil selection requests the preview list. On submission validate exact
// hrefs again against the pinned manifest, never names or positions.
func (r *sweepResumeInput) skippableApps(ctx context.Context, selected []string) ([]sweepSkipCandidate, error) {
	wanted := make(map[string]bool, len(selected))
	for _, href := range selected {
		if strings.TrimSpace(href) == "" || wanted[href] {
			return nil, errors.New("select each unfinished application at most once")
		}
		wanted[href] = true
	}
	out := make([]sweepSkipCandidate, 0)
	for i, app := range r.Apps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if selected != nil && !wanted[app.Href] {
			continue
		}
		pair := r.Directions[2*i : 2*i+2]
		if (pair[0].ExcludedByFilter || pair[0].Status == "complete") && (pair[1].ExcludedByFilter || pair[1].Status == "complete") {
			continue
		}
		c := sweepSkipCandidate{App: app.Value, LabelHref: app.Href}
		unfinished := false
		for side, rec := range pair {
			if rec.ExcludedByFilter {
				continue
			}
			slot := 2*i + side
			if rec.CSV != "" {
				cov, err := r.coverage(ctx, slot)
				if err != nil {
					return nil, fmt.Errorf("%s (%s): %w", app.Value, rec.Direction, err)
				}
				c.Started = true
				c.Complete += len(cov.Complete)
				c.Capped += len(cov.Capped)
				// A terminal five-minute cap stays partial but is *not* a
				// missing window. A fully saved capped pair needs no PCE work.
				unfinished = unfinished || len(cov.Missing) > 0
				continue
			}
			unfinished = true
			if selected == nil && r.Resume != nil && !c.HasCheckpoints {
				has, err := r.hasSweepCheckpoint(ctx, slot)
				if err != nil {
					return nil, fmt.Errorf("%s (%s): %w", app.Value, rec.Direction, err)
				}
				c.HasCheckpoints = has
				c.Started = c.Started || has || rec.Status != "not started"
			}
		}
		if unfinished {
			out = append(out, c)
		}
	}
	if selected != nil && len(out) != len(selected) {
		return nil, errors.New("a selected application is unknown or has no unfinished traffic queries; preview the saved sweep again")
	}
	return out, nil
}

func (r *sweepResumeInput) hasSweepCheckpoint(ctx context.Context, slot int) (bool, error) {
	w := sweepDirectionWriter{slot: slot, record: &r.Directions[slot]}
	name := w.checkpointDir()
	info, err := r.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, errors.New("unexpected checkpoint directory")
	}
	d, err := r.root.Open(name)
	if err != nil {
		return false, err
	}
	defer d.Close()
	if actual, err := d.Stat(); err != nil || !os.SameFile(info, actual) {
		return false, errors.New("checkpoint directory changed during preview")
	}
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		entries, err := d.ReadDir(16)
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), "leaf-") && strings.HasSuffix(entry.Name(), ".zip") {
				return true, nil
			}
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}
