package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Keep missing files separate from endpoint exclusions and saved coverage.
// A skipped app can still appear as a peer in another app's verified data.
type sweepMissingApp struct {
	Application string   `json:"application"`
	Files       []string `json:"missing_files"`
}

// Check only the filenames validated by openSweepResumeRoot, not the raw
// directional files intentionally removed when owner reports were compacted.
// This is metadata-only, even for very large saved sweeps. Never treat an
// access error, unsafe file type or corrupt data as evidence a file is absent.
func (r *sweepResumeInput) checkSavedFiles(ctx context.Context) error {
	r.missing = nil
	r.Candidates = 0
	for i, app := range r.Apps {
		if err := ctx.Err(); err != nil {
			return err
		}
		var missing []string
		published := 0
		names := []string{r.reports[i].CSV}
		for _, rec := range r.Directions[2*i : 2*i+2] {
			if rec.CSV != "" {
				published++
				names = append(names, rec.Coverage, rec.CSV, rec.Detail, rec.Recovery)
			}
		}
		// DetailInAppReport is validated to be the same file as reports[i].CSV.
		for _, name := range names {
			if name == "" {
				continue
			}
			info, err := r.root.Lstat(name)
			switch {
			case errors.Is(err, os.ErrNotExist):
				missing = append(missing, name)
			case err != nil:
				return fmt.Errorf("checking %s: %w", name, err)
			case !info.Mode().IsRegular():
				return fmt.Errorf("%s is not a regular sweep file", name)
			}
		}
		if len(missing) == 0 {
			r.Candidates += published
			continue
		}
		if r.missing == nil {
			r.missing = make(map[string]sweepMissingApp)
		}
		r.missing[app.Href] = sweepMissingApp{Application: app.Value, Files: missing}
	}
	return nil
}

func (r *sweepResumeInput) requireMissingAppSkips(selected []string) error {
	for href, app := range r.missing {
		if !slices.Contains(selected, href) {
			return fmt.Errorf("%s (%s) is missing %s. Restore the file(s) and preview again, or explicitly skip this application to continue without its unverified results", app.Application, href, strings.Join(app.Files, ", "))
		}
	}
	return nil
}

// Hints for choosing which remaining work to defer. Only published
// directional coverage contributes counts. Opening thousands of checkpoint
// archives or reading gigabytes of traffic during preview would defeat the
// purpose; seedDirection verifies those files before consuming anything.
type sweepSkipCandidate struct {
	App            string   `json:"app"`
	LabelHref      string   `json:"label_href"`
	Started        bool     `json:"started"`
	HasCheckpoints bool     `json:"has_checkpoints"`
	Complete       int      `json:"complete_windows"`
	Capped         int      `json:"capped_windows"`
	MissingFiles   []string `json:"missing_files,omitempty"`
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
		if missing, ok := r.missing[app.Href]; ok {
			// Even a formerly complete app can lose a file. Do not credit
			// unverifiable rows or require the missing coverage file to skip.
			out = append(out, sweepSkipCandidate{App: app.Value, LabelHref: app.Href, Started: true, MissingFiles: missing.Files})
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
