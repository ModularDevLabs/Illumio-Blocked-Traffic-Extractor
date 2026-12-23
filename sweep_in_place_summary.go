package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
)

const (
	fullSweepSummary    = "dependencies.csv"
	partialSweepSummary = "dependencies_PARTIAL.csv"
)

func isSweepSummary(name string) bool {
	return name == fullSweepSummary || name == partialSweepSummary
}

func (a *sweepArtifacts) summaryTarget() (string, string) {
	if len(a.omissions) > 0 {
		return "partial", partialSweepSummary
	}
	for _, rec := range a.records {
		if rec.Status != "complete" || rec.Ambiguous > 0 {
			return "partial", partialSweepSummary
		}
	}
	return "complete", fullSweepSummary
}

// A crash after publishing a summary but before replacing the manifest can
// leave no combined_csv, or the name of the previous, partial summary. Only
// claim an unindexed file if it matches the *pre-resume* records byte for
// byte. A familiar filename and header alone are not evidence of ownership.
func (a *sweepArtifacts) checkOldSummary(name string) error {
	if name != "" && !isSweepSummary(name) {
		return errors.New("unexpected combined CSV name in the saved sweep")
	}
	a.previousSummary = ""
	a.summaryInfo = make(map[string]os.FileInfo)
	status, expected := a.summaryTarget()
	for _, candidate := range []string{name, expected} {
		if candidate == "" || a.summaryInfo[candidate] != nil {
			continue
		}
		info, err := a.root.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue // summaries can be regenerated from verified directions
		}
		if err != nil {
			return err
		}
		header, err := readSweepCSVHeader(a.root, candidate)
		if err != nil || !slices.Equal(header, append(slices.Clone(sweepEdgeHeader), "Sweep Coverage")) {
			return fmt.Errorf("unexpected file at %s; cannot safely replace the previous summary", candidate)
		}
		if candidate != name {
			if err := a.matchUnindexedSummary(candidate, status); err != nil {
				return err
			}
		}
		if err := verifyResumeInput(a.root, candidate, info); err != nil {
			return err
		}
		a.summaryInfo[candidate] = info
		if a.previousSummary == "" {
			a.previousSummary = candidate
		}
	}
	return nil
}

func (a *sweepArtifacts) matchUnindexedSummary(name, status string) error {
	f, err := openSweepInput(a.root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	got, want := sha256.New(), sha256.New()
	if _, err := io.Copy(got, f); err != nil {
		return err
	}
	if err := a.writeSweepSummary(want, status); err != nil {
		return err
	}
	if !slices.Equal(got.Sum(nil), want.Sum(nil)) {
		return fmt.Errorf("%s does not match the saved sweep; move it aside before resuming in place", name)
	}
	return nil
}

// Recheck after flushing the output, immediately before the atomic rename.
func (a *sweepArtifacts) verifySummaryTarget(name string) error {
	if before := a.summaryInfo[name]; before != nil {
		return verifyResumeInput(a.root, name, before)
	}
	if _, err := a.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot safely publish %s: the destination is no longer empty", name)
	}
	return nil
}

func (a *sweepArtifacts) retireOldSummary(name string) error {
	old := a.previousSummary
	if old == "" || old == name || a.summaryInfo[old] == nil {
		return nil
	}
	if err := a.syncHandoff([]string{name}); err != nil {
		return err
	}
	if err := verifyResumeInput(a.root, old, a.summaryInfo[old]); err != nil {
		return nil // never remove a changed or replaced file
	}
	if err := a.root.Remove(old); err != nil {
		log.Printf("The new sweep summary is saved; could not remove the previous %s: %v", old, err)
	}
	return nil
}
