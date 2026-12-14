package main

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
)

func isSweepDiskFull(err error) bool {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	// On Windows an OS write can return the native Win32 errors instead
	// of Go's portable ENOSPC/EDQUOT. These numbers differ on Unix.
	return runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(112)) || // ERROR_DISK_FULL
		errors.Is(err, syscall.Errno(39)) || errors.Is(err, syscall.Errno(1295))) // HANDLE_DISK_FULL, DISK_QUOTA_EXCEEDED
}

func sweepDiskFullMessage(folder string) string {
	return fmt.Sprintf("Output disk full or quota exceeded. The sweep stopped. Keep the entire run folder: %s. Free space outside the run or choose another output drive, then preview the saved sweep and resume. Saved windows are verified before reuse; an unfinished window will be queried again.", folder)
}

// Earlier releases published the direction CSV(s) and its coverage JSON
// before updating the shared manifest. If just that last update failed, abort
// could change the status to "artifact error" WITHOUT clearing the published
// filenames. If later salvage succeeded, the on-disk manifest contradicted
// itself and blocked resume of every application. Reconcile only that specific
// shape, using the expected filenames and independently saved coverage. The
// originals are never edited; normal readers must still verify all CSV data.
func (r *sweepResumeInput) normalizeFailedSweepHandoffs() error {
	if len(r.Directions)%2 != 0 {
		return fmt.Errorf("unpaired direction in sweep manifest")
	}
	type damagedPair struct {
		index int
		prior [2]string
	}
	var repaired map[string]damagedPair
	for slot, rec := range r.Directions {
		if rec.Status != "artifact error" || rec.sweepFileSet == (sweepFileSet{}) {
			continue
		}
		index, side := slot/2, slot%2
		axis := [2]string{sweepSource, sweepDestination}[side]
		stem := sweepAppStem(index, rec.Application) + "-" + axis
		status := "complete"
		if rec.Coverage == stem+"_PARTIAL.coverage.json" {
			stem += "_PARTIAL"
			status = "partial"
		}
		// Never use a user-supplied pathname to locate an orphaned direction.
		if rec.Direction != axis || rec.CSV != stem+".csv" || rec.Coverage != stem+".coverage.json" ||
			(rec.Detail != "" && rec.Detail != stem+".traffic.csv") || rec.DetailInAppReport != "" || rec.Recovery != "" || rec.RecoveryRows != 0 {
			return fmt.Errorf("unrecognized artifact-error handoff at direction %d", slot+1)
		}
		if repaired == nil {
			repaired = make(map[string]damagedPair)
		}
		if _, ok := repaired[rec.LabelHref]; !ok {
			repaired[rec.LabelHref] = damagedPair{index, [2]string{r.Directions[2*index].Status, r.Directions[2*index+1].Status}}
		}
		r.Directions[slot].Status = status
		if _, err := r.coverage(context.Background(), slot); err != nil {
			return fmt.Errorf("verify artifact-error handoff for direction %d: %w", slot+1, err)
		}
	}
	if len(repaired) == 0 {
		return nil
	}
	// RC10 salvage may also have generated a one-off _PARTIAL owner report
	// labelled "artifact error". It was never a compacted replacement. Drop
	// its manifest entry in memory and rebuild it from verified originals.
	kept := r.AppReports[:0]
	dropped := make(map[string]bool, len(repaired))
	for _, rep := range r.AppReports {
		pair, ok := repaired[rep.LabelHref]
		if !ok {
			kept = append(kept, rep)
			continue
		}
		src, dst := r.Directions[2*pair.index], r.Directions[2*pair.index+1]
		stem := sweepAppStem(pair.index, src.Application) + "-dependencies_PARTIAL.csv"
		if src.Detail != "" || dst.Detail != "" {
			stem = sweepAppStem(pair.index, src.Application) + "-traffic_PARTIAL.csv"
		}
		if dropped[rep.LabelHref] || src.DetailInAppReport != "" || dst.DetailInAppReport != "" || src.Recovery != "" || dst.Recovery != "" ||
			rep.IncludedRows != nil || rep.CSV != stem || rep.Coverage != "partial" || rep.Application != src.Application ||
			rep.SourceStatus != pair.prior[0] || rep.DestinationStatus != pair.prior[1] {
			return fmt.Errorf("unexpected application report during artifact-error recovery for %s", src.Application)
		}
		dropped[rep.LabelHref] = true
	}
	r.AppReports = kept
	return nil
}
