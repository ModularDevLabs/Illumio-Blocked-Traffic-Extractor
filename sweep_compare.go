package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// A large unsplit query and its smaller subdivisions cover the same time.
// Compare intervals per app/direction, not file counts, rows, or split counts.
type savedSpan struct {
	start, end int64
	quality    int // 2: complete; 1: capped, with retained rows
}

func directionSpans(d sweepInspectedDirection) []savedSpan {
	if d.Error != "" {
		return nil
	}
	spans := make([]savedSpan, 0, len(d.Complete)+len(d.Capped))
	for i, windows := range [][]ExtractionWindow{d.Complete, d.Capped} {
		for _, w := range windows {
			spans = append(spans, savedSpan{w.Start.Unix(), w.EndExclusive.Unix(), 2 - i})
		}
	}
	slices.SortFunc(spans, func(a, b savedSpan) int {
		if a.start < b.start {
			return -1
		}
		if a.start > b.start {
			return 1
		}
		return 0
	})
	n := 0
	for _, s := range spans {
		if n > 0 && spans[n-1].end == s.start && spans[n-1].quality == s.quality {
			spans[n-1].end = s.end
			continue
		}
		spans[n] = s
		n++
	}
	return slices.Clone(spans[:n])
}

// Both inputs sorted, disjoint, half-open. Uncovered time must never beat a
// verified zero-row response, and capped time cannot beat complete time.
func includesCoverage(have, want []savedSpan) bool {
	i := 0
	for _, other := range want {
		cursor := other.start
		for cursor < other.end {
			for i < len(have) && have[i].end <= cursor {
				i++
			}
			if i == len(have) || have[i].start > cursor || have[i].quality < other.quality {
				return false
			}
			cursor = min(other.end, have[i].end)
		}
	}
	return true
}

type comparedSweep struct {
	report          *sweepInspection
	spans           [][]savedSpan
	eligible        bool
	verifiedSeconds int64
	completeSeconds int64
}

func describeSweep(r *sweepInspection, line func(string)) comparedSweep {
	meta := *r
	meta.Directions = nil // Don't keep every leaf/reason in memory while inspecting the next multi-GB folder.
	out := comparedSweep{report: &meta, eligible: r.ResumeWarning == ""}
	var full, capped, missing int64
	var finished, damaged, checkpoints int
	duration := r.End.Unix() - r.Start.Unix()
	for _, d := range r.Directions {
		spans := directionSpans(d)
		out.spans = append(out.spans, spans)
		var f, c int64
		for _, w := range spans {
			if w.quality == 2 {
				f += w.end - w.start
			} else {
				c += w.end - w.start
			}
		}
		full += f
		capped += c
		missing += duration - f - c
		if f == duration {
			finished++
		}
		if d.Source == "checkpoint" && len(spans) > 0 {
			checkpoints++
		}
		if d.Error != "" {
			damaged++
			out.eligible = false
			if damaged <= 5 {
				line(fmt.Sprintf("  Cannot verify %q (%s): %s", d.Application, d.Direction, d.Error))
			}
		}
	}
	if damaged > 5 {
		line(fmt.Sprintf("  %d additional directions could not be verified.", damaged-5))
	}
	line(fmt.Sprintf("  Original UTC dates: %s through %s | Saved run status: %q", r.Start.UTC().Format(time.DateOnly), r.End.Add(-time.Second).UTC().Format(time.DateOnly), r.Status))
	line(fmt.Sprintf("  Fully covered app directions: %d/%d | Directions with reusable unfinished checkpoints: %d", finished, len(r.Directions), checkpoints))
	line(fmt.Sprintf("  App-direction hours: %.2f complete | %.2f capped (partial) | %.2f missing or unverified", float64(full)/3600, float64(capped)/3600, float64(missing)/3600))
	if missing == 0 && capped == 0 && len(r.Directions) > 0 {
		line("  COMPLETE QUERY COVERAGE: every planned direction and UTC interval is verified.")
	}
	if r.PendingFiles > 0 {
		line(fmt.Sprintf("  Direct .pending files ignored: %d (%.2f GiB); not counted as recoverable traffic.", r.PendingFiles, float64(r.PendingBytes)/(1<<30)))
	}
	if r.ResumeWarning != "" {
		line("  Resume warning: " + r.ResumeWarning)
	}
	out.verifiedSeconds, out.completeSeconds = full+capped, full
	return out
}

func reportCoverageLeaders(group []comparedSweep, line func(string)) {
	// Native bindings can prove an origin; old RC8 manifests cannot. Never
	// bridge two known-different PCEs or resolved exclusion sets via RC8.
	origins := make(map[[3]string]bool)
	legacy := false
	for _, v := range group {
		r := v.report
		if r.Legacy {
			legacy = true
		} else {
			origins[[3]string{r.PCEURL, r.OrgID, r.FilterHash}] = true
		}
	}
	if len(origins) > 1 {
		line("Different PCEs, organizations, or resolved exclusions were recorded. No shared resume recommendation for these folders.")
		return
	}
	if legacy {
		line("RC8 did not record its PCE identity. Compare these results only if you confirm the same original PCE and organization.")
	}
	var leaders []string
	for _, a := range group {
		if !a.eligible {
			continue
		}
		enough, any := true, false
		for i, s := range a.spans {
			any = any || len(s) > 0
			for _, b := range group {
				if len(a.spans) != len(b.spans) || !includesCoverage(s, b.spans[i]) {
					enough = false
					break
				}
			}
			if !enough {
				break
			}
		}
		if enough && any {
			leaders = append(leaders, a.report.Folder)
		}
	}
	if len(leaders) == 0 {
		line("No single verified resume source covers all known work at equal or better quality. Keep all folders. Resume uses one source; uncovered intervals will be queried again, not merged from the other folders.")
		var best, full int64
		var widest []string
		for _, v := range group {
			n, c := v.verifiedSeconds, v.completeSeconds
			if !v.eligible || n == 0 || n < best || n == best && c < full {
				continue
			}
			if n != best || c != full {
				best, full, widest = n, c, nil
			}
			widest = append(widest, v.report.Folder)
		}
		for _, folder := range widest {
			line("Most verified time for a single-source restart (not all known coverage): " + folder)
		}
		return
	}
	for _, folder := range leaders {
		line("Coverage leader for this plan: " + folder)
	}
	if len(leaders) > 1 {
		line("Tied on verified time coverage; this does not mean traffic rows are identical.")
	}
}

// The reader borrows a pinned directory. Only direct, real run directories
// under the explicitly chosen parent are considered; no recursive drive scan.
func reportSweepCoverage(ctx context.Context, path string, line func(string)) error {
	root, err := openExistingRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	var results []comparedSweep
	bad := 0
	inspect := func(child *os.Root) error {
		line("Checking " + child.Name() + " …")
		var last time.Time
		r, err := inspectSavedSweepRoot(ctx, child, func(i, total int, _ string) {
			if i == 1 || time.Since(last) >= 20*time.Second {
				line(fmt.Sprintf("  Checking application %d of %d…", i, total))
				last = time.Now()
			}
		})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			bad++
			line("  UNVERIFIED: " + err.Error())
			return nil
		}
		results = append(results, describeSweep(r, line))
		return nil
	}
	line("Read-only comparison. No PCE queries, copies, or cleanup. Checking saved traffic can take time.")
	if _, err = root.Lstat(sweepCoverageName); err == nil {
		if err = inspect(root); err != nil {
			return err
		}
	} else {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		dir, err := root.Open(".")
		if err != nil {
			return err
		}
		children, err := dir.ReadDir(-1)
		_ = dir.Close()
		if err != nil {
			return err
		}
		slices.SortFunc(children, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, entry := range children {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !strings.HasPrefix(entry.Name(), "app-dependencies-") || !entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
				continue
			}
			child, openErr := root.OpenRoot(entry.Name())
			if openErr == nil {
				observed, e1 := root.Lstat(entry.Name())
				pinned, e2 := child.Stat(".")
				if e1 != nil || e2 != nil || !observed.IsDir() || observed.Mode()&fs.ModeSymlink != 0 || !os.SameFile(observed, pinned) {
					openErr = errors.New("directory changed during inspection")
				}
			}
			if openErr != nil {
				if child != nil {
					child.Close()
				}
				bad++
				line("  UNVERIFIED " + entry.Name() + ": " + openErr.Error())
				continue
			}
			err = inspect(child)
			_ = child.Close()
			if err != nil {
				return err
			}
		}
	}
	if len(results) == 0 {
		return errors.New("no readable sweep found; select a stopped run folder with sweep-coverage.json, or its immediate parent")
	}
	groups := map[string][]comparedSweep{}
	var plans []string
	for _, v := range results {
		k := v.report.PlanID
		if k == "" {
			line("Not ranked (original settings could not be verified): " + v.report.Folder)
			continue
		}
		if _, ok := groups[k]; !ok {
			plans = append(plans, k)
		}
		groups[k] = append(groups[k], v)
	}
	line("")
	if bad > 0 {
		line("Some folders could not be inspected. Recommendations apply only to verified data, not those folders.")
	}
	if len(plans) > 1 {
		line("Different scopes or report schemas found. Coverage is compared only within each original plan.")
	}
	for i, k := range plans {
		line(fmt.Sprintf("Plan %d (%d readable folder(s)):", i+1, len(groups[k])))
		reportCoverageLeaders(groups[k], line)
	}
	line("Keep every source folder. Coverage is not a checksum comparison between independent PCE queries.")
	return nil
}

func (m *appSweepManager) inspectHandler(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
		return
	}
	var input struct {
		Path string `json:"path"`
	}
	if err := decodeJSONBody(w, r, &input); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	m.mu.Lock()
	if m.cancel != nil || m.inspecting {
		m.mu.Unlock()
		writeJSONError(w, 409, "stop the sweep and wait for it to finish, or finish the current inspection first")
		return
	}
	m.inspecting = true
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.inspecting = false; m.mu.Unlock() }()
	ctrl := http.NewResponseController(w)
	if err := ctrl.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeJSONError(w, 500, "could not open inspection stream")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if m.parent != nil {
		defer context.AfterFunc(m.parent, cancel)()
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	line := func(s string) {
		if ctx.Err() != nil {
			return
		}
		// Validation can take hours; only bound network time actually spent
		// writing a progress line to a slow or disconnected browser.
		_ = ctrl.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := fmt.Fprintln(w, s); err != nil {
			cancel()
		} else if err := ctrl.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			cancel()
		}
		_ = ctrl.SetWriteDeadline(time.Time{})
	}
	if err := reportSweepCoverage(ctx, input.Path, line); err != nil && ctx.Err() == nil {
		line("Inspection stopped: " + err.Error())
	}
}
