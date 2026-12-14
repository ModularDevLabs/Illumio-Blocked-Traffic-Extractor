package main

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// This is a coverage audit of resume INPUTS, not a certification of the
// underlying PCE observations. Generated estate CSVs, timestamps and private
// staging files are never evidence of a completed time window.
type sweepInspection struct {
	Folder, Status, PlanID, PCEURL, OrgID, FilterHash, ResumeWarning string
	Start, End                                                       time.Time
	Apps, PendingFiles                                               int
	PendingBytes                                                     int64 // directory entries directly in the run root; no file contents read
	Legacy                                                           bool
	Directions                                                       []sweepInspectedDirection
}

type sweepInspectedDirection struct {
	CompleteWindows, CappedWindows                   int
	Application, LabelHref, Direction, Source, Error string
	ExcludedByFilter                                 bool
	Complete, Capped                                 []ExtractionWindow
	Rows                                             int64
}

func (d *sweepInspectedDirection) invalid(err error) {
	d.Error = err.Error()
	d.Complete, d.Capped, d.Rows = nil, nil, 0
}

// Read one explicitly selected, stopped run. Nothing in the run is opened
// for writing, no temporary directory is created, and no PCE client is used.
func inspectSavedSweep(ctx context.Context, dir string) (*sweepInspection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := openExistingRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return inspectSavedSweepRoot(ctx, root)
}

// Borrow, never re-resolve, the caller's pinned source directory.
func inspectSavedSweepRoot(ctx context.Context, root *os.Root, progress ...func(i, total int, app string)) (*sweepInspection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pinned, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	r, err := openSweepResumeRoot(pinned)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	result := &sweepInspection{Folder: root.Name(), Start: r.Start, End: r.End, Status: r.Status, Apps: len(r.Apps), Legacy: r.Resume == nil,
		Directions: make([]sweepInspectedDirection, len(r.Directions))}
	cfg := Config{}
	if b := r.Resume; b != nil {
		result.PCEURL, result.OrgID, result.FilterHash = b.PCEURL, b.OrgID, b.FilterHash
		cfg.ProfileName, cfg.PCEURL, cfg.OrgID = b.Profile, b.PCEURL, b.OrgID
	}
	if req, err := resumeRequest(r, cfg, 1); err != nil {
		result.ResumeWarning = err.Error()
	} else {
		result.PlanID = inspectPlanID(r, req)
	}
	// Enumeration counts anonymous root files only for disk triage. Never
	// infer a direction from their contents, timestamp, or size.
	entries, err := fs.ReadDir(r.root.FS(), ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pending-") && e.Type().IsRegular() {
			s, err := r.root.Lstat(e.Name())
			if err != nil {
				return nil, err
			}
			if s.Mode().IsRegular() {
				result.PendingFiles++
				result.PendingBytes += s.Size()
			}
		}
	}
	r.shape.start, r.shape.end = r.Start, r.End
	for i := range r.Apps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(progress) != 0 && progress[0] != nil {
			progress[0](i+1, len(r.Apps), r.Apps[i].Value)
		}
		inspectSavedApp(ctx, r, i, result.Directions[2*i:2*i+2])
		// Keep the quality/time footprint instead of retaining millions
		// of raw terminal windows and their per-query status messages.
		for j := 2 * i; j <= 2*i+1; j++ {
			d := &result.Directions[j]
			d.CompleteWindows, d.CappedWindows = len(d.Complete), len(d.Capped)
			d.Complete, d.Capped = inspectCoverageSpans(d.Complete), inspectCoverageSpans(d.Capped)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Detect ordinary concurrent run changes even when a recognized CSV was
	// replaced between validating its companion and reaching this point.
	hash := sha256.New()
	f, err := openSweepInput(r.root, sweepCoverageName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err = io.Copy(hash, f); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != r.ManifestHash {
		return nil, errors.New("sweep changed during inspection; stop the writer before comparing folders")
	}
	return result, nil
}

// Comparison needs the UTC union, not the bisection tree or cap reasons.
func inspectCoverageSpans(windows []ExtractionWindow) []ExtractionWindow {
	sortExtractionWindows(windows)
	var spans []ExtractionWindow
	for _, w := range windows {
		n := len(spans)
		if n > 0 && spans[n-1].EndExclusive.Equal(w.Start) {
			spans[n-1].EndExclusive = w.EndExclusive
		} else {
			spans = append(spans, ExtractionWindow{Start: w.Start, EndExclusive: w.EndExclusive})
		}
	}
	return spans
}

// Deliberately exclude mutable output settings, run ID and the per-process
// profile. Callers must compare native org/PCE/filter bindings separately.
func inspectPlanID(r *sweepResumeInput, req appSweepRequest) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	_ = enc.Encode([]any{r.Start.UTC(), r.End.UTC(), r.Detail})
	if r.Detail {
		_ = enc.Encode(r.Keys)
	}
	for _, d := range r.Directions {
		_ = enc.Encode([]any{d.LabelHref, d.Application, d.Direction, d.ExcludedByFilter})
	}
	omitted := []string{}
	if r.Scope != nil {
		omitted = append(omitted, r.Scope.OmittedApps...)
	}
	slices.Sort(omitted)
	_ = enc.Encode(omitted)
	for i, raw := range []string{req.ExcludeSrc, req.ExcludeDst} {
		terms := strings.FieldsFunc(raw, func(c rune) bool { return c == ',' || c == '\n' })
		for j := range terms {
			terms[j] = strings.TrimSpace(terms[j])
		}
		slices.Sort(terms)
		_ = enc.Encode(slices.Compact(terms))
		objs := []string{}
		for _, o := range [][]sweepEndpointObject{req.ExcludeSrcObjects, req.ExcludeDstObjects}[i] {
			b, _ := json.Marshal(o)
			objs = append(objs, string(b))
		}
		slices.Sort(objs)
		_ = enc.Encode(slices.Compact(objs))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func inspectSavedApp(ctx context.Context, r *sweepResumeInput, index int, pair []sweepInspectedDirection) {
	var shared [2]*sweepResumeWindowAudit
	for i := range 2 {
		slot := 2*index + i
		rec := r.Directions[slot]
		d := &pair[i]
		*d = sweepInspectedDirection{Application: rec.Application, LabelHref: rec.LabelHref, Direction: rec.Direction, ExcludedByFilter: rec.ExcludedByFilter, Source: "none"}
		if rec.CSV == "" {
			if r.Resume != nil {
				if err := inspectCheckpoints(ctx, r, slot, d); err != nil {
					d.invalid(err)
				}
			}
			continue
		}
		d.Source = "finalized"
		c, err := r.coverage(ctx, slot)
		if err == nil && len(c.Complete)+len(c.Capped) == 0 && c.Rows != 0 {
			err = errors.New("direction claims retained rows but no accepted query window")
		}
		if err == nil {
			err = r.readDirectionSummary(ctx, slot, func(row []string) error {
				// Counts and ownership are already validated by the reader.
				// These are parsed when an interrupted direction is seeded.
				for _, i := range []int{7, 8} {
					if _, e := strconv.Atoi(row[i]); e != nil {
						return errors.New("invalid protocol or port in direction summary")
					}
				}
				for _, i := range []int{13, 14} {
					if row[i] != "" {
						if _, e := time.Parse(time.RFC3339Nano, row[i]); e != nil {
							return errors.New("invalid first/last detection in direction summary")
						}
					}
				}
				return nil
			})
		}
		if err != nil {
			d.invalid(err)
			continue
		}
		d.Complete, d.Capped, d.Rows = c.Complete, c.Capped, c.Rows
		if !r.Detail {
			continue
		}
		if rec.Detail != "" {
			if err = r.readDirectionDetail(ctx, slot, nil); err != nil {
				d.invalid(err)
				continue
			}
			// If both are referenced, RC9's copy-in validates even the
			// optional overlap data. Don't call such a corrupt folder ready.
			if rec.Recovery != "" {
				if err = r.readRecovery(ctx, slot, func([]string) error { return nil }); err != nil {
					d.invalid(err)
				}
			}
		} else {
			shared[i] = windowAudit(c)
		}
	}
	if shared[0] == nil && shared[1] == nil {
		return
	}
	// Compacted original traffic lives in one owner report across both
	// directions. Stream this potentially enormous file just once.
	err := r.readOwner(ctx, index, func(side int, row []string) error {
		if v := shared[side]; v != nil && pair[side].Error == "" {
			if e := v.add(row[len(sweepAppColumns):]); e != nil {
				pair[side].invalid(e)
			}
		}
		return nil
	})
	for i, v := range shared {
		if v == nil {
			continue
		}
		if err != nil {
			pair[i].invalid(err)
			continue
		}
		if pair[i].Error != "" {
			continue
		}
		if e := r.readRecovery(ctx, 2*index+i, v.add); e != nil {
			pair[i].invalid(e)
			continue
		}
		if e := v.finish(); e != nil {
			pair[i].invalid(e)
		}
	}
}

func inspectCheckpoints(ctx context.Context, r *sweepResumeInput, slot int, d *sweepInspectedDirection) error {
	w := sweepDirectionWriter{slot: slot, record: &r.Directions[slot], a: r.shape}
	name := w.checkpointDir()
	s, err := r.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.IsDir() {
		return errors.New("checkpoint directory is not a plain directory")
	}
	root, err := r.root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer root.Close()
	now, err := root.Stat(".")
	if err != nil || !os.SameFile(s, now) {
		return errors.New("checkpoint directory changed during inspection")
	}
	entry, err := root.Open(".")
	if err != nil {
		return err
	}
	defer entry.Close()
	fs, err := entry.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, f := range fs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.HasPrefix(f.Name(), ".pending-") {
			continue
		}
		d.Source = "checkpoint"
		if !strings.HasPrefix(f.Name(), "leaf-") || !strings.HasSuffix(f.Name(), ".zip") {
			return fmt.Errorf("unexpected checkpoint entry %q", f.Name())
		}
		m, err := inspectLeaf(ctx, root, f.Name(), &w, r.Resume.RunID)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
		if m.Rows > math.MaxInt64-d.Rows {
			return errors.New("checkpoint row total overflow")
		}
		d.Rows += m.Rows
		d.Complete = append(d.Complete, m.Complete...)
		d.Capped = append(d.Capped, m.Capped...)
	}
	if _, err := remainingSweepWindows(r.Start, r.End, d.Complete, d.Capped); err != nil {
		return err
	}
	sortExtractionWindows(d.Complete)
	sortExtractionWindows(d.Capped)
	final, err := r.root.Lstat(name)
	if err != nil || !os.SameFile(s, final) || !s.ModTime().Equal(final.ModTime()) {
		return errors.New("checkpoint directory changed; stop the writer before inspecting")
	}
	return nil
}

func inspectLeaf(ctx context.Context, root *os.Root, name string, w *sweepDirectionWriter, id string) (sweepWindowMeta, error) {
	var m sweepWindowMeta
	f, z, err := readWindowZip(root, name)
	if err != nil {
		return m, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return m, err
	}
	if m, err = readWindowMeta(z["window.json"]); err != nil {
		return m, err
	}
	if err = validateWindowMeta(m, w, id); err != nil {
		return m, err
	}
	if name != windowFile(m) || (z["traffic.csv"] != nil) != m.Detail {
		return m, errors.New("wrong checkpoint filename or detail schema")
	}
	// Distinct edge IDs are held only for this leaf (same validation as
	// resume); traffic rows are streamed, never retained.
	if _, err = readWindowEdges(ctx, z["edges.jsonl"], m); err != nil {
		return m, err
	}
	if m.Detail {
		body, err := z["traffic.csv"].Open()
		if err != nil {
			return m, err
		}
		defer body.Close()
		cr := csv.NewReader(body)
		cr.ReuseRecord = true
		v := newSweepDetailVerifier(m, len(w.a.detailHeader()))
		for {
			if err := ctx.Err(); err != nil {
				return m, err
			}
			row, err := cr.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return m, err
			}
			if err = v.add(row); err != nil {
				return m, err
			}
		}
		if err = v.finish(); err != nil {
			return m, err
		}
	}
	return m, verifyResumeInput(root, name, before)
}
