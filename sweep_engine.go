package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

const (
	sweepSource      = "source"
	sweepDestination = "destination"
	sweepMaxWindow   = 30 * 24 * time.Hour
	sweepMinWindow   = 5 * time.Minute
)

// Use discovered hrefs, not a name lookup: different label types can share a
// display value. Repeated identical hrefs represent one label, not more work.
func discoverSweepApps(ctx context.Context, getLabels func(context.Context) ([]illumio.Label, error)) ([]illumio.Label, error) {
	labels, err := getLabels(ctx)
	if err != nil {
		return nil, fmt.Errorf("discover application labels: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	byHref := make(map[string]illumio.Label)
	for _, label := range labels {
		if !strings.EqualFold(label.Key, "app") {
			continue
		}
		if err := validateSweepApp(label); err != nil {
			return nil, err
		}
		if prev, ok := byHref[label.Href]; ok && prev.Value != label.Value {
			return nil, fmt.Errorf("application label %q has conflicting names; cannot safely plan a sweep", label.Href)
		}
		byHref[label.Href] = label
	}
	if len(byHref) == 0 {
		return nil, errors.New("no application (app) labels were returned by this PCE profile; no traffic queries were submitted")
	}
	apps := make([]illumio.Label, 0, len(byHref))
	for _, l := range byHref {
		apps = append(apps, l)
	}
	sort.Slice(apps, func(i, j int) bool {
		a, b := apps[i], apps[j]
		if av, bv := strings.ToLower(a.Value), strings.ToLower(b.Value); av != bv {
			return av < bv
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return a.Href < b.Href
	})
	return apps, nil
}

func validateSweepApp(app illumio.Label) error {
	// The href is only sent as a filter value, never used as a request URL.
	if !strings.EqualFold(app.Key, "app") || strings.TrimSpace(app.Value) == "" || strings.TrimSpace(app.Href) == "" {
		return errors.New("a discovered application label has no valid type, name or href; refusing an unscoped traffic query")
	}
	return nil
}

func sweepRequest(app illumio.Label, direction string) (illumio.AsyncQueryRequest, error) {
	if err := validateSweepApp(app); err != nil {
		return illumio.AsyncQueryRequest{}, err
	}
	open := illumio.IncludeExclude{Include: [][]illumio.LabelRef{{}}, Exclude: []illumio.LabelRef{}}
	anchored := illumio.IncludeExclude{Include: [][]illumio.LabelRef{{{Label: &illumio.Href{Href: app.Href}}}}, Exclude: []illumio.LabelRef{}}
	req := illumio.AsyncQueryRequest{Sources: open, Destinations: open, Services: illumio.ServiceFilter{Include: []interface{}{}, Exclude: []interface{}{}}, PolicyDecisions: policyDecisionsForScope(trafficScopeAll)}
	switch direction {
	case sweepSource:
		req.Sources = anchored
	case sweepDestination:
		req.Destinations = anchored
	default:
		return illumio.AsyncQueryRequest{}, fmt.Errorf("unknown application sweep direction: %q", direction)
	}
	return req, nil
}

// Each worker handles only one direction at a time. Time ranges are half-open,
// traversed in order, and only terminal leaves reach the sink. The sink must
// consume the rows synchronously: the engine retains no prior leaf's rows.
// Missing leaves carry a reason and no rows; retained caps have RetainedRows>0.
// Cancellation or access denial emits the entire uncommitted tail as missing
// before returning an error. A sink error stops immediately.
func runSweepDirection(ctx context.Context, app illumio.Label, direction string, start, endExclusive time.Time, fetch trafficChunkFetcher, onWindow func(ExtractionWindow, []illumio.TrafficFlow) error, logFn func(string)) error {
	return runFilteredSweepDirection(ctx, app, direction, start, endExclusive, sweepExclusions{}, fetch, onWindow, logFn)
}

func runFilteredSweepDirection(ctx context.Context, app illumio.Label, direction string, start, endExclusive time.Time, filters sweepExclusions, fetch trafficChunkFetcher, onWindow func(ExtractionWindow, []illumio.TrafficFlow) error, logFn func(string)) error {
	return runFilteredSweepDirectionWithGate(ctx, nil, app, direction, start, endExclusive, filters, fetch, onWindow, logFn)
}

func runFilteredSweepDirectionWithGate(ctx context.Context, gate *sweepOutage, app illumio.Label, direction string, start, endExclusive time.Time, filters sweepExclusions, fetch trafficChunkFetcher, onWindow func(ExtractionWindow, []illumio.TrafficFlow) error, logFn func(string)) error {
	req, err := sweepRequest(app, direction)
	if err != nil {
		return err
	}
	if len(filters.sources) > 0 {
		req.Sources.Exclude = filters.sources
	}
	if len(filters.destinations) > 0 {
		req.Destinations.Exclude = filters.destinations
	}
	start, endExclusive = start.UTC(), endExclusive.UTC()
	if start.IsZero() || !endExclusive.After(start) || !start.Equal(start.Truncate(sweepMinWindow)) || !endExclusive.Equal(endExclusive.Truncate(sweepMinWindow)) {
		return errors.New("sweep requires an increasing UTC range aligned to five-minute boundaries")
	}
	if fetch == nil || onWindow == nil {
		return errors.New("missing sweep fetcher or output sink")
	}
	log := func(format string, args ...any) {
		if logFn != nil {
			logFn(fmt.Sprintf(format, args...))
		}
	}

	cursor := start
	sinkFailed := false
	emit := func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
		if err := onWindow(w, rows); err != nil {
			sinkFailed = true
			return fmt.Errorf("write %s sweep results: %w", direction, err)
		}
		cursor = w.EndExclusive
		return nil
	}
	// An exact label cannot both be required and excluded on the same
	// endpoint. Its scoped result is known empty without submitting a query.
	// Do not infer this from a group name or from an exclusion on the peer.
	if filters.excludesAnchor(app, direction) {
		log("%s %s: explicitly excluded on the anchored endpoint; no PCE query required", app.Value, direction)
		return emit(ExtractionWindow{Start: start, EndExclusive: endExclusive}, nil)
	}
	var visit func(time.Time, time.Time) error
	visit = func(s, e time.Time) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		q := req
		q.StartDate = s.Format(time.RFC3339)
		q.EndDate = e.Format(time.RFC3339)
		floor := e.Sub(s) == sweepMinWindow
		// Repeated parent/child counts are NOT enough to keep the larger
		// window: the user explicitly requests subdivision to the floor.
		q.KeepTruncated = func(_, _ int) bool { return floor }
		w := ExtractionWindow{Start: s, EndExclusive: e}
		log("%s %s: querying %s to %s", app.Value, direction, q.StartDate, q.EndDate)
		for attempt := 1; ; attempt++ {
			rows, err := gate.fetch(ctx, app.Value+" "+direction, q, fetch, logFn)
			if err == nil {
				return emit(w, rows)
			}
			var truncated *illumio.TruncatedQueryError
			if errors.Is(err, illumio.ErrQueryResultTruncated) {
				if errors.As(err, &truncated) {
					w.Matches, w.Available = truncated.Matches, truncated.Available
				}
				if floor && truncated != nil && truncated.Retained && len(rows) > 0 {
					w.RetainedRows = len(rows)
					w.Reason = fmt.Sprintf("capped at five-minute floor: retained %d rows (PCE matches=%d, available=%d); incomplete", len(rows), w.Matches, w.Available)
					log("%s %s: %s to %s: %s", app.Value, direction, q.StartDate, q.EndDate, w.Reason)
					return emit(w, rows)
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if floor {
					w.Reason = fmt.Sprintf("five-minute window exceeded PCE limit; no usable rows retained: %v", err)
					return emit(w, nil)
				}
				// Split the number of whole five-minute units, not the raw
				// duration. Odd counts produce adjacent unequal children and
				// never a terminal window outside the five-minute grid.
				bins := e.Sub(s) / sweepMinWindow
				m := s.Add((bins / 2) * sweepMinWindow)
				log("%s %s: result capped; splitting at %s and discarding the parent result", app.Value, direction, m.Format(time.RFC3339))
				if err := visit(s, m); err != nil {
					return err
				}
				return visit(m, e)
			}
			if stop := ctx.Err(); stop != nil {
				return stop
			}
			if errors.Is(err, illumio.ErrTrafficAccessDenied) {
				return err
			}
			if errors.Is(err, illumio.ErrUnusableQueryResponse) || attempt == maxChunkAttempts {
				w.Reason = fmt.Sprintf("query failed after %d attempt(s): %v", attempt, err)
				log("%s %s: missing %s to %s: %s", app.Value, direction, q.StartDate, q.EndDate, w.Reason)
				return emit(w, nil)
			}
			log("%s %s: %s to %s attempt %d/%d failed (%v); retrying", app.Value, direction, q.StartDate, q.EndDate, attempt, maxChunkAttempts, err)
			timer := time.NewTimer(time.Duration(1<<uint(attempt-1)) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	for cursor.Before(endExclusive) {
		end := cursor.Add(sweepMaxWindow)
		if end.After(endExclusive) {
			end = endExclusive
		}
		if err := visit(cursor, end); err != nil {
			if !sinkFailed && cursor.Before(endExclusive) {
				reason := "sweep stopped: " + err.Error()
				if errors.Is(err, context.Canceled) && errors.Is(context.Cause(ctx), errSkipSweepApp) {
					reason = errSkipSweepApp.Error()
				}
				if saveErr := emit(ExtractionWindow{Start: cursor, EndExclusive: endExclusive, Reason: reason}, nil); saveErr != nil {
					return errors.Join(err, saveErr)
				}
			}
			return err
		}
	}
	return nil
}
