package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

var sweepTestApp = illumio.Label{Key: "app", Value: "A", Href: "/orgs/1/labels/10"}
var sweepTestStart = time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)

func TestSweepDiscoveryAndWireFilters(t *testing.T) {
	labels := []illumio.Label{{Key: "bu", Value: "A", Href: "/orgs/1/labels/15"}, {Key: "app", Value: "z", Href: "/orgs/1/labels/13"}, sweepTestApp, {Key: "app", Value: "A", Href: "/orgs/1/labels/11"}, sweepTestApp}
	get := func(context.Context) ([]illumio.Label, error) { return labels, nil }
	apps, err := discoverSweepApps(context.Background(), get)
	if err != nil || !slices.Equal(apps, []illumio.Label{labels[2], labels[3], labels[1]}) {
		t.Fatal(apps, err)
	}
	for _, dir := range []string{sweepSource, sweepDestination} {
		q, err := sweepRequest(sweepTestApp, dir)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		anchor, open := "sources", "destinations"
		if dir == sweepDestination {
			anchor, open = open, anchor
		}
		if string(obj[anchor]) != `{"include":[[{"label":{"href":"/orgs/1/labels/10"}}]],"exclude":[]}` ||
			string(obj[open]) != `{"include":[[]],"exclude":[]}` || string(obj["policy_decisions"]) != "[]" ||
			string(obj["services"]) != `{"include":[],"exclude":[]}` {
			t.Fatalf("%s: %s", dir, raw)
		}
	}
	for _, bad := range [][]illumio.Label{nil, {{Key: "app", Value: "A"}}, {sweepTestApp, {Key: "app", Value: "different", Href: sweepTestApp.Href}}} {
		labels = bad
		if _, err := discoverSweepApps(context.Background(), get); err == nil {
			t.Fatalf("unsafe label inventory accepted: %#v", bad)
		}
	}
	if _, err := sweepRequest(sweepTestApp, "both"); err == nil {
		t.Fatal("unexpected unscoped fallback")
	}
}

func sweepQueryBoundsForTest(t *testing.T, q illumio.AsyncQueryRequest) (time.Time, time.Time) {
	t.Helper()
	s, err := time.Parse(time.RFC3339, q.StartDate)
	if err != nil {
		t.Fatal(err)
	}
	e, err := time.Parse(time.RFC3339, q.EndDate)
	if err != nil {
		t.Fatal(err)
	}
	return s, e
}

func TestSweepStartsAtThirtyDaysAndDoesNotSplitFits(t *testing.T) {
	start, end := sweepTestStart, sweepTestStart.Add(35*24*time.Hour)
	var spans []time.Duration
	last := start
	err := runSweepDirection(context.Background(), sweepTestApp, sweepSource, start, end, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
		s, e := sweepQueryBoundsForTest(t, q)
		if !s.Equal(last) {
			t.Fatal("gap or overlap", last, s)
		}
		last = e
		spans = append(spans, e.Sub(s))
		return nil, nil
	}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
		if len(rows) != 0 || w.Reason != "" {
			t.Fatal("zero-row complete window incorrectly marked", w)
		}
		return nil
	}, nil)
	if err != nil || !last.Equal(end) || !slices.Equal(spans, []time.Duration{30 * 24 * time.Hour, 5 * 24 * time.Hour}) {
		t.Fatal(err, last, spans)
	}
}

func TestSweepDenseMonthOnlyCommitsExactGridLeaves(t *testing.T) {
	start, end := sweepTestStart, sweepTestStart.Add(sweepMaxWindow)
	next := start
	jobs, capped, committed := 0, 0, 0
	const capCount = 220000
	err := runSweepDirection(context.Background(), sweepTestApp, sweepDestination, start, end, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
		jobs++
		s, e := sweepQueryBoundsForTest(t, q)
		span := e.Sub(s)
		if span < sweepMinWindow || span%sweepMinWindow != 0 || !s.Truncate(sweepMinWindow).Equal(s) || !e.Truncate(sweepMinWindow).Equal(e) {
			t.Fatal("out-of-grid query", s, e)
		}
		// Only the leftmost region is dense. Equal counts all the way down
		// must not stop adaptive collection before the five-minute floor.
		if s.Equal(start) {
			keep := q.KeepTruncated(capCount, 3)
			if keep != (span == sweepMinWindow) {
				t.Fatal("accepted at wrong scale", span)
			}
			rows := []illumio.TrafficFlow{{NumConnections: 99}} // poison nonterminal parent
			if keep {
				rows = []illumio.TrafficFlow{{NumConnections: 1}, {NumConnections: 2}, {NumConnections: 3}}
			}
			return rows, &illumio.TruncatedQueryError{Matches: capCount, Available: 3, Limit: 200000, Retained: keep}
		}
		return []illumio.TrafficFlow{{NumConnections: 4}}, nil
	}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
		committed++
		if !w.Start.Equal(next) {
			t.Fatal("gap, overlap or parent committed", next, w)
		}
		next = w.EndExclusive
		if w.Reason != "" {
			capped++
			if w.RetainedRows != 3 || len(rows) != 3 || w.Matches != capCount || w.Available != 3 || w.EndExclusive.Sub(w.Start) != sweepMinWindow {
				t.Fatal("bad capped window", w, rows)
			}
		} else if len(rows) != 1 || rows[0].NumConnections != 4 {
			t.Fatal("unexpected parent rows retained", rows)
		}
		return nil
	}, nil)
	if err != nil || !next.Equal(end) || capped != 1 || jobs != 2*committed-1 {
		t.Fatal(err, next, capped, jobs, committed)
	}
}

func TestSweepFailureCoverageAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, end := sweepTestStart, sweepTestStart.Add(2*sweepMinWindow)
		// Left floor is capped but no rows were validated. Right floor
		// encounters a transient failure once, with non-nil invalid rows.
		calls := map[time.Duration]int{}
		var windows []ExtractionWindow
		err := runSweepDirection(context.Background(), sweepTestApp, sweepSource, start, end, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
			s, e := sweepQueryBoundsForTest(t, q)
			if e.Sub(s) > sweepMinWindow || s == start {
				return nil, &illumio.TruncatedQueryError{Matches: 300000, Available: 0}
			}
			calls[s.Sub(start)]++
			if calls[s.Sub(start)] == 1 {
				return []illumio.TrafficFlow{{NumConnections: 999}}, errors.New("temporary")
			}
			return []illumio.TrafficFlow{{NumConnections: 8}}, nil
		}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
			windows = append(windows, w)
			if w.Start == start {
				if w.Reason == "" || w.RetainedRows != 0 || len(rows) != 0 || w.Matches != 300000 {
					t.Fatal(w, rows)
				}
			} else if w.Reason != "" || len(rows) != 1 || rows[0].NumConnections != 8 {
				t.Fatal(w, rows)
			}
			return nil
		}, nil)
		if err != nil || len(windows) != 2 || calls[sweepMinWindow] != 2 {
			t.Fatal(err, windows, calls)
		}
		for _, kind := range []error{errors.New("transient"), illumio.ErrUnusableQueryResponse, illumio.ErrTrafficAccessDenied} {
			calls := 0
			var gaps []ExtractionWindow
			err := runSweepDirection(context.Background(), sweepTestApp, sweepSource, start, end, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
				calls++
				return nil, kind
			}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error { gaps = append(gaps, w); return nil }, nil)
			wantCalls := maxChunkAttempts
			if kind == illumio.ErrUnusableQueryResponse || kind == illumio.ErrTrafficAccessDenied {
				wantCalls = 1
			}
			if calls != wantCalls || len(gaps) != 1 || gaps[0].Reason == "" || gaps[0].Start != start || gaps[0].EndExclusive != end {
				t.Fatal(kind, calls, gaps)
			}
			if (err != nil) != (kind == illumio.ErrTrafficAccessDenied) {
				t.Fatal(kind, err)
			}
		}
	})
}

func TestSweepCancelAndSinkError(t *testing.T) {
	start, end := sweepTestStart, sweepTestStart.Add(31*24*time.Hour)
	for _, sinkFails := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		fetches := 0
		var windows []ExtractionWindow
		broken := errors.New("sink closed")
		err := runSweepDirection(ctx, sweepTestApp, sweepSource, start, end, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
			fetches++
			return nil, nil
		}, func(w ExtractionWindow, _ []illumio.TrafficFlow) error {
			windows = append(windows, w)
			if sinkFails {
				return broken
			}
			cancel()
			return nil
		}, nil)
		cancel()
		if fetches != 1 {
			t.Fatal("resubmitted after stop", fetches)
		}
		if sinkFails {
			if !errors.Is(err, broken) || len(windows) != 1 {
				t.Fatal(err, windows)
			}
		} else if !errors.Is(err, context.Canceled) || len(windows) != 2 || windows[0].EndExclusive != windows[1].Start || windows[1].EndExclusive != end || windows[1].Reason == "" {
			t.Fatal(err, windows)
		}
	}
}

func TestSweepRejectsUnalignedTimeAndType(t *testing.T) {
	calls := 0
	fetch := func(context.Context, illumio.AsyncQueryRequest, func(string)) ([]illumio.TrafficFlow, error) {
		calls++
		return nil, nil
	}
	save := func(ExtractionWindow, []illumio.TrafficFlow) error { return nil }
	for _, times := range [][2]time.Time{{sweepTestStart.Add(time.Second), sweepTestStart.Add(sweepMinWindow)}, {sweepTestStart, sweepTestStart.Add(6 * time.Minute)}, {sweepTestStart, sweepTestStart}} {
		if err := runSweepDirection(context.Background(), sweepTestApp, sweepSource, times[0], times[1], fetch, save, nil); err == nil {
			t.Fatal("unexpected unaligned query")
		}
	}
	if err := runSweepDirection(context.Background(), illumio.Label{Key: "env", Value: "A", Href: "/wrong"}, sweepSource, sweepTestStart, sweepTestStart.Add(sweepMinWindow), fetch, save, nil); err == nil || calls != 0 {
		t.Fatal(calls, err)
	}
}
