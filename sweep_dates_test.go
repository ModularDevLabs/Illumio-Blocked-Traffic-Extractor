package main

import (
	"reflect"
	"testing"
	"time"
)

func TestSweepDatesIncludeBothEndpoints(t *testing.T) {
	now := time.Date(2025, 1, 2, 1, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ first, last, wantStart, wantEnd string }{
		{"", "2024-02-29", "2024-01-31", "2024-03-01"}, // old end-only clients
		{"2024-02-29", "2024-02-29", "2024-02-29", "2024-03-01"},
		{"2024-12-26", "2025-01-01", "2024-12-26", "2025-01-02"},
		{"2024-02-01", "2024-04-30", "2024-02-01", "2024-05-01"},
		{"2024-01-01", "2024-12-31", "2024-01-01", "2025-01-01"},
	} {
		start, end, err := sweepDates(tc.first, tc.last, now)
		if err != nil || start.Format(time.RFC3339) != tc.wantStart+"T00:00:00Z" || end.Format(time.RFC3339) != tc.wantEnd+"T00:00:00Z" {
			t.Errorf("%q through %q: %v to %v, %v", tc.first, tc.last, start, end, err)
		}
	}
	for _, bounds := range [][2]string{
		{"2024-03-01", "2024-02-29"}, {"2023-02-29", "2024-01-01"}, {"2024-01-01", "2025-01-02"},
		{"2024-01-01", ""}, {"0001-01-01", "2024-01-01"}, {"2024-02-09T12:00:00Z", "2024-02-11"},
	} {
		if _, _, err := sweepDates(bounds[0], bounds[1], now); err == nil {
			t.Errorf("accepted invalid dates %v", bounds)
		}
	}
}

func TestSweepSavedDatesAndPlanIdentity(t *testing.T) {
	a, span := checkpointFixture(t, true)
	start := span.Start
	save := func(s, e time.Time) {
		t.Helper()
		a.start, a.end = s, e
		if err := a.writeRunManifest("in progress", "", true); err != nil {
			t.Fatal(err)
		}
	}
	plans := map[string]bool{}
	for _, days := range []int{1, 3, 7, 14, 30, 60, 90, 101} {
		end := start.AddDate(0, 0, days)
		save(start, end)
		result, err := inspectSavedSweep(t.Context(), a.Dir)
		if err != nil || !result.Start.Equal(start) || !result.End.Equal(end) || result.ResumeWarning != "" || result.PlanID == "" || plans[result.PlanID] {
			t.Fatalf("inspection of %d days: %+v, %v", days, result, err)
		}
		plans[result.PlanID] = true
	}
	for _, bounds := range [][2]time.Time{
		{start, start}, {span.EndExclusive, start}, {start.Add(time.Hour), span.EndExclusive},
		{start, span.EndExclusive.Add(time.Second)}, {{}, span.EndExclusive},
	} {
		save(bounds[0], bounds[1])
		if r, err := openSweepResume(a.Dir); err == nil {
			r.Close()
			t.Fatalf("accepted malformed saved range %v", bounds)
		}
	}
}

func TestLongSweepResumePreservesOriginalBlocks(t *testing.T) {
	start := sweepTestStart
	first := start.Add(sweepMaxWindow)
	middle := first.Add(sweepMaxWindow / 2)
	second := first.Add(sweepMaxWindow)
	end := second.AddDate(0, 0, 1)
	covered := []ExtractionWindow{{Start: start, EndExclusive: first}, {Start: first, EndExclusive: middle}}
	gaps, err := remainingSweepWindows(start, end, covered, nil)
	want := []ExtractionWindow{{Start: middle, EndExclusive: second}, {Start: second, EndExclusive: end}}
	if err != nil || !reflect.DeepEqual(gaps, want) {
		t.Fatalf("expected only the missing half and final day: %v, %v", gaps, err)
	}
}
