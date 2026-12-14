package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSweepCoverageIntervalOrdering(t *testing.T) {
	for _, tc := range []struct {
		name string
		a, b []savedSpan
		want bool
	}{
		{"split full equals parent", []savedSpan{{0, 5, 2}, {5, 10, 2}}, []savedSpan{{0, 10, 2}}, true},
		{"parent equals split", []savedSpan{{0, 10, 2}}, []savedSpan{{0, 5, 2}, {5, 10, 2}}, true},
		{"capped not full", []savedSpan{{0, 5, 2}, {5, 10, 1}}, []savedSpan{{0, 10, 2}}, false},
		{"full better than capped", []savedSpan{{0, 10, 2}}, []savedSpan{{5, 10, 1}}, true},
		{"unqueried is not zero traffic", nil, []savedSpan{{0, 5, 2}}, false},
		{"gap", []savedSpan{{0, 3, 2}, {4, 10, 2}}, []savedSpan{{0, 10, 2}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := includesCoverage(tc.a, tc.b); got != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestSweepCompareNoFalseLeader(t *testing.T) {
	a := comparedSweep{report: &sweepInspection{Folder: "older"}, spans: [][]savedSpan{{{0, 8, 2}}, nil}, eligible: true, verifiedSeconds: 8}
	b := comparedSweep{report: &sweepInspection{Folder: "newer"}, spans: [][]savedSpan{nil, {{0, 4, 2}}}, eligible: true, verifiedSeconds: 4}
	lines := func() string {
		var s []string
		reportCoverageLeaders([]comparedSweep{a, b}, func(line string) { s = append(s, line) })
		return strings.Join(s, "\n")
	}
	if got := lines(); strings.Contains(got, "Coverage leader") || !strings.Contains(got, "not all known coverage): older") {
		t.Fatal(got)
	}
	a.spans[1] = b.spans[1]
	if got := lines(); !strings.Contains(got, "Coverage leader for this plan: older") || strings.Contains(got, "for this plan: newer") {
		t.Fatal(got)
	}
	a.report.OrgID = "different"
	if got := lines(); strings.Contains(got, "Coverage leader") || !strings.Contains(got, "Different PCEs") {
		t.Fatal(got)
	}
	a.report.Legacy = true
	if got := lines(); !strings.Contains(got, "only if you confirm") {
		t.Fatal(got)
	}
	a.eligible = false
	if got := lines(); strings.Contains(got, "Coverage leader") {
		t.Fatal(got)
	}
}

func TestCompareHTTPLocalAndReadOnly(t *testing.T) {
	m := &appSweepManager{}
	post := func(method, origin string) int {
		req := httptest.NewRequest(method, "http://localhost/api/app-sweep/inspect", strings.NewReader(`{"path":"example"}`))
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		m.inspectHandler(w, req)
		return w.Code
	}
	if got := post("GET", "http://localhost"); got != 405 {
		t.Fatal(got)
	}
	if got := post("POST", "http://other.example"); got != 403 {
		t.Fatal(got)
	}
	_, cancel := context.WithCancel(t.Context())
	defer cancel()
	m.cancel = cancel
	if got := post("POST", "http://localhost"); got != 409 {
		t.Fatal(got)
	}
	m.cancel = nil
	if err := reportSweepCoverage(t.Context(), t.TempDir(), func(string) {}); err == nil {
		t.Fatal("empty parent falsely verified")
	}
}
