package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLiveSkipTargetsOnlyThisRunAndLabel(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	m := &appSweepManager{
		cancel: stop, skips: map[string]bool{}, queries: map[string]context.CancelCauseFunc{},
		status: appSweepStatus{Running: true, Status: "running", RunID: "now"},
	}
	mux := http.NewServeMux()
	m.register(mux)
	q := sweepActiveQuery{App: "Duplicate", Direction: sweepSource, LabelHref: "/labels/1"}
	target, finish := m.trackDirection(ctx, q)
	peer, done := m.trackDirection(ctx, sweepActiveQuery{App: q.App, Direction: sweepSource, LabelHref: "/labels/2"})
	defer done()
	const path = "/api/app-sweep/skip"
	const body = `{"run_id":"now","label_href":"/labels/1"}`
	for _, tc := range []struct {
		method, body string
		code         int
	}{
		{"GET", body, 405},
		{"POST", `{"label_href":"/labels/1"}`, 400},
		{"POST", `{"run_id":"now"}`, 400},
		{"POST", `{"run_id":"old","label_href":"/labels/1"}`, 409},
		{"POST", `{"run_id":"now","label_href":"Duplicate"}`, 409},
	} {
		if got := callSweepAPI(mux, tc.method, path, tc.body); got.Code != tc.code {
			t.Fatalf("%s %s: got %d, want %d", tc.method, tc.body, got.Code, tc.code)
		}
	}
	foreign := httptest.NewRequest("POST", path, strings.NewReader(body))
	foreign.Header.Set("Origin", "https://other.example.com")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, foreign)
	before := m.snapshot("", 0)
	if rec.Code != 403 || target.Err() != nil || before.SkippedApps != 0 {
		t.Fatal("an invalid skip was accepted")
	}
	m.savingDirection(q.LabelHref, sweepSource)
	for range 2 {
		if got := callSweepAPI(mux, "POST", path, body); got.Code != 202 {
			t.Fatalf("valid skip: %d %s", got.Code, got.Body)
		}
	}
	after := m.snapshot("", 0)
	if !errors.Is(context.Cause(target), errSkipSweepApp) || ctx.Err() != nil || peer.Err() != nil ||
		after.SkippedApps != 1 || before.ActiveQueries[0].SkipRequested || !after.ActiveQueries[0].SkipRequested || after.ActiveQueries[1].SkipRequested {
		t.Fatalf("skip did not isolate the target: %+v", after)
	}
	finish()
	if got := callSweepAPI(mux, "POST", path, body); got.Code != 409 {
		t.Fatal("accepted skip after direction ended")
	}
	q.Direction = sweepDestination
	next, end := m.trackDirection(ctx, q)
	defer end()
	if !errors.Is(context.Cause(next), errSkipSweepApp) || peer.Err() != nil {
		t.Fatal("destination did not inherit the skip")
	}
	m.savingDirection(q.LabelHref, sweepDestination)
	if got := callSweepAPI(mux, "POST", path, body); got.Code != 409 {
		t.Fatal("accepted skip during final file write")
	}
	m.status.Status = "cancelling"
	if got := callSweepAPI(mux, "POST", path, strings.Replace(body, "/labels/1", "/labels/2", 1)); got.Code != 409 || peer.Err() != nil {
		t.Fatal("accepted skip while stopping")
	}
}
