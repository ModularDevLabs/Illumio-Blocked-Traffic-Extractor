package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Exercise the form/API contract through a real HTTP client, including a capped
// parent window, an excluded anchor, durable reports and per-app cleanup.
func TestSweepFilteredRunAndCleanup(t *testing.T) {
	pay := illumio.Label{Key: "app", Value: "Payments", Href: "/orgs/1/labels/1"}
	peer := illumio.Label{Key: "app", Value: "Billing", Href: "/orgs/1/labels/2"}
	labels := []illumio.Label{pay, peer, adSweepApp}
	var mu sync.Mutex
	jobs := map[string]illumio.AsyncQueryRequest{}
	deleted := map[string]int{}
	var inventories, groups, splits, downloads int
	anchor := func(s illumio.IncludeExclude) string {
		if len(s.Include) == 1 && len(s.Include[0]) == 1 && s.Include[0][0].Label != nil {
			return s.Include[0][0].Label.Href
		}
		return ""
	}
	pce := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.Method == "GET" && strings.HasSuffix(path, "/labels"):
			inventories++
			send(labels)
		case r.Method == "GET" && strings.HasSuffix(path, "/sec_policy/active/label_groups"):
			groups++
			send([]illumio.LabelGroup{scannersSweepGroup})
		case r.Method == "POST" && strings.HasSuffix(path, "/async_queries"):
			var q illumio.AsyncQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			s, d := q.Sources.Exclude, q.Destinations.Exclude
			if len(s) != 3 || s[0].LabelGroup == nil || s[0].LabelGroup.Href != scannersSweepGroup.Href ||
				s[1].Label == nil || s[1].Label.Href != adSweepApp.Href || s[2].Label == nil || s[2].Label.Href != peer.Href ||
				len(d) != 1 || d[0].Label == nil || d[0].Label.Href != adSweepApp.Href {
				t.Errorf("wrong exclusions sent: src=%+v dst=%+v", s, d)
			}
			src, dst := anchor(q.Sources), anchor(q.Destinations)
			if !((src == pay.Href && dst == "") || (src == "" && (dst == peer.Href || dst == pay.Href))) || q.PolicyDecisions == nil || len(q.PolicyDecisions) != 0 {
				t.Errorf("unexpected anchor/scope: %s %s %+v", src, dst, q.PolicyDecisions)
			}
			id := fmt.Sprintf("q%d", len(jobs)+1)
			jobs[id] = q
			w.WriteHeader(201)
			send(map[string]string{"href": "/orgs/1/traffic_flows/async_queries/" + id})
		default:
			id := filepath.Base(strings.TrimSuffix(path, "/download"))
			q, ok := jobs[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			switch {
			case r.Method == "DELETE":
				deleted[id]++
				w.WriteHeader(204)
			case strings.HasSuffix(path, "/download"):
				downloads++
				src := map[string]any{"ip": "192.0.2.1"}
				dst := map[string]any{"ip": "192.0.2.2"}
				// Simulate a non-excluded peer. Each query gets a distinct service
				// port so the owner CSV can be checked against actual returned rows.
				for _, l := range labels {
					wl := map[string]any{"href": "/workloads/" + l.Value, "labels": []illumio.Label{l}}
					if anchor(q.Sources) == l.Href {
						src["workload"] = wl
					}
					if anchor(q.Destinations) == l.Href {
						dst["workload"] = wl
					}
				}
				flow := func(from, to map[string]any, port int) map[string]any {
					return map[string]any{"src": from, "dst": to, "num_connections": 7, "service": map[string]int{"port": port, "proto": 6}, "policy_decision": "allowed", "timestamp_range": map[string]string{"first_detected": q.StartDate}}
				}
				rows := []map[string]any{flow(src, dst, 9300+downloads)}
				if anchor(q.Destinations) == pay.Href {
					// The owner merge suppresses inbound internal observations; the
					// extra row must survive cleanup without duplicating external rows.
					rows = append(rows, flow(dst, dst, 9999))
				}
				send(rows)
			case r.Method == "GET":
				available := 1
				if anchor(q.Destinations) == pay.Href {
					available = 2
				}
				count := available
				if anchor(q.Sources) == pay.Href && q.StartDate == "2025-01-01T00:00:00Z" && q.EndDate == "2025-01-31T00:00:00Z" {
					splits++
					count = 220000
				}
				send(map[string]any{"status": "completed", "matches_count": count, "flows_count": available})
			default:
				http.NotFound(w, r)
			}
		}
	}))
	defer pce.Close()
	old := state
	defer func() { state = old }()
	state = &AppState{Profiles: map[string]PCEProfile{"fixture": {PCEURL: pce.URL, OrgID: "1", APIKey: "fixture", APISecret: "fixture"}}}
	ctx, stop := context.WithCancel(t.Context())
	m := &appSweepManager{parent: ctx}
	defer func() {
		stop()
		m.wait()
		if m.downloadRoot != nil {
			_ = m.downloadRoot.Close()
		}
	}()
	mux := http.NewServeMux()
	m.register(mux)
	req := appSweepRequest{Profile: "fixture", Folder: t.TempDir(), Detail: true, Order: "per_app", Concurrency: 3, EndDate: "2025-01-30",
		ExcludeSrc: "group:LG-SCANNERS, app:A-ACTIVEDIRECTORY, app:Billing", ExcludeDst: "app:A-ACTIVEDIRECTORY"}
	run := func() appSweepStatus {
		t.Helper()
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if w := callSweepAPI(mux, "POST", "/api/app-sweep/start", string(body)); w.Code != http.StatusAccepted {
			t.Fatal(w.Code, w.Body.String())
		}
		select {
		case <-m.done:
		case <-time.After(15 * time.Second):
			t.Fatal("sweep timed out", m.snapshot("", 0))
		}
		return m.snapshot("", 0)
	}
	s := run()
	if s.Status != "complete" || s.ExcludedApps != 1 || s.ExcludedDirections != 1 || s.AppsDone != 2 || s.Complete != 4 || s.CleanupWarnings != 0 {
		t.Fatalf("unexpected result: %+v", s)
	}
	b, err := os.ReadFile(filepath.Join(s.OutputDir, sweepCoverageName))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Scope sweepRunScope          `json:"query_scope"`
		Dirs  []sweepDirectionRecord `json:"directions"`
	}
	if err := json.Unmarshal(b, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Scope.Source != req.ExcludeSrc || manifest.Scope.Destination != req.ExcludeDst || !slices.Equal(manifest.Scope.OmittedApps, []string{adSweepApp.Value}) || len(manifest.Dirs) != 4 {
		t.Fatal(manifest)
	}
	for _, d := range manifest.Dirs {
		if d.ExcludedByFilter != (d.Application == peer.Value && d.Direction == sweepSource) || d.Detail != "" || d.DetailInAppReport == "" {
			t.Fatalf("unexpected record: %+v", d)
		}
	}
	for _, pattern := range []string{"*-source.traffic.csv", "*-destination.traffic.csv", ".pending-*"} {
		if paths, err := filepath.Glob(filepath.Join(s.OutputDir, pattern)); err != nil || len(paths) != 0 {
			t.Fatal(paths, err)
		}
	}
	rows := map[string]int{}
	ports := map[string]bool{}
	recoveries := 0
	for _, a := range s.Artifacts {
		w := callSweepAPI(mux, "GET", a.URL, "")
		if w.Code != 200 {
			t.Fatal(a, w.Code)
		}
		if a.Kind != "app_report" && a.Kind != "overlap_recovery" {
			continue
		}
		data, err := csv.NewReader(w.Body).ReadAll()
		if err != nil || len(data) == 0 {
			t.Fatal(data, err)
		}
		pi := slices.Index(data[0], "Port")
		if pi < 0 {
			t.Fatal(data[0])
		}
		if a.Kind == "overlap_recovery" {
			if a.App != pay.Value || a.Direction != sweepDestination || len(data) != 2 || data[1][pi] != "9999" {
				t.Fatalf("wrong recovery contents: %+v %v", a, data)
			}
			recoveries++
			continue
		}
		rows[a.App] = len(data) - 1
		for _, row := range data[1:] {
			ports[row[pi]] = true
		}
	}
	if len(rows) != 2 || rows[pay.Value] != 3 || rows[peer.Value] != 1 || ports["9999"] || len(ports) != 4 || recoveries != 1 {
		t.Fatalf("downloaded traffic not accounted for: rows=%v ports=%v overlap recovery files=%d", rows, ports, recoveries)
	}
	req.ExcludeDst = "app:NoSuchApp"
	fail := run()
	if fail.Status != "failed" || !strings.Contains(fail.Message, "unknown exclusion") || fail.OutputDir != "" {
		t.Fatalf("unsafe fallback on typo: %+v", fail)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(jobs) != 5 || splits != 1 || downloads != 4 || len(deleted) != len(jobs) || inventories != 2 || groups != 2 {
		t.Fatalf("created=%d splits=%d downloads=%d deleted=%v inventories=%d groups=%d", len(jobs), splits, downloads, deleted, inventories, groups)
	}
}
