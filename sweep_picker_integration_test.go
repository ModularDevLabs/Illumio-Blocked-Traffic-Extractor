package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Round-trip the picker's actual JSON through the start API, inspecting the
// requests sent to a local test PCE, not just the displayed selection names.
func TestSweepPickerDiscoveryThroughTraffic(t *testing.T) {
	const name = "Shared, East"
	app := illumio.Label{Key: "app", Value: name, Href: "/orgs/1/labels/1"}
	env := illumio.Label{Key: "env", Value: name, Href: "/orgs/1/labels/2"}
	scanners := illumio.LabelGroup{Name: "LG-SCANNERS", Href: "/orgs/1/sec_policy/active/label_groups/3"}
	networks := illumio.IPList{Name: name, Href: "/orgs/1/sec_policy/active/ip_lists/4"}
	var mu sync.Mutex
	renamed, deleted := false, false
	var queries []illumio.AsyncQueryRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		path := r.URL.Path
		switch {
		case r.Method == "GET" && strings.HasSuffix(path, "/labels"):
			e := env
			if renamed {
				e.Value = "Renamed environment"
			}
			send([]illumio.Label{app, e})
		case r.Method == "GET" && strings.HasSuffix(path, "/label_groups"):
			send([]illumio.LabelGroup{scanners})
		case r.Method == "GET" && strings.HasSuffix(path, "/ip_lists"):
			l := networks
			// A name reused for a new object must not silently retarget an old pick.
			if deleted {
				l.Href = "/orgs/1/sec_policy/active/ip_lists/99"
			}
			send([]illumio.IPList{l})
		case r.Method == "POST" && strings.HasSuffix(path, "/traffic_flows/async_queries"):
			var q illumio.AsyncQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Error(err)
				http.Error(w, "invalid query", 400)
				return
			}
			queries = append(queries, q)
			w.WriteHeader(http.StatusCreated)
			send(map[string]string{"href": fmt.Sprintf("/orgs/1/traffic_flows/async_queries/q%d", len(queries))})
		case r.Method == "GET" && strings.HasSuffix(path, "/download"):
			send([]any{})
		case r.Method == "GET" && strings.Contains(path, "/traffic_flows/async_queries/q"):
			send(map[string]any{"status": "completed", "matches_count": 0, "flows_count": 0})
		case r.Method == "DELETE" && strings.Contains(path, "/traffic_flows/async_queries/q"):
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected PCE endpoint %s %s", r.Method, path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	old := state
	state = &AppState{Profiles: map[string]PCEProfile{"fixture": {PCEURL: server.URL, OrgID: "1", APIKey: "fixture-key", APISecret: "fixture-secret"}}}
	defer func() { state = old }()
	ctx, stop := context.WithCancel(t.Context())
	manager := &appSweepManager{parent: ctx}
	defer func() {
		stop()
		manager.wait()
		if manager.downloadRoot != nil {
			_ = manager.downloadRoot.Close()
		}
	}()
	mux := http.NewServeMux()
	manager.register(mux)
	mux.HandleFunc("/api/discovery", handleDiscovery)
	mux.HandleFunc("/api/discovery/cached", handleCachedDiscovery)
	const profile = `{"profile_name":"fixture"}`
	if w := callSweepAPI(mux, "POST", "/api/discovery?view=sweep", profile); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	w := callSweepAPI(mux, "POST", "/api/discovery/cached?view=sweep", profile)
	var catalog struct {
		ID      string              `json:"catalog_id"`
		Objects []map[string]string `json:"endpointObjects"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &catalog) != nil || catalog.ID == "" {
		t.Fatalf("picker could not restore its catalog: %d %s", w.Code, w.Body.String())
	}
	byHref := map[string]map[string]string{}
	for _, row := range catalog.Objects {
		byHref[row["href"]] = row
	}
	if len(byHref) != 4 || byHref[app.Href]["name"] != name || byHref[env.Href]["dimension"] != "env" || byHref[scanners.Href]["name"] != scanners.Name || byHref[networks.Href]["name"] != name {
		t.Fatalf("distinct options lost in catalog: %v", catalog.Objects)
	}
	body, err := json.Marshal(map[string]any{
		"profile_name": "fixture", "save_path": t.TempDir(), "end_date": "2025-01-30", "order": "per_app",
		"catalog_id": catalog.ID, "exclude_src_objects": []map[string]string{byHref[scanners.Href], byHref[networks.Href]},
		"exclude_dst_objects": []map[string]string{byHref[env.Href]},
	})
	if err != nil {
		t.Fatal(err)
	}
	run := func(wantOK bool) {
		t.Helper()
		w := callSweepAPI(mux, "POST", "/api/app-sweep/start", string(body))
		if !wantOK && (w.Code == http.StatusBadRequest || w.Code == http.StatusConflict) {
			return
		}
		if w.Code != http.StatusAccepted {
			t.Fatal(w.Code, w.Body.String())
		}
		select {
		case <-manager.done:
		case <-time.After(8 * time.Second):
			t.Fatal("sweep failed to finish")
		}
		s := manager.snapshot("", 0)
		if wantOK {
			if s.Status != "complete" || s.AppsDone != 1 || s.DirectionsDone != 2 {
				t.Fatalf("both directions of the nonexcluded app should complete: %+v", s)
			}
		} else if s.Status != "failed" || s.OutputDir != "" {
			t.Fatalf("stale selections did not stop before collection: %+v", s)
		}
	}
	run(true)
	mu.Lock()
	success := append([]illumio.AsyncQueryRequest(nil), queries...)
	renamed = true
	mu.Unlock()
	if len(success) != 2 {
		t.Fatalf("wanted inbound and outbound; got %d jobs", len(success))
	}
	anchor := func(side illumio.IncludeExclude) string {
		if len(side.Include) == 1 && len(side.Include[0]) == 1 && side.Include[0][0].Label != nil {
			return side.Include[0][0].Label.Href
		}
		return ""
	}
	for i, q := range success {
		s, d := q.Sources.Exclude, q.Destinations.Exclude
		srcIDs := map[string]bool{}
		for _, ref := range s {
			if ref.LabelGroup != nil {
				srcIDs["group:"+ref.LabelGroup.Href] = true
			}
			if ref.IPList != nil {
				srcIDs["list:"+ref.IPList.Href] = true
			}
		}
		if len(s) != 2 || !srcIDs["group:"+scanners.Href] || !srcIDs["list:"+networks.Href] || len(d) != 1 || d[0].Label == nil || d[0].Label.Href != env.Href {
			t.Fatalf("query %d lost, swapped, or retargeted exclusions: src=%+v dst=%+v", i, s, d)
		}
		a, b := anchor(q.Sources), anchor(q.Destinations)
		if i == 0 && (a != app.Href || b != "") || i == 1 && (a != "" || b != app.Href) {
			t.Fatalf("expected the same-name app to remain in scope on both axes: %q %q", a, b)
		}
	}
	run(false) // Same href with a different display name.
	mu.Lock()
	renamed, deleted = false, true
	mu.Unlock()
	run(false) // Same display name on a different href.
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != len(success) {
		t.Errorf("stale selections submitted %d extra traffic queries", len(queries)-len(success))
	}
}
