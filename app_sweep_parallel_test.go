package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Gate real async PCE jobs individually. Measuring from POST to DELETE tests
// the bound on actual outstanding traffic jobs, not just simultaneous requests
// to the HTTP server. A slow Alpha sibling cannot hide a finished Alpha CSV.
func TestSweepConcurrentTrafficExports(t *testing.T) {
	var reference map[string]string
	for _, tc := range []struct {
		slots int
		order string
		stop  bool
	}{{1, "per_app", false}, {2, "per_app", false}, {3, "per_app", false}, {3, "sources_first", false}, {3, "per_app", true}, {3, "sources_first", true}} {
		t.Run(fmt.Sprintf("%s_%d_stop_%t", tc.order, tc.slots, tc.stop), func(t *testing.T) {
			apps := []string{"Alpha", "Beta", "Delta", "Gamma"}
			held := make(chan struct{})
			releaseAlpha := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(held) }) }
			created := make(chan string, 2*len(apps))
			polled := make(chan string, 2*len(apps))
			var mu sync.Mutex
			active, finished := map[string]bool{}, map[string]bool{}
			peak := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if strings.HasSuffix(r.URL.Path, "/labels") {
					var labels []illumio.Label
					for _, name := range apps {
						labels = append(labels, illumio.Label{Key: "app", Href: "/orgs/1/labels/" + name, Value: name})
					}
					_ = json.NewEncoder(w).Encode(labels)
					return
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/async_queries") {
					var q illumio.AsyncQueryRequest
					if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
						http.Error(w, "invalid query", http.StatusBadRequest)
						return
					}
					name, direction := "", ""
					for axis, side := range map[string]illumio.IncludeExclude{"source": q.Sources, "destination": q.Destinations} {
						if len(side.Include) == 1 && len(side.Include[0]) == 1 && side.Include[0][0].Label != nil {
							name, direction = path.Base(side.Include[0][0].Label.Href), axis
						}
					}
					if !slices.Contains(apps, name) {
						http.Error(w, "expected application selector", http.StatusBadRequest)
						return
					}
					job := name + "-" + direction
					mu.Lock()
					if direction == "destination" {
						for _, app := range apps {
							if (tc.order == "sources_first" || app == name) && !finished[app+"-source"] {
								t.Errorf("started %s before %s-source finished", job, app)
							}
						}
					}
					if active[job] || finished[job] {
						t.Errorf("duplicate job %s", job)
					}
					active[job] = true
					peak = max(peak, len(active))
					mu.Unlock()
					created <- job
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]string{"href": "/orgs/1/traffic_flows/async_queries/" + job})
					return
				}
				download := strings.HasSuffix(r.URL.Path, "/download")
				job := path.Base(strings.TrimSuffix(r.URL.Path, "/download"))
				switch {
				case r.Method == http.MethodDelete:
					mu.Lock()
					delete(active, job)
					finished[job] = true
					mu.Unlock()
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodGet:
					if !download {
						polled <- job
					}
					var alpha <-chan struct{}
					if strings.HasPrefix(job, "Alpha-") {
						alpha = releaseAlpha
					}
					select {
					case <-held:
					case <-alpha:
					case <-r.Context().Done():
						return
					}
					// Both directional queries see the very same traffic.
					rowCount := 0
					if job == "Alpha-source" || job == "Beta-destination" {
						rowCount = 1
					}
					switch {
					case !download:
						_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "matches_count": rowCount, "flows_count": rowCount})
					case rowCount == 0:
						fmt.Fprint(w, "[]")
					default:
						fmt.Fprint(w, `[{"src":{"ip":"192.0.2.1","workload":{"labels":[{"key":"app","value":"Alpha"}]}},"dst":{"ip":"192.0.2.2","workload":{"labels":[{"key":"app","value":"Beta"}]}},"num_connections":7,"service":{"port":443,"proto":6,"process_name":"web-test"},"policy_decision":"allowed","timestamp_range":{"first_detected":"2025-01-24T12:00:00Z","last_detected":"2025-01-25T12:00:00Z"}}]`)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			old := state
			defer func() { state = old }()
			state = &AppState{Profiles: map[string]PCEProfile{"fixture": {PCEURL: server.URL, OrgID: "1", APIKey: "fixture", APISecret: "fixture"}}}
			ctx, stop := context.WithCancel(context.Background())
			m := &appSweepManager{parent: ctx}
			mux := http.NewServeMux()
			m.register(mux)
			defer func() {
				stop()
				release()
				m.wait()
				if m.downloadRoot != nil {
					m.downloadRoot.Close()
				}
			}()
			dir := t.TempDir()
			request := func(slots int) string {
				raw, _ := json.Marshal(map[string]any{"profile_name": "fixture", "end_date": "2025-01-30", "save_path": dir, "order": tc.order, "concurrency": slots, "include_detail": true, "keep_directional_detail": true})
				return string(raw)
			}
			if tc.slots == 1 {
				for _, invalid := range []int{-1, 0, 11} {
					if w := callSweepAPI(mux, "POST", "/api/app-sweep/start", request(invalid)); w.Code != 400 {
						t.Fatalf("concurrency=%d: expected 400, got %d", invalid, w.Code)
					}
				}
			}
			if w := callSweepAPI(mux, "POST", "/api/app-sweep/start", request(tc.slots)); w.Code != 202 {
				t.Fatalf("start: %d %s", w.Code, w.Body)
			}
			var first []string
			for range tc.slots {
				select {
				case job := <-created:
					first = append(first, job)
				case <-time.After(5 * time.Second):
					t.Fatalf("only reached %d/%d concurrent queries: %v", len(first), tc.slots, first)
				}
			}
			var status struct {
				Concurrency int                               `json:"concurrency"`
				Performance *sweepMetrics                     `json:"performance"`
				Active      []struct{ App, Direction string } `json:"active_queries"`
			}
			reply := callSweepAPI(mux, "GET", "/api/app-sweep/status", "")
			if err := json.Unmarshal(reply.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			var displayed []string
			for _, query := range status.Active {
				displayed = append(displayed, query.App+"-"+query.Direction)
			}
			slices.Sort(first)
			slices.Sort(displayed)
			if status.Concurrency != tc.slots || !slices.Equal(displayed, first) {
				t.Fatalf("configured %d active %v, status: %+v", tc.slots, first, status)
			}
			if p := status.Performance; p == nil || p.EffectiveConcurrency != tc.slots || p.ActiveQueries != tc.slots || p.TotalRequests < int64(tc.slots+1) {
				t.Fatalf("expected %d active jobs plus discovery requests, got %+v", tc.slots, p)
			}
			close(releaseAlpha)
			// For sources-first, the barrier holds Alpha's destination until
			// the other sources finish. The source CSV must still publish.
			wantDirs := 2
			if tc.order == "sources_first" {
				wantDirs = 1
			}
			deadline := time.Now().Add(5 * time.Second)
			var s appSweepStatus
			ready := func(s appSweepStatus) bool {
				if s.DirectionsDone < wantDirs {
					return false
				}
				if wantDirs == 1 {
					return true // source-only is still accessible; no premature handoff
				}
				for _, f := range s.Artifacts {
					if f.App == "Alpha" && f.Kind == "app_report" && f.Direction == "both" && f.Coverage == "complete" {
						return true
					}
				}
				return false
			}
			for {
				s = m.snapshot("", 0)
				if ready(s) {
					break
				}
				if !s.Running || time.Now().After(deadline) {
					t.Fatalf("did not publish Alpha while other queries were held: %+v", s)
				}
				time.Sleep(time.Millisecond)
			}
			progress := map[string]string{}
			for _, f := range s.Artifacts {
				if f.App != "Alpha" || !strings.HasSuffix(f.Name, ".csv") {
					continue
				}
				w := callSweepAPI(mux, "GET", f.URL, "")
				if w.Code != 200 {
					t.Fatalf("could not download early %s: %d", f.Name, w.Code)
				}
				progress[f.Name] = w.Body.String()
			}
			wantFiles := wantDirs * 2
			if wantDirs == 2 {
				wantFiles++ // shareable app CSV is available before the slower apps finish
			}
			if !s.Running || len(progress) != wantFiles {
				t.Fatalf("unexpected early summary/detail/handoff downloads: %+v", s)
			}
			check := func(data string, want map[string]string) {
				t.Helper()
				rows, err := csv.NewReader(strings.NewReader(data)).ReadAll()
				if err != nil || len(rows) != 2 {
					t.Fatalf("want a single returned row: %v %v", rows, err)
				}
				for header, expected := range want {
					col := slices.Index(rows[0], header)
					if col < 0 || rows[1][col] != expected {
						t.Errorf("%s: expected %q, got %v", header, expected, rows[1])
					}
				}
			}
			check(progress["000001-Alpha-source.traffic.csv"], map[string]string{"Source IP": "192.0.2.1", "Destination IP": "192.0.2.2", "Port": "443", "Policy Decision": "allowed", "Process Name": "web-test", "Flows": "7"})
			wantOutbound := map[string]string{"Direction": "Outbound", "Application": "Alpha", "Peer Application": "Beta", "Observed As": "Source", "Flows": "7"}
			if wantDirs == 2 {
				check(progress["000001-Alpha-traffic.csv"], wantOutbound)
			}
			if tc.stop {
				// All three held siblings must have received their POST response
				// (thus their query ID) before we assert their DELETE on cancel.
				// In particular Alpha's worker may only just be submitting Gamma.
				var ready int
				for ready < tc.slots {
					select {
					case job := <-polled:
						if !strings.HasPrefix(job, "Alpha-") {
							ready++
						}
					case <-time.After(5 * time.Second):
						t.Fatal("not all outstanding jobs reached PCE status polling")
					}
				}
				if w := callSweepAPI(mux, "POST", "/api/app-sweep/cancel", fmt.Sprintf(`{"run_id":%q}`, s.RunID)); w.Code != 200 {
					t.Fatal(w.Code)
				}
			} else {
				release()
			}
			select {
			case <-m.done:
			case <-time.After(5 * time.Second):
				t.Fatal("sweep workers did not terminate")
			}
			last := m.snapshot("", 0)
			mu.Lock()
			if peak != tc.slots || len(active) != 0 {
				t.Errorf("configured %d, peak %d, outstanding after finish %v", tc.slots, peak, active)
			}
			mu.Unlock()
			output := map[string]string{}
			for _, f := range last.Artifacts {
				if strings.HasSuffix(f.Name, ".csv") {
					w := callSweepAPI(mux, "GET", f.URL, "")
					if w.Code != 200 {
						t.Fatalf("download %s: %d", f.Name, w.Code)
					}
					output[f.Name] = w.Body.String()
				}
			}
			for name, contents := range progress {
				if output[name] != contents {
					t.Errorf("progressive artifact %s disappeared or changed", name)
				}
			}
			if tc.stop {
				if last.Status != "cancelled" || output["dependencies_PARTIAL.csv"] == "" {
					t.Fatalf("cancelled sweep lost partial report: %+v", last)
				}
				if wantDirs == 1 {
					wantOutbound["App Coverage"] = "partial"
					check(output["000001-Alpha-traffic_PARTIAL.csv"], wantOutbound)
				}
				return
			}
			if last.Status != "complete" || last.AppsDone != len(apps) || last.DirectionsDone != 2*len(apps) || len(output) != 5*len(apps)+1 {
				t.Fatalf("unexpected final coverage: %+v", last)
			}
			check(output["000001-Alpha-traffic.csv"], wantOutbound)
			check(output["000002-Beta-traffic.csv"], map[string]string{"Direction": "Inbound", "Application": "Beta", "Peer Application": "Alpha", "Observed As": "Destination", "Flows": "7"})
			check(output["dependencies.csv"], map[string]string{"Flows": "7"})
			if reference == nil {
				reference = output
			} else if !maps.Equal(reference, output) {
				t.Error("serial and parallel summary, per-direction traffic detail, or combined CSVs differ")
			}
		})
	}
}
