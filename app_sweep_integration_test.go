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
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func callSweepAPI(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Origin", "http://example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Request the embedded page as served, not just its JS in a test VM: the
// browser refuses inline scripts which do not have a matching CSP nonce.
func TestSweepPageLoadsControllerUnderServedCSP(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	(&appSweepManager{}).register(mux)
	handler := securityHeaders(mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: HTTP %d", path, w.Code)
		}
		return w
	}
	page := get("/app-sweep")
	csp := page.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("unexpected script policy: %s", csp)
	}
	if regexp.MustCompile(`(?is)<script\b[^>]*>\s*[^<\s]`).MatchString(page.Body.String()) {
		t.Fatal("sweep markup contains inline code; keep its scripts in same-origin assets")
	}
	if !strings.Contains(page.Body.String(), `<script src="/assets/app-sweep.js"></script>`) {
		t.Fatal("sweep page does not load its same-origin controller")
	}
	js := get("/assets/app-sweep.js")
	if !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") || !strings.Contains(js.Body.String(), "/api/profiles/get") {
		t.Fatal("sweep controller missing or not served as JavaScript")
	}
}

// Exercise discovery, both selector axes, early exports, the extraction slot,
// cancellation and final CSV via the real HTTP client against a local PCE.
func TestSweepHTTPAndProgressiveExports(t *testing.T) {
	for _, tc := range []struct {
		order  string
		cancel bool
	}{{"", false}, {"per_app", false}, {"per_app", true}} {
		t.Run(fmt.Sprintf("order=%s/cancel=%v", tc.order, tc.cancel), func(t *testing.T) {
			old := state
			defer func() { state = old }()
			const alpha = "/orgs/1/labels/1"
			const beta = "/orgs/1/labels/2"
			var mu sync.Mutex
			var jobs []string
			paused, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			resume := func() { once.Do(func() { close(release) }) }
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if k, s, ok := r.BasicAuth(); !ok || k != "fixture-key" || s != "fixture-secret" {
					t.Error("wrong saved credentials")
					w.WriteHeader(403)
					return
				}
				switch {
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/labels"):
					_ = json.NewEncoder(w).Encode([]illumio.Label{{Key: "env", Value: "Alpha", Href: "/orgs/1/labels/3"}, {Key: "app", Value: "Beta", Href: beta}, {Key: "app", Value: "Alpha", Href: alpha}})
				case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/async_queries"):
					var q illumio.AsyncQueryRequest
					if e := json.NewDecoder(r.Body).Decode(&q); e != nil {
						t.Error(e)
						w.WriteHeader(400)
						return
					}
					if q.StartDate != "2025-01-01T00:00:00Z" || q.EndDate != "2025-01-31T00:00:00Z" || q.PolicyDecisions == nil || len(q.PolicyDecisions) != 0 {
						t.Errorf("unexpected time/scope: %s..%s %+v", q.StartDate, q.EndDate, q.PolicyDecisions)
					}
					filter := func(side illumio.IncludeExclude) string {
						if len(side.Include) == 1 && len(side.Include[0]) == 1 && side.Include[0][0].Label != nil {
							return side.Include[0][0].Label.Href
						}
						if len(side.Include) != 1 || len(side.Include[0]) != 0 {
							t.Error("expected wildcard")
						}
						return ""
					}
					src, dst := filter(q.Sources), filter(q.Destinations)
					if (src == "") == (dst == "") {
						t.Error("expected exactly one app filter")
					}
					mu.Lock()
					jobs = append(jobs, src+":"+dst)
					id := len(jobs)
					mu.Unlock()
					if id == 2 {
						close(paused)
						select {
						case <-release:
						case <-r.Context().Done():
							return
						}
					}
					w.WriteHeader(201)
					_ = json.NewEncoder(w).Encode(map[string]string{"href": fmt.Sprintf("/orgs/1/traffic_flows/async_queries/q%d", id)})
				case r.Method == "DELETE":
					w.WriteHeader(204)
				default:
					download := strings.HasSuffix(r.URL.Path, "/download")
					path := strings.TrimSuffix(r.URL.Path, "/download")
					var id int
					if _, e := fmt.Sscanf(filepath.Base(path), "q%d", &id); e != nil {
						t.Error(e)
						w.WriteHeader(404)
						return
					}
					mu.Lock()
					view := jobs[id-1]
					mu.Unlock()
					rows := []map[string]any{}
					if view == alpha+":" || view == ":"+beta {
						ep := func(app, label, ip string) any {
							return map[string]any{"ip": ip, "workload": map[string]any{"href": "/workloads/" + app, "labels": []map[string]string{{"key": "app", "value": app, "href": label}}}}
						}
						rows = append(rows, map[string]any{"src": ep("Alpha", alpha, "192.0.2.1"), "dst": ep("Beta", beta, "198.51.100.2"), "num_connections": 7, "service": map[string]int{"port": 443, "proto": 6}, "policy_decision": "allowed", "timestamp_range": map[string]string{"first_detected": "2025-01-20T12:00:00Z"}})
					}
					if download {
						_ = json.NewEncoder(w).Encode(rows)
					} else {
						_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "matches_count": len(rows), "flows_count": len(rows)})
					}
				}
			}))
			defer mock.Close()
			state = &AppState{Profiles: map[string]PCEProfile{"fixture": {PCEURL: mock.URL, OrgID: "1", APIKey: "fixture-key", APISecret: "fixture-secret", TrafficScope: trafficScopeBlocked}}}
			ctx, stop := context.WithCancel(context.Background())
			m := &appSweepManager{parent: ctx}
			mux := http.NewServeMux()
			m.register(mux)
			defer func() {
				resume()
				stop()
				m.wait()
				if m.downloadRoot != nil {
					m.downloadRoot.Close()
				}
			}()
			folder := t.TempDir()
			raw, _ := json.Marshal(appSweepRequest{Profile: "fixture", Folder: folder, EndDate: "2025-01-30", Order: tc.order, Detail: true, KeepDirectionalDetail: true})
			w := callSweepAPI(mux, "POST", "/api/app-sweep/start", string(raw))
			if w.Code != 202 {
				t.Fatal(w.Code, w.Body.String())
			}
			select {
			case <-paused:
			case <-time.After(5 * time.Second):
				t.Fatal("first direction was not published", m.snapshot("", 0))
			}
			s := m.snapshot("", 0)
			if !s.Running || s.AppsDone != 0 || s.DirectionsDone != 1 || s.AppsTotal != 2 || s.ArtifactCount < 3 {
				t.Fatalf("unexpected progressive status: %+v", s)
			}
			if filepath.Dir(s.OutputDir) != folder {
				t.Fatal(s.OutputDir)
			}
			for _, f := range s.Artifacts {
				if w := callSweepAPI(mux, "GET", f.URL, ""); w.Code != 200 || w.Body.Len() == 0 {
					t.Fatalf("early artifact failed: %s %d", f.URL, w.Code)
				}
			}
			if w := callSweepAPI(mux, "GET", "/api/app-sweep/artifact?run_id="+s.RunID+"&name=unknown", ""); w.Code != 404 {
				t.Fatal(w.Code)
			}
			if w := callSweepAPI(mux, "POST", "/api/app-sweep/start", string(raw)); w.Code != 409 {
				t.Fatal(w.Code)
			}
			if _, _, e := beginExtraction(Config{Days: 1, ChunkIntvl: "24h", SavePath: folder, FileName: "manual.csv", ProfileName: "fixture"}); e == nil || !strings.Contains(e.Error(), "already running") {
				t.Fatalf("manual extraction did not respect slot: %v", e)
			}
			if w := callSweepAPI(mux, "POST", "/api/app-sweep/cancel", `{"run_id":"stale"}`); w.Code != 409 {
				t.Fatal(w.Code)
			}
			if tc.cancel {
				if w := callSweepAPI(mux, "POST", "/api/app-sweep/cancel", fmt.Sprintf(`{"run_id":%q}`, s.RunID)); w.Code != 200 {
					t.Fatal(w.Code)
				}
			} else {
				resume()
			}
			select {
			case <-m.done:
			case <-time.After(10 * time.Second):
				t.Fatal("sweep did not finish")
			}
			last := m.snapshot("", 0)
			if last.Running || state.SweepActive {
				t.Fatal("slot not released")
			}
			if len(m.snapshot(s.RunID, s.ArtifactCount).Artifacts) != last.ArtifactCount-s.ArtifactCount {
				t.Fatal("incremental artifact cursor mismatch")
			}
			if tc.cancel {
				if last.Status != "cancelled" || last.AppsDone != 0 {
					t.Fatalf("unexpected cancel result: %+v", last)
				}
				if _, e := os.Stat(filepath.Join(s.OutputDir, "dependencies_PARTIAL.csv")); e != nil {
					t.Fatal(e)
				}
				return
			}
			want := []string{alpha + ":", beta + ":", ":" + alpha, ":" + beta}
			if tc.order == "per_app" {
				want = []string{alpha + ":", ":" + alpha, beta + ":", ":" + beta}
			}
			if !slices.Equal(jobs, want) {
				t.Fatalf("filters got %v want %v", jobs, want)
			}
			if last.Status != "complete" || last.AppsDone != 2 || last.DirectionsDone != 4 || last.Complete != 4 || last.Missing != 0 || last.Capped != 0 {
				t.Fatalf("unexpected final state: %+v", last)
			}
			f, e := os.Open(filepath.Join(s.OutputDir, "dependencies.csv"))
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			rows, e := csv.NewReader(f).ReadAll()
			if e != nil {
				t.Fatal(e)
			}
			k := slices.Index(rows[0], "Flows")
			if len(rows) != 2 || k < 0 || rows[1][k] != "7" {
				t.Fatalf("Alpha→Beta must be counted once, not once per direction: %v", rows)
			}
		})
	}
}

func TestSweepUTCAndRequests(t *testing.T) {
	now := time.Date(2026, 3, 1, 21, 0, 0, 0, time.FixedZone("UTC-6", -6*3600)) // March 2 UTC
	s, e, err := sweepDates("", "", now)
	if err != nil || s.Format(time.DateOnly) != "2026-01-31" || e.Format(time.DateOnly) != "2026-03-02" {
		t.Fatal(s, e, err)
	}
	for _, d := range []string{"bad", "2026-03-02", "2026-03-04"} {
		if _, _, e := sweepDates("", d, now); e == nil {
			t.Fatal(d)
		}
	}
	m := &appSweepManager{parent: context.Background()}
	mux := http.NewServeMux()
	m.register(mux)
	for _, input := range []string{`{"profile_name":""}`, `{"pce_url":"http://example.com"}`, `{"order":"anything"}`} {
		if w := callSweepAPI(mux, "POST", "/api/app-sweep/start", input); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/app-sweep/start", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

func TestCancelledScheduledJobDoesNotStartAfterSweep(t *testing.T) {
	old := state
	state = &AppState{SweepActive: true}
	defer func() { state = old }()
	manager := &AutomationManager{storePath: filepath.Join(t.TempDir(), "automation.json"), data: automationStoreData{
		Templates: map[string]ReportTemplate{"t": {ID: "t", ProfileName: "unused"}},
		Runs:      []AutomationRun{{ID: "r", TemplateID: "t", Status: "queued"}},
	}}
	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		go func() { manager.executeRun(context.Background(), "r"); close(done) }()
		synctest.Wait()
		if e := manager.cancelQueuedRun("r"); e != nil {
			t.Fatal(e)
		}
		state.Mu.Lock()
		state.SweepActive = false
		state.Mu.Unlock()
		<-done
		if r := manager.data.Runs[0]; r.Status != "cancelled" || !r.StartedAt.IsZero() {
			t.Fatalf("unexpected scheduled run: %+v", r)
		}
	})
}
