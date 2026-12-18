package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func TestLegacySweepTermsPreserveObjectIdentity(t *testing.T) {
	picks := []sweepEndpointObject{{Kind: "label_group", Name: "Ops, scanners", Href: "/orgs/1/sec_policy/active/label_groups/7"}}
	for _, want := range []string{"", "192.0.2.0/24, 2001:db8::1"} {
		got, err := legacySweepTerms(describeSweepExclusions(want, picks), picks)
		if err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	for _, unsafe := range []string{"group:Other, 192.0.2.1", "group:Ops, scanners, AD-by-name"} {
		if _, err := legacySweepTerms(unsafe, picks); err == nil {
			t.Fatalf("accepted unverifiable scope %q", unsafe)
		}
	}
}

// The child is killed by the parent after its first real checkpoint. No
// direction, app report, global summary, or orderly shutdown is published.
func TestResumeWorkerCrashFixture(t *testing.T) {
	parent := os.Getenv("SWEEP_RC9_TEST_PARENT")
	if parent == "" {
		t.Skip("subprocess only")
	}
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	app := illumio.Label{Key: "app", Value: "Payments", Href: "/orgs/1/labels/1"}
	a, err := newSweepArtifacts(parent, []illumio.Label{app}, start, start.Add(sweepMaxWindow), true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ProfileName: "fixture", OrgID: "1", PCEURL: os.Getenv("SWEEP_RC9_TEST_PCE")}
	a.resume = newSweepResumeBinding(cfg, appSweepRequest{Profile: "fixture", Detail: true}, a.keys, sweepExclusions{})
	a.checkpointWindows = true
	if err := a.writeRunManifest("in progress", "", true); err != nil {
		t.Fatal(err)
	}
	w := a.beginDirection(0, sweepSource)
	half := ExtractionWindow{Start: start, EndExclusive: start.Add(sweepMaxWindow / 2)}
	if err := w.commit(half, []illumio.TrafficFlow{testSweepFlow("Payments", "Credit", 27, half)}); err != nil {
		t.Fatal(err)
	}
	fmt.Println("DURABLE")
	time.Sleep(time.Minute)
}

func TestResumeHTTPAfterProcessKilled(t *testing.T) {
	var mu sync.Mutex
	var queries []illumio.AsyncQueryRequest
	pce := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/labels"):
			// New app is deliberately not in the historical inventory.
			_ = json.NewEncoder(w).Encode([]illumio.Label{{Key: "app", Value: "Payments", Href: "/orgs/1/labels/1"}, {Key: "app", Value: "AddedLater", Href: "/orgs/1/labels/2"}})
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/async_queries"):
			var q illumio.AsyncQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Error(err)
			}
			queries = append(queries, q)
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"href":"/orgs/1/traffic_flows/async_queries/q%d"}`, len(queries))
		case r.Method == "DELETE":
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/download"):
			fmt.Fprint(w, "[]")
		case strings.Contains(r.URL.Path, "/async_queries/q"):
			fmt.Fprint(w, `{"status":"completed","matches_count":0,"flows_count":0}`)
		default:
			t.Errorf("unexpected fixture request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer pce.Close()
	parent := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestResumeWorkerCrashFixture$")
	cmd.Env = append(os.Environ(), "SWEEP_RC9_TEST_PARENT="+parent, "SWEEP_RC9_TEST_PCE="+pce.URL)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	seen := false
	scan := bufio.NewScanner(out)
	for scan.Scan() {
		if scan.Text() == "DURABLE" {
			seen = true
			break
		}
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if !seen {
		t.Fatal("child never committed its checkpoint", ctx.Err())
	}
	children, err := os.ReadDir(parent)
	if err != nil || len(children) != 1 {
		t.Fatal(children, err)
	}
	from := filepath.Join(parent, children[0].Name())
	before, err := os.ReadFile(filepath.Join(from, sweepCoverageName))
	if err != nil {
		t.Fatal(err)
	}
	old := state
	defer func() { state = old }()
	profile := PCEProfile{PCEURL: pce.URL, OrgID: "1", APIKey: "fixture", APISecret: "fixture"}
	state = &AppState{Profiles: map[string]PCEProfile{"fixture": profile, "different-profile": profile}}
	m := &appSweepManager{parent: ctx}
	defer func() {
		cancel()
		m.wait()
		if m.downloadRoot != nil {
			m.downloadRoot.Close()
		}
	}()
	mux := http.NewServeMux()
	m.register(mux)
	post := func(path string, in map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return callSweepAPI(mux, "POST", "/api/app-sweep/resume"+path, string(data))
	}
	in := map[string]any{"profile_name": "different-profile", "resume_from": from}
	if got := post("/preview", in); got.Code != 400 {
		t.Fatal("accepted mismatched profile", got.Code)
	}
	in["profile_name"] = "fixture"
	in["concurrency"] = 11
	if got := post("/preview", in); got.Code != 400 {
		t.Fatal("accepted invalid concurrency", got.Code)
	}
	in["concurrency"] = 10
	resp := post("/preview", in)
	var preview struct {
		Token   string `json:"resume_token"`
		Confirm bool   `json:"legacy_confirmation_required"`
		Detail  bool   `json:"include_detail"`
		Start   string `json:"start_date"`
		Parent  string `json:"output_parent"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &preview); err != nil || resp.Code != 200 || preview.Token == "" || preview.Confirm || !preview.Detail || preview.Start != "2025-01-01" {
		t.Fatalf("invalid preview: %s", resp.Body)
	}
	in["resume_token"] = "wrong"
	if res := post("", in); res.Code != 409 {
		t.Fatal(res.Code, res.Body)
	}
	in["resume_token"] = preview.Token
	alternate := t.TempDir()
	resolvedAlternate, err := filepath.EvalSymlinks(alternate)
	if err != nil {
		t.Fatal(err)
	}
	in["output_parent"] = alternate
	if res := post("", in); res.Code != 409 {
		t.Fatalf("accepted different output folder without review: %d %s", res.Code, res.Body)
	}
	resp = post("/preview", in)
	if err := json.Unmarshal(resp.Body.Bytes(), &preview); err != nil || resp.Code != 200 || preview.Parent != resolvedAlternate {
		t.Fatalf("alternate output not confirmed: %d %s", resp.Code, resp.Body)
	}
	if files, err := os.ReadDir(alternate); err != nil || len(files) != 0 {
		t.Fatal("preview created files", files, err)
	}
	in["resume_token"] = preview.Token
	if res := post("", in); res.Code != 202 {
		t.Fatal(res.Code, res.Body)
	}
	select {
	case <-m.done:
	case <-ctx.Done():
		t.Fatal("resume timed out")
	}
	s := m.snapshot("", 0)
	if s.Concurrency != 10 || s.Performance == nil || s.Performance.EffectiveConcurrency != 10 || s.Performance.CompletedQueries != 2 || s.Performance.ActiveQueries != 0 {
		t.Fatalf("unexpected resumed sweep performance: %+v", s.Performance)
	}
	if s.Status != "complete" || s.ReusedWindows != 1 || s.AppsDone != 1 || s.AppsTotal != 1 || s.OutputDir == from || filepath.Dir(s.OutputDir) != resolvedAlternate {
		t.Fatalf("%+v", s)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != 2 || queries[0].StartDate != "2025-01-16T00:00:00Z" || queries[1].StartDate != "2025-01-01T00:00:00Z" {
		t.Fatalf("re-queried saved traffic: %+v", queries)
	}
	for _, q := range queries {
		if q.EndDate != "2025-01-31T00:00:00Z" {
			t.Fatal(q.EndDate)
		}
	}
	after, err := os.ReadFile(filepath.Join(from, sweepCoverageName))
	if err != nil || string(after) != string(before) {
		t.Fatal("changed source manifest", err)
	}
	rows := readSweepCSV(t, s.OutputDir, "000001-Payments-traffic.csv")
	if len(rows) != 1 || rows[0]["Port"] != "9300" || rows[0]["Flows"] != "27" {
		t.Fatal(rows)
	}
}
