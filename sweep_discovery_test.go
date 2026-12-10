package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

func TestSweepDiscoveryUsesFullInventoryWithoutLeakingIt(t *testing.T) {
	old := state
	defer func() { state = old }()
	p := PCEProfile{PCEURL: "https://pce.example", OrgID: "1", APIKey: "private-key", APISecret: "private-secret"}
	const groupHref = "/orgs/1/sec_policy/active/label_groups/712"
	const ipHref = "/orgs/1/sec_policy/active/ip_lists/811"
	state = &AppState{Profiles: map[string]PCEProfile{"customer": p}, DiscoveryCache: &DiscoveryData{
		Labels:      []illumio.Label{{Key: "app", Value: "Duplicate", Href: "/orgs/1/labels/2"}},
		LabelGroups: []illumio.LabelGroup{{Name: "Duplicate", Href: groupHref}},
		IPLists:     []illumio.IPList{{Name: "Duplicate", Href: ipHref}},
		Services:    []illumio.Service{{Name: "unrelated-service"}},
	}}
	cfg, err := resolveConfigCredentials(Config{ProfileName: "customer"})
	if err != nil {
		t.Fatal(err)
	}
	state.DiscoveryKey = discoveryCacheKey(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/discovery/cached", handleCachedDiscovery)
	const body = `{"profile_name":"customer"}`
	const path = "/api/discovery/cached?view=sweep"
	w := callSweepAPI(mux, http.MethodPost, path, body)
	var reply struct {
		Success   bool                  `json:"success"`
		CatalogID string                `json:"catalog_id"`
		Objects   []sweepEndpointObject `json:"endpointObjects"`
	}
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &reply) != nil || !reply.Success || reply.CatalogID == "" || len(reply.Objects) != 3 {
		t.Fatalf("unexpected picker reply: %d %s", w.Code, w.Body)
	}
	for _, secret := range []string{p.APIKey, p.APISecret, state.DiscoveryKey, "unrelated-service"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("unexpected exposure in picker response")
		}
	}
	if regular := callSweepAPI(mux, http.MethodPost, "/api/discovery/cached", body); regular.Code != 200 || strings.Contains(regular.Body.String(), "catalog_id") || strings.Contains(regular.Body.String(), ipHref) {
		t.Fatal("regular API changed", regular.Code, regular.Body)
	}
	for _, bad := range []string{`{}`, `{"profile_name":"nonexistent"}`, `{"profile_name":"customer","api_secret":"override"}`} {
		if got := callSweepAPI(mux, http.MethodPost, path, bad); got.Code != 400 {
			t.Fatal(bad, got.Code)
		}
	}
	if got := callSweepAPI(mux, http.MethodGet, path, body); got.Code != 405 {
		t.Fatal("GET allowed", got.Code)
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Origin", "http://outside.example")
	foreign := httptest.NewRecorder()
	mux.ServeHTTP(foreign, request)
	if foreign.Code != 403 {
		t.Fatal("cross-origin discovery", foreign.Code)
	}
	p.APISecret = "rotated"
	state.Profiles["customer"] = p
	if got := callSweepAPI(mux, http.MethodPost, path, body); got.Code != 204 || got.Body.Len() != 0 {
		t.Fatal("credential change must miss", got.Code, got.Body)
	}
}

func TestSweepDiscoveryCachesOnlyCompleteEndpointCollections(t *testing.T) {
	var unavailable atomic.Bool
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/labels"):
			_ = json.NewEncoder(w).Encode([]illumio.Label{{Key: "app", Value: "Payments", Href: "/orgs/1/labels/4"}})
		case strings.HasSuffix(r.URL.Path, "/active/ip_lists"):
			_, _ = w.Write([]byte("[]"))
		case strings.HasSuffix(r.URL.Path, "/active/label_groups"):
			if unavailable.Load() {
				http.Error(w, "not permitted", 403)
				return
			}
			_, _ = w.Write([]byte("[]"))
		default:
			t.Errorf("should not require unrelated policy endpoint %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	old := state
	defer func() { state = old }()
	p := PCEProfile{PCEURL: s.URL, OrgID: "1", APIKey: "fixture", APISecret: "fixture"}
	state = &AppState{Profiles: map[string]PCEProfile{"saved": p}, DiscoveryDone: 5}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/discovery", handleDiscovery)
	mux.HandleFunc("/api/discovery/cached", handleCachedDiscovery)
	call := func(endpoint string) *httptest.ResponseRecorder {
		return callSweepAPI(mux, http.MethodPost, endpoint, `{"profile_name":"saved"}`)
	}
	const load = "/api/discovery?view=sweep"
	const cached = "/api/discovery/cached?view=sweep"
	if got := call(cached); got.Code != 204 || calls.Load() != 0 {
		t.Fatal(got.Code, calls.Load())
	}
	unavailable.Store(true)
	if got := call(load); got.Code != 400 {
		t.Fatal("expected failed discovery", got.Code, got.Body)
	}
	if got := call(cached); got.Code != 204 {
		t.Fatal("failed discovery cached a partial list", got.Code)
	}
	unavailable.Store(false)
	before := calls.Load()
	if got := call(load); got.Code != 200 {
		t.Fatal(got.Code, got.Body)
	}
	if got := call(cached); got.Code != 200 || !strings.Contains(got.Body.String(), "Payments") || calls.Load() != before+3 {
		t.Fatal(got.Code, got.Body, calls.Load()-before)
	}
	if got := call("/api/discovery/cached"); got.Code != 204 || state.DiscoveryCache != nil || state.DiscoveryDone != 5 {
		t.Fatal("sweep interfered with regular extractor", got.Code)
	}
}
