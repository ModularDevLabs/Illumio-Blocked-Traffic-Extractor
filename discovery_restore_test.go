package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

func TestRestoreDiscoveryOnlyForMatchingSavedConnection(t *testing.T) {
	previous := state
	t.Cleanup(func() { state = previous })
	profile := PCEProfile{PCEURL: "https://pce.example", OrgID: "1", APIKey: "example-key", APISecret: "initial-secret"}
	state = &AppState{Profiles: map[string]PCEProfile{"customer": profile}}
	cfg, err := resolveConfigCredentials(Config{ProfileName: "customer"})
	if err != nil {
		t.Fatal(err)
	}
	state.DiscoveryCache = &DiscoveryData{
		Labels:   []illumio.Label{{Key: "bu", Value: "Example BU", Href: "internal-href"}},
		Services: []illumio.Service{{Name: "Example Service"}},
	}
	state.DiscoveryKey = discoveryCacheKey(cfg)
	request := func(origin string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://localhost/api/discovery/cached", strings.NewReader(`{"profile_name":"customer"}`))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		handleCachedDiscovery(w, r)
		return w
	}
	w := request("http://localhost")
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache hit: status %d, headers %v", w.Code, w.Header())
	}
	for _, want := range []string{"Example BU", "Example Service", `"bu"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("missing UI option %q", want)
		}
	}
	for _, private := range []string{"internal-href", cfg.APISecret, cfg.APIKey, state.DiscoveryKey} {
		if strings.Contains(w.Body.String(), private) {
			t.Error("cache endpoint leaked private data")
		}
	}
	if request("https://other.example").Code != http.StatusForbidden {
		t.Fatal("cache did not reject cross-origin POST")
	}
	for _, change := range []func(*PCEProfile){
		func(p *PCEProfile) { p.PCEURL = "https://elsewhere.example" },
		func(p *PCEProfile) { p.OrgID = "2" },
		func(p *PCEProfile) { p.APIKey += "x" },
		func(p *PCEProfile) { p.APISecret += " " },
	} {
		different := profile
		change(&different)
		state.Profiles["customer"] = different
		w = request("http://localhost")
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("different connection got status %d instead of empty cache miss", w.Code)
		}
	}
	delete(state.Profiles, "customer")
	if request("http://localhost").Code != http.StatusBadRequest {
		t.Fatal("deleted profile had access to cached options")
	}
}
