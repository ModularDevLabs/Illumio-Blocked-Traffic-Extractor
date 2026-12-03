package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

// Exercise runExtraction through the HTTP boundary. The fake PCE records the
// decoded POST, so [], null, and [[]] remain distinguishable in assertions.
func runFilterFixture(t *testing.T, cfg Config) (*partialExtractionPCE, string) {
	t.Helper()
	fixture := newPartialExtractionPCE(t, "filter-test", "")
	cfg.PCEURL, cfg.OrgID = fixture.server.URL, "1"
	cfg.APIKey, cfg.APISecret = "fixture-key", "fixture-secret"
	cfg.StartDate, cfg.EndDate, cfg.ChunkIntvl = "2026-03-01", "2026-03-01", "24h"
	cfg.SavePath, cfg.FileName = t.TempDir(), "traffic.csv"
	oldState := state
	t.Cleanup(func() { state = oldState })
	state = &AppState{
		DiscoveryKey: discoveryCacheKey(cfg),
		DiscoveryCache: &DiscoveryData{
			Labels: []illumio.Label{
				{Key: "env", Value: "Prod", Href: "/labels/1"},
				{Key: "app", Value: "Database", Href: "/labels/2"},
			},
			LabelGroups: []illumio.LabelGroup{{Name: "Scanners", Href: "/label_groups/3"}},
		},
	}
	runExtraction(context.Background(), cfg)
	return fixture, state.RunError
}

func TestExtractionOptionalEndpointFiltersOnWire(t *testing.T) {
	anyEndpoint := [][]illumio.LabelRef{{}}
	prod := illumio.LabelRef{Label: &illumio.Href{Href: "/labels/1"}}
	db := illumio.LabelRef{Label: &illumio.Href{Href: "/labels/2"}}
	scanners := illumio.LabelRef{LabelGroup: &illumio.Href{Href: "/label_groups/3"}}
	for _, scope := range []string{"all", "blocked"} {
		for _, tc := range []struct {
			name, src, dst       string
			srcGroups, dstGroups [][]illumio.LabelRef
			exclusions           bool
		}{
			{"scope-only", "", "", anyEndpoint, anyEndpoint, false},
			{"exclusions-only", " , ,", "  ", anyEndpoint, anyEndpoint, true},
			{"source-only", "Prod,", "", [][]illumio.LabelRef{{prod}}, anyEndpoint, true},
			{"destination-only", "", "Database", anyEndpoint, [][]illumio.LabelRef{{db}}, true},
			{"both", "Prod, Database", "192.0.2.10,", [][]illumio.LabelRef{{prod}, {db}}, [][]illumio.LabelRef{{{IPAddress: "192.0.2.10"}}}, false},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				cfg := Config{TrafficScope: scope, SrcLabels: tc.src, DstLabels: tc.dst}
				srcExclude, dstExclude := []illumio.LabelRef{}, []illumio.LabelRef{}
				services := illumio.ServiceFilter{Include: []any{}, Exclude: []any{}}
				if tc.exclusions {
					cfg.ExcludeSrc, cfg.ExcludeDst, cfg.ExcludeServices = "Scanners, Database,", "Database", "TCP:9300"
					srcExclude, dstExclude = []illumio.LabelRef{scanners, db}, []illumio.LabelRef{db}
					services.Exclude = []any{map[string]any{"proto": float64(6), "port": float64(9300)}}
				}
				fixture, runError := runFilterFixture(t, cfg)
				fixture.mu.Lock()
				defer fixture.mu.Unlock()
				if runError != "" || len(fixture.queries) != 1 || state.TotalConnections != 1 {
					t.Fatalf("queries=%d connections=%d error=%q", len(fixture.queries), state.TotalConnections, runError)
				}
				query := fixture.queries["fixture-1"].request
				decisions := []string{}
				if scope == "blocked" {
					decisions = []string{"blocked"}
				}
				if !reflect.DeepEqual(query.PolicyDecisions, decisions) || !reflect.DeepEqual(query.Services, services) ||
					!reflect.DeepEqual(query.Sources, illumio.IncludeExclude{Include: tc.srcGroups, Exclude: srcExclude}) ||
					!reflect.DeepEqual(query.Destinations, illumio.IncludeExclude{Include: tc.dstGroups, Exclude: dstExclude}) {
					t.Fatalf("unexpected query POST: %#v", query)
				}
			})
		}
	}
}

func TestExtractionUnknownFiltersMakeNoTrafficRequest(t *testing.T) {
	for _, tc := range []struct {
		field string
		cfg   Config
	}{
		{"Sources", Config{SrcLabels: "typo"}},
		{"Destinations", Config{DstLabels: "Prod, typo"}},
		{"Exclusions (Sources)", Config{ExcludeSrc: "Scanners, typo"}},
		{"Exclusions (Destinations)", Config{ExcludeDst: "typo"}},
		{"Services", Config{Services: "TCP:443, typo"}},
		{"Exclusions (Services)", Config{ExcludeServices: "typo"}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			fixture, runError := runFilterFixture(t, tc.cfg)
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if !strings.Contains(runError, tc.field+": typo") || len(fixture.postAttempts) != 0 || state.FileName != "" {
				t.Fatalf("unknown %s submitted=%v file=%q error=%q", tc.field, fixture.postAttempts, state.FileName, runError)
			}
		})
	}
}
