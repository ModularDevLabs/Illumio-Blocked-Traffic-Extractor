package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"illumio-traffic-tool-v2/illumio"
)

func TestSweepPickedCatalogIdentityAndScope(t *testing.T) {
	label := sweepEndpointObject{Kind: "label", Href: "/orgs/1/labels/a", Name: "DB, Core", Dimension: "app"}
	c := Config{ProfileName: "Primary", OrgID: "1", PCEURL: "https://pce.test", APIKey: "testing", APISecret: "fixture"}
	req := appSweepRequest{ExcludeSrcObjects: []sweepEndpointObject{label}, CatalogID: sweepExclusionCatalogKey(c)}
	if req.CatalogID == discoveryCacheKey(c) {
		t.Fatal("cannot expose the credential digest as a catalog token")
	}
	if err := validateSweepPicks(c, req); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.OrgID = "2" }, func(c *Config) { c.PCEURL += ":8443" },
		func(c *Config) { c.ProfileName += " alias" }, func(c *Config) { c.APISecret += "-rotated" }, func(c *Config) { c.APIKey += "-new" },
	} {
		old := c
		change(&old)
		if err := validateSweepPicks(old, req); err == nil {
			t.Fatal("accepted selections from a different catalog")
		}
	}
	req.CatalogID = ""
	if err := validateSweepPicks(c, req); err == nil {
		t.Fatal("accepted unbound policy selection")
	}
	if err := validateSweepPicks(c, appSweepRequest{ExcludeSrc: "app:Orders"}); err != nil {
		t.Fatal("broke legacy requests:", err)
	}
	req.CatalogID = sweepExclusionCatalogKey(c)
	for _, bad := range []sweepEndpointObject{
		{}, {Kind: "virtual_service", Href: label.Href, Name: label.Name}, {Kind: "label_group", Href: label.Href, Name: label.Name, Dimension: "app"},
		{Kind: "label", Href: label.Href, Name: label.Name}, {Kind: "label", Href: " ", Name: label.Name, Dimension: label.Dimension},
	} {
		req.ExcludeDstObjects = []sweepEndpointObject{bad}
		if err := validateSweepPicks(c, req); err == nil {
			t.Fatalf("invalid selection: %+v", bad)
		}
	}
}

func TestSweepPickedObjectsCheckedOnceByIdentity(t *testing.T) {
	// All three types intentionally share the same displayed name. Two app
	// labels with that same value have different hrefs. Text parsing (especially
	// splitting on a comma) or picking the first name would produce a bad query.
	const name = "DB, Core"
	app := illumio.Label{Key: "app", Value: name, Href: "/orgs/1/labels/1"}
	other := app
	other.Href = "/orgs/1/labels/2"
	group := illumio.LabelGroup{Href: "/orgs/1/sec_policy/active/label_groups/1", Name: name}
	list := illumio.IPList{Href: "/orgs/1/sec_policy/active/ip_lists/1", Name: name}
	data := DiscoveryData{Labels: []illumio.Label{other, app, app}, LabelGroups: []illumio.LabelGroup{group}, IPLists: []illumio.IPList{list}, Services: []illumio.Service{{Name: name}}}
	objects := sweepEndpointObjects(data)
	source := []sweepEndpointObject{
		{Kind: "label", Name: name, Dimension: "app", Href: app.Href},
		{Kind: "label_group", Name: name, Href: group.Href},
		{Kind: "ip_list", Name: name, Href: list.Href},
	}
	if len(objects) != 4 {
		t.Fatal(objects)
	}
	for _, want := range source {
		if !slices.Contains(objects, want) {
			t.Fatal(objects, want)
		}
	}
	if len(sweepEndpointObjects(DiscoveryData{Labels: []illumio.Label{{Key: "app", Value: "missing href"}}, UserGroups: []illumio.UserGroup{{Href: "/x", Name: name}}})) != 0 {
		t.Fatal("ineligible choices exposed")
	}
	dest := []sweepEndpointObject{source[2], source[0]}
	groupCalls, ipCalls := 0, 0
	loadGroups := func(context.Context) ([]illumio.LabelGroup, error) { groupCalls++; return data.LabelGroups, nil }
	loadIPs := func(context.Context) ([]illumio.IPList, error) { ipCalls++; return data.IPLists, nil }
	req := appSweepRequest{ExcludeSrc: "10.0.0.1", ExcludeSrcObjects: append(slices.Clone(source), source[1]), ExcludeDstObjects: dest}
	filters, err := resolvePickedSweepExclusions(t.Context(), data.Labels, req, loadGroups, loadIPs)
	if err != nil || groupCalls != 1 || ipCalls != 1 || !filters.excludesAnchor(app, sweepSource) || filters.excludesAnchor(other, sweepSource) {
		t.Fatal(err, groupCalls, ipCalls, filters)
	}
	marshal := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	if got := marshal(filters.sources); got != `[{"ip_address":"10.0.0.1"},{"label":{"href":"/orgs/1/labels/1"}},{"label_group":{"href":"/orgs/1/sec_policy/active/label_groups/1"}},{"ip_list":{"href":"/orgs/1/sec_policy/active/ip_lists/1"}}]` {
		t.Fatal(got)
	}
	if got := marshal(filters.destinations); got != `[{"ip_list":{"href":"/orgs/1/sec_policy/active/ip_lists/1"}},{"label":{"href":"/orgs/1/labels/1"}}]` {
		t.Fatal(got)
	}
	// Raw legacy + typed selections of the same group should fetch it once.
	data.LabelGroups[0].Name = "Scanner"
	req = appSweepRequest{ExcludeSrc: "group:Scanner", ExcludeSrcObjects: []sweepEndpointObject{{Kind: "label_group", Name: "Scanner", Href: group.Href}}}
	f, err := resolvePickedSweepExclusions(t.Context(), data.Labels, req, loadGroups, nil)
	if err != nil || len(f.sources) != 1 || groupCalls != 2 {
		t.Fatal(err, f, groupCalls)
	}
	if _, err = resolvePickedSweepExclusions(t.Context(), data.Labels, appSweepRequest{ExcludeSrcObjects: source[:1]}, nil, nil); err != nil {
		t.Fatal("label-only validation fetched other collections", err)
	}
}

func TestSweepPickedObjectsFailClosedOnPolicyChanges(t *testing.T) {
	app := illumio.Label{Key: "app", Href: "/orgs/1/labels/9", Value: "Payroll"}
	pick := sweepEndpointObject{Kind: "label", Href: app.Href, Dimension: app.Key, Name: app.Value}
	req := appSweepRequest{ExcludeDstObjects: []sweepEndpointObject{pick}}
	for _, inventory := range [][]illumio.Label{
		nil, {{Key: "env", Href: app.Href, Value: app.Value}}, {{Key: app.Key, Href: app.Href, Value: "Renamed"}},
		{{Key: app.Key, Href: app.Href + "0", Value: app.Value}},
		{app, {Key: app.Key, Href: app.Href, Value: "Conflicting name"}},
	} {
		f, err := resolvePickedSweepExclusions(t.Context(), inventory, req, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "destination exclusions") || len(f.destinations)+len(f.sources) != 0 {
			t.Fatal(f, err)
		}
	}
	errDenied := errors.New("permission denied")
	req.ExcludeDstObjects = []sweepEndpointObject{{Kind: "ip_list", Href: "/ip_lists/9", Name: "Network"}}
	if _, err := resolvePickedSweepExclusions(t.Context(), nil, req, nil, func(context.Context) ([]illumio.IPList, error) { return nil, errDenied }); !errors.Is(err, errDenied) {
		t.Fatal(err)
	}
}
