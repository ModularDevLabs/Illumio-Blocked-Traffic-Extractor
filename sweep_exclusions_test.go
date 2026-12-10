package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"illumio-traffic-tool-v2/illumio"
)

var adSweepApp = illumio.Label{Key: "app", Value: "A-ACTIVEDIRECTORY", Href: "/orgs/1/labels/15"}
var scannersSweepGroup = illumio.LabelGroup{Name: "LG-SCANNERS", Href: "/orgs/1/sec_policy/active/label_groups/21"}

func TestResolveSweepExclusions(t *testing.T) {
	lookups := 0
	groups := func(context.Context) ([]illumio.LabelGroup, error) {
		lookups++
		return []illumio.LabelGroup{scannersSweepGroup, scannersSweepGroup}, nil
	}
	filters, err := resolveSweepExclusions(t.Context(), []illumio.Label{adSweepApp, adSweepApp},
		" LG-scanners, app:A-ActiveDirectory, GROUP:LG-SCANNERS, 2001:db8::1, ", "a-activedirectory, 10.0.0.7/24,10.0.0.0/24", groups)
	if err != nil || lookups != 1 {
		t.Fatal(lookups, err)
	}
	type checks struct {
		refs []illumio.LabelRef
		want string
	}
	for _, check := range []checks{
		{filters.sources, `[{"label_group":{"href":"/orgs/1/sec_policy/active/label_groups/21"}},{"label":{"href":"/orgs/1/labels/15"}},{"ip_address":"2001:db8::1"}]`},
		{filters.destinations, `[{"label":{"href":"/orgs/1/labels/15"}},{"ip_address":"10.0.0.0/24"}]`},
	} {
		data, err := json.Marshal(check.refs)
		if err != nil || string(data) != check.want {
			t.Fatal(string(data), err)
		}
	}
	if !filters.excludesAnchor(adSweepApp, sweepSource) || !filters.excludesAnchor(adSweepApp, sweepDestination) || filters.excludesAnchor(sweepTestApp, sweepDestination) {
		t.Fatal("incorrect anchor exclusion")
	}
	// Unfiltered and explicitly non-group filters need no extra PCE privileges.
	for _, src := range []string{"", "  ", "2001:db8::/64", "192.0.2.1", "APP:A-ActiveDirectory", "label:A-ActiveDirectory"} {
		if _, err := resolveSweepExclusions(t.Context(), []illumio.Label{adSweepApp}, src, "", nil); err != nil {
			t.Fatal(src, err)
		}
	}
}

func TestResolveSweepExclusionsFailClosed(t *testing.T) {
	labels := []illumio.Label{adSweepApp, {Key: "env", Value: adSweepApp.Value, Href: "/orgs/1/labels/22"}, {Key: "app", Value: "broken"}, {Key: "app", Value: "collision", Href: "/a"}, {Key: "app", Value: "collision", Href: "/b"}}
	groups := func(context.Context) ([]illumio.LabelGroup, error) {
		return []illumio.LabelGroup{{Name: adSweepApp.Value, Href: scannersSweepGroup.Href}}, nil
	}
	for _, test := range []struct{ value, errText string }{
		{"  , ", "no exclusion names"}, {"oops", "unknown exclusion"}, {"group:typo", "unknown exclusion"}, {"unknown:VALUE", "unknown exclusion"},
		{adSweepApp.Value, "ambiguous exclusion"}, {"label:" + adSweepApp.Value, "ambiguous exclusion"}, {"app:collision", "ambiguous exclusion"},
		{"app:broken", "missing PCE identity"}, {"app:   ", "invalid exclusion"},
	} {
		if _, err := resolveSweepExclusions(t.Context(), labels, "", test.value, groups); err == nil || !strings.Contains(err.Error(), "destination exclusions") || !strings.Contains(err.Error(), test.errText) {
			t.Fatalf("exclusion %q did not fail closed: %v", test.value, err)
		}
	}
	filters, err := resolveSweepExclusions(t.Context(), labels, "app:"+adSweepApp.Value, "group:"+adSweepApp.Value, groups)
	if err != nil || filters.sources[0].Label.Href != adSweepApp.Href || filters.destinations[0].LabelGroup.Href != scannersSweepGroup.Href {
		t.Fatal(filters, err)
	}
	denied := errors.New("group inventory denied")
	if _, err := resolveSweepExclusions(t.Context(), []illumio.Label{adSweepApp}, adSweepApp.Value, "", func(context.Context) ([]illumio.LabelGroup, error) { return nil, denied }); !errors.Is(err, denied) {
		t.Fatal("fell back to a label without checking for group conflicts", err)
	}
}

func TestFilteredSweepDirectionAppliesFiltersToRetriesAndChildren(t *testing.T) {
	filters, err := resolveSweepExclusions(t.Context(), []illumio.Label{adSweepApp}, "LG-SCANNERS", "app:A-ACTIVEDIRECTORY", func(context.Context) ([]illumio.LabelGroup, error) {
		return []illumio.LabelGroup{scannersSweepGroup}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		for _, dir := range []string{sweepSource, sweepDestination} {
			jobs, windows := 0, 0
			err := runFilteredSweepDirection(t.Context(), sweepTestApp, dir, sweepTestStart, sweepTestStart.Add(2*sweepMinWindow), filters, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
				jobs++
				src, dst := q.Sources, q.Destinations
				if len(src.Exclude) != 1 || src.Exclude[0].LabelGroup == nil || src.Exclude[0].LabelGroup.Href != scannersSweepGroup.Href || len(dst.Exclude) != 1 || dst.Exclude[0].Label == nil || dst.Exclude[0].Label.Href != adSweepApp.Href {
					t.Fatalf("filters missing on %s job %d: %#v", dir, jobs, q)
				}
				if dir == sweepDestination {
					src, dst = dst, src
				}
				if len(src.Include) != 1 || len(src.Include[0]) != 1 || src.Include[0][0].Label.Href != sweepTestApp.Href || len(dst.Include) != 1 || len(dst.Include[0]) != 0 {
					t.Fatalf("changed anchor or open peer: %#v", q)
				}
				switch jobs {
				case 1:
					return nil, fmt.Errorf("temporary PCE failure")
				case 2:
					return nil, &illumio.TruncatedQueryError{Matches: 220000, Limit: 200000}
				default:
					return nil, nil
				}
			}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
				windows++
				if w.Reason != "" || w.EndExclusive.Sub(w.Start) != sweepMinWindow {
					t.Fatal(w)
				}
				return nil
			}, nil)
			if err != nil || jobs != 4 || windows != 2 {
				t.Fatal(dir, err, jobs, windows)
			}
		}
	})
}

func TestFilteredSweepDirectionExcludesOnlyMatchingAnchor(t *testing.T) {
	filters, err := resolveSweepExclusions(t.Context(), []illumio.Label{sweepTestApp}, "app:A", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{sweepSource, sweepDestination} {
		fetched, windows := 0, 0
		end := sweepTestStart.Add(2 * sweepMinWindow)
		err := runFilteredSweepDirection(t.Context(), sweepTestApp, dir, sweepTestStart, end, filters, func(_ context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
			fetched++
			if len(q.Sources.Exclude) != 1 || q.Sources.Exclude[0].Label.Href != sweepTestApp.Href {
				t.Fatal(q)
			}
			return nil, nil
		}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
			windows++
			if !w.Start.Equal(sweepTestStart) || !w.EndExclusive.Equal(end) || w.Reason != "" || len(rows) != 0 {
				t.Fatal(w, rows)
			}
			return nil
		}, nil)
		if err != nil || windows != 1 || (dir == sweepSource && fetched != 0) || (dir == sweepDestination && fetched != 1) {
			t.Fatal(dir, err, windows, fetched)
		}
	}
}
