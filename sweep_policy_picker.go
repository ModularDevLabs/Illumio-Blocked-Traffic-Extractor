package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"illumio-traffic-tool-v2/illumio"
)

// These are policy objects in the intersection of regular extractor discovery
// and the traffic_flows/async_queries endpoint exclusion schema on both axes.
// Individual services, virtual servers and user groups are not interchangeable
// with IP lists or labels, even if the display names happen to match.
type sweepEndpointObject struct {
	Kind      string `json:"kind"`
	Href      string `json:"href"`
	Name      string `json:"name"`
	Dimension string `json:"dimension,omitempty"`
}

func (o sweepEndpointObject) valid() bool {
	if strings.TrimSpace(o.Href) == "" || strings.TrimSpace(o.Name) == "" {
		return false
	}
	switch o.Kind {
	case "label":
		return strings.TrimSpace(o.Dimension) != ""
	case "label_group", "ip_list":
		return o.Dimension == ""
	default:
		return false
	}
}

func sweepEndpointObjects(data DiscoveryData) []sweepEndpointObject {
	all := make([]sweepEndpointObject, 0, len(data.Labels)+len(data.LabelGroups)+len(data.IPLists))
	seen := make(map[sweepEndpointObject]struct{}, cap(all))
	add := func(o sweepEndpointObject) {
		if _, ok := seen[o]; !ok && o.valid() {
			seen[o] = struct{}{}
			all = append(all, o)
		}
	}
	for _, l := range data.Labels {
		add(sweepEndpointObject{Kind: "label", Href: l.Href, Name: l.Value, Dimension: l.Key})
	}
	for _, g := range data.LabelGroups {
		add(sweepEndpointObject{Kind: "label_group", Href: g.Href, Name: g.Name})
	}
	for _, i := range data.IPLists {
		add(sweepEndpointObject{Kind: "ip_list", Href: i.Href, Name: i.Name})
	}
	return all
}

// Return an opaque, process-local binding, never the credential digest used
// by the private discovery cache. Changing profile, even to another PCE with
// the same org/hrefs, or rotating credentials requires reloading the picker.
var sweepCatalogSecret = sync.OnceValue(rand.Text)

func sweepExclusionCatalogKey(cfg Config) string {
	mac := hmac.New(sha256.New, []byte(sweepCatalogSecret()))
	identity, _ := json.Marshal([2]string{strings.TrimSpace(cfg.ProfileName), discoveryCacheKey(cfg)})
	_, _ = mac.Write(identity)
	return hex.EncodeToString(mac.Sum(nil))
}

func validateSweepPicks(cfg Config, req appSweepRequest) error {
	if len(req.ExcludeSrcObjects)+len(req.ExcludeDstObjects) == 0 {
		return nil
	}
	if !hmac.Equal([]byte(req.CatalogID), []byte(sweepExclusionCatalogKey(cfg))) {
		return fmt.Errorf("selected exclusions belong to a different or expired policy catalog; reload policy objects for the selected PCE profile")
	}
	for _, side := range [][]sweepEndpointObject{req.ExcludeSrcObjects, req.ExcludeDstObjects} {
		for _, o := range side {
			if !o.valid() {
				return fmt.Errorf("invalid policy exclusion selection; select a label, label group or IP list from the loaded catalog")
			}
		}
	}
	return nil
}

func describeSweepExclusions(legacy string, objects []sweepEndpointObject) string {
	if len(objects) == 0 {
		return legacy
	}
	names := make([]string, 0, len(objects)+1)
	for _, o := range objects {
		prefix := o.Dimension
		switch o.Kind {
		case "label_group":
			prefix = "group"
		case "ip_list":
			prefix = "ip list"
		}
		names = append(names, prefix+":"+o.Name)
	}
	if legacy != "" {
		names = append(names, legacy)
	}
	return strings.Join(names, ", ")
}

// Revalidate only selected collection types once, before any traffic jobs.
// Catalog contents (including any preloaded cache) may be stale; a miss
// must never fall back to another object with the same display name.
func resolvePickedSweepExclusions(ctx context.Context, labels []illumio.Label, req appSweepRequest,
	getGroups func(context.Context) ([]illumio.LabelGroup, error), getIPLists func(context.Context) ([]illumio.IPList, error),
) (sweepExclusions, error) {
	loadGroups := sync.OnceValues(func() ([]illumio.LabelGroup, error) {
		if getGroups == nil {
			return nil, fmt.Errorf("no label group inventory provider")
		}
		return getGroups(ctx)
	})
	filters, err := resolveSweepExclusions(ctx, labels, req.ExcludeSrc, req.ExcludeDst,
		func(context.Context) ([]illumio.LabelGroup, error) { return loadGroups() })
	if err != nil || len(req.ExcludeSrcObjects)+len(req.ExcludeDstObjects) == 0 {
		return filters, err
	}
	needed := make(map[string]bool)
	for _, side := range [][]sweepEndpointObject{req.ExcludeSrcObjects, req.ExcludeDstObjects} {
		for _, o := range side {
			if !o.valid() {
				return sweepExclusions{}, fmt.Errorf("invalid policy exclusion selection; reload policy objects")
			}
			needed[o.Kind] = true
		}
	}
	var data DiscoveryData
	if needed["label"] {
		data.Labels = labels
	}
	if needed["label_group"] {
		if data.LabelGroups, err = loadGroups(); err != nil {
			return sweepExclusions{}, fmt.Errorf("verify selected label group exclusions: %w", err)
		}
	}
	if needed["ip_list"] {
		if getIPLists == nil {
			return sweepExclusions{}, fmt.Errorf("no IP list inventory provider")
		}
		if data.IPLists, err = getIPLists(ctx); err != nil {
			return sweepExclusions{}, fmt.Errorf("verify selected IP list exclusions: %w", err)
		}
	}
	type id struct{ kind, href string }
	catalog := make(map[id]sweepEndpointObject)
	for _, o := range sweepEndpointObjects(data) {
		key := id{o.Kind, o.Href}
		if prev, seen := catalog[key]; seen && prev != o {
			catalog[key] = sweepEndpointObject{} // inconsistent metadata: cannot resolve this identity
		} else {
			catalog[key] = o
		}
	}
	add := func(refs []illumio.LabelRef, picks []sweepEndpointObject) ([]illumio.LabelRef, error) {
		seen := make(map[id]bool)
		for _, ref := range refs {
			switch {
			case ref.Label != nil:
				seen[id{"label", ref.Label.Href}] = true
			case ref.LabelGroup != nil:
				seen[id{"label_group", ref.LabelGroup.Href}] = true
			case ref.IPList != nil:
				seen[id{"ip_list", ref.IPList.Href}] = true
			}
		}
		for _, pick := range picks {
			key := id{pick.Kind, pick.Href}
			actual, exists := catalog[key]
			if !exists || actual != pick {
				return nil, fmt.Errorf("selected %s %q no longer matches the selected PCE's policy objects; reload the catalog and reselect it", pick.Kind, pick.Name)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			identity := &illumio.Href{Href: actual.Href}
			var ref illumio.LabelRef
			switch actual.Kind {
			case "label":
				ref.Label = identity
			case "label_group":
				ref.LabelGroup = identity
			case "ip_list":
				ref.IPList = identity
			}
			refs = append(refs, ref)
		}
		return refs, nil
	}
	if filters.sources, err = add(filters.sources, req.ExcludeSrcObjects); err != nil {
		return sweepExclusions{}, fmt.Errorf("source exclusions: %w", err)
	}
	if filters.destinations, err = add(filters.destinations, req.ExcludeDstObjects); err != nil {
		return sweepExclusions{}, fmt.Errorf("destination exclusions: %w", err)
	}
	return filters, ctx.Err()
}
