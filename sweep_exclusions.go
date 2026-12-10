package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"illumio-traffic-tool-v2/illumio"
)

// Resolved once, then shared read-only across workers, retries and subwindows.
type sweepExclusions struct {
	sources, destinations []illumio.LabelRef
}

func (x sweepExclusions) excludesAnchor(app illumio.Label, direction string) bool {
	var refs []illumio.LabelRef
	switch direction {
	case sweepSource:
		refs = x.sources
	case sweepDestination:
		refs = x.destinations
	default:
		return false
	}
	for _, ref := range refs {
		if ref.Label != nil && ref.Label.Href == app.Href {
			return true
		}
	}
	return false
}

type sweepSelector struct {
	raw, qualifier, value, ip string
}

func parseSweepSelectors(raw string) ([]sweepSelector, error) {
	var out []sweepSelector
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' }) {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		s := sweepSelector{raw: token}
		if a, err := netip.ParseAddr(token); err == nil && a.Zone() == "" {
			s.ip = a.String()
		} else if p, err := netip.ParsePrefix(token); err == nil {
			s.ip = p.Masked().String()
		} else {
			q, v, qualified := strings.Cut(token, ":")
			if qualified {
				s.qualifier = strings.ToLower(strings.TrimSpace(q))
				s.value = strings.ToLower(strings.TrimSpace(v))
				if s.qualifier == "" || s.value == "" {
					return nil, fmt.Errorf("invalid exclusion %q: specify a name after the type", token)
				}
			} else {
				s.value = strings.ToLower(token)
			}
		}
		out = append(out, s)
	}
	if len(out) == 0 && strings.TrimSpace(raw) != "" {
		return nil, fmt.Errorf("no exclusion names or IP addresses were supplied")
	}
	return out, nil
}

type sweepObjectRef struct {
	dimension, href string
	group           bool
}

func (o sweepObjectRef) matchesQualifier(q string) bool {
	switch q {
	case "":
		return true
	case "group":
		return o.group
	case "label":
		return !o.group
	default:
		return !o.group && o.dimension == q
	}
}

func resolveSweepExclusions(ctx context.Context, labels []illumio.Label, source, destination string, getGroups func(context.Context) ([]illumio.LabelGroup, error)) (sweepExclusions, error) {
	src, err := parseSweepSelectors(source)
	if err != nil {
		return sweepExclusions{}, fmt.Errorf("source exclusions: %w", err)
	}
	dst, err := parseSweepSelectors(destination)
	if err != nil {
		return sweepExclusions{}, fmt.Errorf("destination exclusions: %w", err)
	}
	if len(src)+len(dst) == 0 {
		return sweepExclusions{}, nil
	}
	byName := make(map[string][]sweepObjectRef)
	for _, l := range labels {
		key := strings.ToLower(strings.TrimSpace(l.Value))
		byName[key] = append(byName[key], sweepObjectRef{dimension: strings.ToLower(strings.TrimSpace(l.Key)), href: l.Href})
	}
	needsGroups := func(items []sweepSelector) bool {
		for _, s := range items {
			if s.ip == "" && (s.qualifier == "" || s.qualifier == "group") {
				return true
			}
		}
		return false
	}
	if needsGroups(src) || needsGroups(dst) {
		if getGroups == nil {
			return sweepExclusions{}, fmt.Errorf("cannot resolve exclusions without the selected PCE's label groups")
		}
		groups, err := getGroups(ctx)
		if err != nil {
			return sweepExclusions{}, fmt.Errorf("load active label groups to resolve exclusions: %w", err)
		}
		for _, g := range groups {
			key := strings.ToLower(strings.TrimSpace(g.Name))
			byName[key] = append(byName[key], sweepObjectRef{href: g.Href, group: true})
		}
	}
	resolve := func(selectors []sweepSelector) ([]illumio.LabelRef, error) {
		var refs []illumio.LabelRef
		seen := make(map[string]bool)
		for _, s := range selectors {
			var ref illumio.LabelRef
			key := "ip:" + s.ip
			if s.ip != "" {
				ref.IPAddress = s.ip
			} else {
				var matched sweepObjectRef
				found := false
				for _, item := range byName[s.value] {
					if !item.matchesQualifier(s.qualifier) {
						continue
					}
					if strings.TrimSpace(item.href) == "" || (!item.group && item.dimension == "") {
						return nil, fmt.Errorf("missing PCE identity for exclusion %q", s.raw)
					}
					if found && item != matched {
						return nil, fmt.Errorf("ambiguous exclusion %q: use a unique label type and value (e.g. app:Name), or group:Name for a unique label group", s.raw)
					}
					matched, found = item, true
				}
				if !found {
					return nil, fmt.Errorf("unknown exclusion %q in the selected PCE's labels or active label groups", s.raw)
				}
				if matched.group {
					ref.LabelGroup = &illumio.Href{Href: matched.href}
					key = "group:" + matched.href
				} else {
					ref.Label = &illumio.Href{Href: matched.href}
					key = "label:" + matched.href
				}
			}
			if !seen[key] {
				refs = append(refs, ref)
				seen[key] = true
			}
		}
		return refs, nil
	}
	var filters sweepExclusions
	if filters.sources, err = resolve(src); err != nil {
		return sweepExclusions{}, fmt.Errorf("source exclusions: %w", err)
	}
	if filters.destinations, err = resolve(dst); err != nil {
		return sweepExclusions{}, fmt.Errorf("destination exclusions: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return sweepExclusions{}, err
	}
	return filters, nil
}
