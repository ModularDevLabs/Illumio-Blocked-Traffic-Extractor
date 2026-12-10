package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Written to the run manifest, never a credential or an API key fingerprint.
type sweepResumeBinding struct {
	Format                int      `json:"format"`
	RunID                 string   `json:"run_id"`
	Profile               string   `json:"profile_name"`
	PCEURL                string   `json:"pce_url"`
	OrgID                 string   `json:"org_id"`
	Detail                bool     `json:"include_detail"`
	Keys                  []string `json:"label_keys"`
	KeepDirectionalDetail bool     `json:"keep_directional_detail"`
	RawSource             string   `json:"source_terms,omitempty"`
	RawDestination        string   `json:"destination_terms,omitempty"`
	FilterHash            string   `json:"resolved_filter_sha256"`
}

func sweepFilterHash(f sweepExclusions) string {
	b, _ := json.Marshal([2][]illumio.LabelRef{f.sources, f.destinations})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func newSweepResumeBinding(cfg Config, req appSweepRequest, keys []string, f sweepExclusions) *sweepResumeBinding {
	return &sweepResumeBinding{Format: 1, RunID: rand.Text(), Profile: req.Profile, PCEURL: cfg.PCEURL, OrgID: cfg.OrgID, Detail: req.Detail,
		Keys: slices.Clone(keys), KeepDirectionalDetail: req.KeepDirectionalDetail, RawSource: req.ExcludeSrc, RawDestination: req.ExcludeDst, FilterHash: sweepFilterHash(f)}
}

// RC8 persisted structured picks, followed by any literal addresses, as well as
// a human-readable description. Strip the EXACT known prefix, never split object names.
func legacySweepTerms(display string, picks []sweepEndpointObject) (string, error) {
	if len(picks) > 0 {
		prefix := describeSweepExclusions("", picks)
		if display == prefix {
			return "", nil
		}
		var ok bool
		display, ok = strings.CutPrefix(display, prefix+", ")
		if !ok {
			return "", errors.New("saved exclusion description does not match its object identities")
		}
	}
	for _, s := range strings.FieldsFunc(display, func(r rune) bool { return r == ',' || r == '\n' }) {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
			continue
		}
		if _, e := netip.ParsePrefix(s); e == nil {
			continue
		}
		return "", fmt.Errorf("older sweep recorded exclusion %q only by name; cannot establish its original identity", s)
	}
	return display, nil
}

func resumeRequest(src *sweepResumeInput, cfg Config, concurrency int) (appSweepRequest, error) {
	req := appSweepRequest{Profile: strings.TrimSpace(cfg.ProfileName), Folder: filepath.Dir(src.root.Name()), Detail: src.Detail, Order: "per_app", Concurrency: concurrency}
	if !src.DetailKnown {
		return req, errors.New("the older sweep has no finalized output identifying its detail mode; start a fresh sweep")
	}
	if src.Start.IsZero() || !src.Start.Equal(src.Start.UTC().Truncate(24*time.Hour)) || !src.End.Equal(src.Start.Add(sweepMaxWindow)) || src.End.After(time.Now().UTC().Truncate(24*time.Hour)) {
		return req, errors.New("not a completed 30-day UTC sweep range")
	}
	scope := src.Scope
	if scope == nil {
		scope = &sweepRunScope{}
	}
	req.ExcludeSrcObjects, req.ExcludeDstObjects = scope.SourceObjects, scope.DestinationObjects
	for _, axis := range [][]sweepEndpointObject{req.ExcludeSrcObjects, req.ExcludeDstObjects} {
		for _, obj := range axis {
			if !obj.valid() {
				return req, errors.New("invalid selector identity in saved scope")
			}
		}
	}
	if m := src.Resume; m != nil {
		if m.Format != 1 || m.RunID == "" || len(m.FilterHash) != 64 || m.Detail != req.Detail || !slices.Equal(m.Keys, src.Keys) {
			return req, errors.New("invalid or inconsistent checkpoint settings")
		}
		if m.Profile != req.Profile || m.PCEURL != cfg.PCEURL || m.OrgID != cfg.OrgID {
			return req, errors.New("the selected saved profile, PCE URL and organization must match the original sweep")
		}
		req.KeepDirectionalDetail, req.ExcludeSrc, req.ExcludeDst = m.KeepDirectionalDetail, m.RawSource, m.RawDestination
		if describeSweepExclusions(req.ExcludeSrc, req.ExcludeSrcObjects) != scope.Source || describeSweepExclusions(req.ExcludeDst, req.ExcludeDstObjects) != scope.Destination {
			return req, errors.New("saved query scope and checkpoint settings disagree")
		}
	} else {
		var err error
		if req.ExcludeSrc, err = legacySweepTerms(scope.Source, scope.SourceObjects); err != nil {
			return req, err
		}
		if req.ExcludeDst, err = legacySweepTerms(scope.Destination, scope.DestinationObjects); err != nil {
			return req, err
		}
	}
	return req, nil
}

func verifySweepResumePlan(src *sweepResumeInput, live []illumio.Label, filters sweepExclusions) error {
	if src.Resume != nil && sweepFilterHash(filters) != src.Resume.FilterHash {
		return errors.New("resolved exclusions no longer match the original sweep")
	}
	byHref := make(map[string]string, len(live))
	for _, app := range live {
		byHref[app.Href] = app.Value
	}
	for i, app := range src.Apps {
		if byHref[app.Href] != app.Value {
			return fmt.Errorf("original app %q (%s) is missing or renamed on this PCE; cannot safely combine the runs", app.Value, app.Href)
		}
		for side, axis := range []string{sweepSource, sweepDestination} {
			if src.Directions[i*2+side].ExcludedByFilter != filters.excludesAnchor(app, axis) {
				return fmt.Errorf("saved %s scope for %q does not match the selected PCE", axis, app.Value)
			}
		}
	}
	return nil
}

type sweepResumeRequest struct {
	Profile       string `json:"profile_name"`
	From          string `json:"resume_from"`
	Token         string `json:"resume_token"`
	ConfirmLegacy bool   `json:"confirm_legacy"`
	Concurrency   int    `json:"concurrency"`
}

func sweepPreviewToken(src *sweepResumeInput, cfg Config) string {
	mac := hmac.New(sha256.New, []byte(sweepExclusionCatalogKey(cfg)))
	b, _ := json.Marshal([2]string{src.root.Name(), src.ManifestHash})
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *appSweepManager) resumeHandler(preview bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
			return
		}
		input := sweepResumeRequest{Concurrency: 3}
		if err := decodeJSONBody(w, r, &input); err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		if input.Concurrency < 1 || input.Concurrency > maxSweepConcurrency || strings.TrimSpace(input.Profile) == "" {
			writeJSONError(w, 400, "select a saved profile and 1 to 3 concurrent queries")
			return
		}
		cfg, err := resolveConfigCredentials(Config{ProfileName: strings.TrimSpace(input.Profile), TrafficScope: trafficScopeAll})
		if err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		src, err := openSweepResume(input.From)
		if err != nil {
			writeJSONError(w, 400, "Could not open the saved sweep: "+err.Error())
			return
		}
		owned := true
		defer func() {
			if owned {
				src.Close()
			}
		}()
		req, err := resumeRequest(src, cfg, input.Concurrency)
		if err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		token := sweepPreviewToken(src, cfg)
		if preview {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resume_token": token, "legacy_confirmation_required": src.Resume == nil, "profile_name": req.Profile, "pce_url": cfg.PCEURL, "org_id": cfg.OrgID,
				"start_date": src.Start.UTC().Format(time.DateOnly), "end_date": src.End.UTC().AddDate(0, 0, -1).Format(time.DateOnly),
				"apps_total": len(src.Apps), "directions_total": len(src.Directions), "reusable_directions": src.Candidates, "include_detail": req.Detail,
				"exclude_src": describeSweepExclusions(req.ExcludeSrc, req.ExcludeSrcObjects), "exclude_dst": describeSweepExclusions(req.ExcludeDst, req.ExcludeDstObjects),
				"source_dir": src.root.Name(), "status": src.Status,
			})
			return
		}
		if !hmac.Equal([]byte(token), []byte(input.Token)) {
			writeJSONError(w, 409, "the folder, manifest or saved connection changed; preview the stopped sweep again")
			return
		}
		if src.Resume == nil && !input.ConfirmLegacy {
			writeJSONError(w, 400, "confirm this is the same PCE and organization used for the older sweep")
			return
		}
		if m.launch(w, req, cfg, src.Start.UTC(), src.End.UTC(), src) {
			owned = false
		}
	}
}
