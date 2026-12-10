package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Both discovery endpoints use this projection only when explicitly requested.
// The regular extractor continues to return its original names-only format.
// The cached path is strictly local; only an explicit Load queries the PCE.
func handleSweepDiscoveryView(w http.ResponseWriter, r *http.Request, cachedOnly bool) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Profile string `json:"profile_name"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Profile) == "" {
		writeJSONError(w, http.StatusBadRequest, "choose a saved PCE profile before loading policy objects")
		return
	}
	cfg, err := resolveConfigCredentials(Config{ProfileName: strings.TrimSpace(req.Profile)})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	key := discoveryCacheKey(cfg)
	var data *DiscoveryData
	if cachedOnly {
		state.Mu.Lock()
		switch {
		case state.SweepDiscoveryKey == key && state.SweepDiscoveryCache != nil:
			data = state.SweepDiscoveryCache
		case state.DiscoveryKey == key:
			data = state.DiscoveryCache
		}
		state.Mu.Unlock()
		if data == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
		defer cancel()
		client := illumio.NewClient(cfg.PCEURL, cfg.OrgID, cfg.APIKey, cfg.APISecret)
		fresh, err := fetchDiscoveryCollections(ctx, client, "", true)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				err = errors.New("policy object discovery timed out; no new list was cached")
			}
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		data = &fresh
		state.Mu.Lock()
		state.SweepDiscoveryCache, state.SweepDiscoveryKey = data, key
		state.Mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Success   bool                  `json:"success"`
		CatalogID string                `json:"catalog_id"`
		Objects   []sweepEndpointObject `json:"endpointObjects"`
	}{true, sweepExclusionCatalogKey(cfg), sweepEndpointObjects(*data)})
}
