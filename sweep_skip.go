package main

import (
	"errors"
	"log"
	"net/http"
)

var errSkipSweepApp = errors.New("application skipped by user for this run; traffic not queried or download incomplete")

// Finalizing gigabytes of traffic can take a while. The source can still
// be skipped to defer its destination, but after the last destination
// query there is nothing left to skip. Never cancel a file write.
func (m *appSweepManager) savingDirection(href, direction string) {
	m.update(func(s *appSweepStatus) {
		if direction == sweepDestination {
			delete(m.queries, href)
		}
		for i := range s.ActiveQueries {
			if q := &s.ActiveQueries[i]; q.LabelHref == href {
				q.Saving = true
			}
		}
	})
}

// Only a currently active application may be skipped from the live controls.
// The scheduler never runs two directions of the same label concurrently.
// Keep the decision for later phases, but never persist it as a query filter.
func (m *appSweepManager) skipApp(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
		return
	}
	var in struct {
		RunID     string `json:"run_id"`
		LabelHref string `json:"label_href"`
	}
	if err := decodeJSONBody(w, r, &in); err != nil || in.RunID == "" || in.LabelHref == "" {
		writeJSONError(w, http.StatusBadRequest, "select a running sweep and an application label")
		return
	}
	m.mu.Lock()
	cancel := m.queries[in.LabelHref]
	if m.cancel == nil || m.status.RunID != in.RunID || m.status.Status == "cancelling" || cancel == nil {
		m.mu.Unlock()
		writeJSONError(w, http.StatusConflict, "this application is no longer active in that sweep; check the current progress")
		return
	}
	if !m.skips[in.LabelHref] {
		m.skips[in.LabelHref] = true
		m.status.SkippedApps++
		for i := range m.status.ActiveQueries {
			if q := &m.status.ActiveQueries[i]; q.LabelHref == in.LabelHref {
				q.SkipRequested = true
				log.Printf("[app sweep] Skipping remaining queries for %q; keeping saved windows.", q.App)
			}
		}
	}
	m.mu.Unlock()
	cancel(errSkipSweepApp)
	writeSweepStatus(w, http.StatusAccepted, m.snapshot("", 0))
}
