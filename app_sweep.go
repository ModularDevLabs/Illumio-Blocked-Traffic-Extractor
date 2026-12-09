package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

type appSweepRequest struct {
	Profile string `json:"profile_name"`
	EndDate string `json:"end_date"`
	Folder  string `json:"save_path"`
	Detail  bool   `json:"include_detail"`
	Order   string `json:"order"`
}

type sweepDownload struct {
	Name      string `json:"name"`
	App       string `json:"app"`
	Direction string `json:"direction"`
	Coverage  string `json:"coverage"`
	URL       string `json:"url"`
}

type appSweepStatus struct {
	Running        bool            `json:"running"`
	Status         string          `json:"status"`
	RunID          string          `json:"run_id"`
	Profile        string          `json:"profile_name"`
	StartDate      string          `json:"start_date"`
	EndDate        string          `json:"end_date"`
	App            string          `json:"current_app"`
	Direction      string          `json:"current_direction"`
	AppsTotal      int             `json:"apps_total"`
	AppsDone       int             `json:"apps_done"`
	DirectionsDone int             `json:"directions_done"`
	Order          string          `json:"order"`
	Complete       int             `json:"complete_windows"`
	Capped         int             `json:"capped_windows"`
	Missing        int             `json:"missing_windows"`
	OutputDir      string          `json:"output_dir"`
	Message        string          `json:"message"`
	Artifacts      []sweepDownload `json:"artifacts"`
	ArtifactCount  int             `json:"artifact_count"`
}

type appSweepManager struct {
	parent       context.Context
	mu           sync.Mutex
	status       appSweepStatus
	cancel       context.CancelFunc
	done         chan struct{}
	downloadRoot *os.Root
	allowed      map[string]bool
}

func sweepDates(raw string, now time.Time) (time.Time, time.Time, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	end := today
	if raw = strings.TrimSpace(raw); raw != "" {
		last, err := time.Parse(time.DateOnly, raw)
		if err != nil || !last.Before(today) || last.Year() < 2 {
			return time.Time{}, time.Time{}, errors.New("end date must be a completed UTC day (YYYY-MM-DD), yesterday or earlier")
		}
		end = last.AddDate(0, 0, 1)
	}
	return end.AddDate(0, 0, -30), end, nil
}

func (m *appSweepManager) register(mux *http.ServeMux) {
	mux.HandleFunc("/assets/app-sweep.js", func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedAsset(w, r, "frontend/app-sweep.js", "text/javascript; charset=utf-8")
	})
	mux.HandleFunc("/app-sweep", func(w http.ResponseWriter, r *http.Request) {
		if requireMethod(w, r, http.MethodGet) {
			serveEmbeddedHTML(w, "frontend/app-sweep.html")
		}
	})
	mux.HandleFunc("/api/app-sweep/start", m.start)
	mux.HandleFunc("/api/app-sweep/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("after"))
		writeSweepStatus(w, http.StatusOK, m.snapshot(r.URL.Query().Get("run_id"), offset))
	})
	mux.HandleFunc("/api/app-sweep/cancel", func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
			return
		}
		var req struct {
			RunID string `json:"run_id"`
		}
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		m.mu.Lock()
		if req.RunID != "" && req.RunID != m.status.RunID {
			m.mu.Unlock()
			writeJSONError(w, 409, "the active sweep changed; refresh before cancelling")
			return
		}
		if m.cancel != nil {
			m.status.Status = "cancelling"
			m.status.Message = "Stopping this sweep and saving available results."
			m.cancel()
		}
		m.mu.Unlock()
		writeSweepStatus(w, http.StatusOK, m.snapshot("", 0))
	})
	mux.HandleFunc("/api/app-sweep/artifact", m.download)
}

func writeSweepStatus(w http.ResponseWriter, code int, s appSweepStatus) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(s)
}

func (m *appSweepManager) snapshot(id string, offset int) appSweepStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.status
	if s.Status == "" {
		s.Status = "idle"
	}
	if id != s.RunID || offset < 0 || offset > len(s.Artifacts) {
		offset = 0
	}
	s.ArtifactCount = len(s.Artifacts)
	s.Artifacts = append([]sweepDownload{}, s.Artifacts[offset:]...)
	return s
}

func (m *appSweepManager) start(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
		return
	}
	var req appSweepRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	req.Profile = strings.TrimSpace(req.Profile)
	if req.Order == "" {
		req.Order = "sources_first"
	}
	if req.Order != "sources_first" && req.Order != "per_app" {
		writeJSONError(w, 400, "order must be sources_first or per_app")
		return
	}
	if req.Profile == "" {
		writeJSONError(w, 400, "choose a saved PCE profile")
		return
	}
	cfg, err := resolveConfigCredentials(Config{ProfileName: req.Profile, TrafficScope: trafficScopeAll})
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	start, end, err := sweepDates(req.EndDate, time.Now())
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	dir, err := openExistingRoot(req.Folder)
	if err != nil {
		writeJSONError(w, 400, "choose an existing absolute output folder: "+err.Error())
		return
	}
	req.Folder = dir.Name()
	_ = dir.Close()

	state.Mu.Lock()
	m.mu.Lock()
	if state.CancelFunc != nil || state.SweepActive || m.cancel != nil {
		m.mu.Unlock()
		state.Mu.Unlock()
		writeJSONError(w, 409, "an extraction is already running; wait for it to finish")
		return
	}
	if m.parent.Err() != nil {
		m.mu.Unlock()
		state.Mu.Unlock()
		writeJSONError(w, 503, "the application is shutting down")
		return
	}
	ctx, cancel := context.WithCancel(m.parent)
	state.SweepActive = true
	if m.downloadRoot != nil {
		_ = m.downloadRoot.Close()
		m.downloadRoot = nil
	}
	m.allowed = make(map[string]bool)
	m.cancel = cancel
	done := make(chan struct{})
	m.done = done
	m.status = appSweepStatus{Running: true, Status: "discovering", RunID: rand.Text(), Profile: req.Profile, StartDate: start.Format(time.DateOnly), EndDate: end.AddDate(0, 0, -1).Format(time.DateOnly), Message: "Loading application labels from the selected profile."}
	m.status.Order = req.Order
	result := m.status
	m.mu.Unlock()
	state.Mu.Unlock()
	go func() {
		status, msg := m.run(ctx, cfg, req, start, end)
		// Release the shared PCE slot only after the final artifacts are closed.
		state.Mu.Lock()
		m.mu.Lock()
		m.status.Running = false
		m.status.Status = status
		m.status.Message = msg
		m.status.App = ""
		m.status.Direction = ""
		state.SweepActive = false
		cancel()
		m.cancel = nil
		m.mu.Unlock()
		state.Mu.Unlock()
		close(done)
	}()
	writeSweepStatus(w, http.StatusAccepted, result)
}

func (m *appSweepManager) wait() {
	m.mu.Lock()
	done := m.done
	m.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (m *appSweepManager) update(fn func(*appSweepStatus)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.status)
}

func (m *appSweepManager) publish(name, app, direction, coverage string) {
	if name == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.allowed[name] {
		return
	}
	m.allowed[name] = true
	query := url.Values{"run_id": {m.status.RunID}, "name": {name}}
	m.status.Artifacts = append(m.status.Artifacts, sweepDownload{Name: name, App: app, Direction: direction, Coverage: coverage, URL: "/api/app-sweep/artifact?" + query.Encode()})
}

func (m *appSweepManager) download(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	name := r.URL.Query().Get("name")
	m.mu.Lock()
	if r.URL.Query().Get("run_id") != m.status.RunID || !m.allowed[name] || filepath.Base(name) != name || m.downloadRoot == nil {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	f, err := m.downloadRoot.Open(name)
	m.mu.Unlock()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (m *appSweepManager) run(ctx context.Context, cfg Config, req appSweepRequest, start, end time.Time) (string, string) {
	client := illumio.NewClient(cfg.PCEURL, cfg.OrgID, cfg.APIKey, cfg.APISecret)
	var dims []string
	discoveryCtx, stopDiscovery := context.WithTimeout(ctx, 15*time.Minute)
	apps, err := discoverSweepApps(discoveryCtx, func(c context.Context) ([]illumio.Label, error) {
		labels, e := client.GetLabels(c)
		if e == nil {
			seen := map[string]bool{}
			for _, l := range labels {
				if !seen[l.Key] && l.Key != "" {
					seen[l.Key] = true
					dims = append(dims, l.Key)
				}
			}
		}
		return labels, e
	})
	stopDiscovery()
	if ctx.Err() != nil {
		return "cancelled", "Cancelled before any application queries ran."
	}
	if err != nil {
		return "failed", "Could not discover application labels: " + err.Error()
	}
	a, err := newSweepArtifacts(req.Folder, apps, start, end, req.Detail, dims...)
	if err != nil {
		return "failed", "Could not create sweep output: " + err.Error()
	}
	defer a.Close()
	// Duplicate the pinned run directory; do not resolve a user-space path
	// again after validation. Downloads can outlive the writer.
	root, err := a.root.OpenRoot(".")
	if err != nil {
		return "failed", err.Error()
	}
	m.mu.Lock()
	m.downloadRoot = root
	m.status.OutputDir = a.Dir
	m.status.AppsTotal = len(apps)
	if m.status.Status != "cancelling" {
		m.status.Status = "running"
	}
	m.mu.Unlock()
	partial := false
	var runErr error
	for step := 0; step < 2*len(apps); step++ {
		i, axis := step%len(apps), step/len(apps)
		if req.Order == "per_app" {
			i, axis = step/2, step%2
		}
		app, direction := apps[i], [2]string{sweepSource, sweepDestination}[axis]
		if ctx.Err() != nil {
			break
		}
		m.update(func(s *appSweepStatus) {
			s.App = app.Value
			s.Direction = direction
			s.Message = "Querying " + app.Value + " as " + direction + "."
		})
		w := a.beginDirection(i, direction)
		var gaps []ExtractionWindow
		capped := false
		var sinkErr error
		visitErr := runSweepDirection(ctx, app, direction, start, end, client.FetchDayOfTraffic, func(window ExtractionWindow, rows []illumio.TrafficFlow) error {
			if window.Reason != "" && window.RetainedRows == 0 {
				gaps = append(gaps, window)
				m.update(func(s *appSweepStatus) { s.Missing++ })
				return nil
			}
			if e := w.commit(window, rows); e != nil {
				sinkErr = e
				return e
			}
			m.update(func(s *appSweepStatus) {
				if window.RetainedRows > 0 {
					s.Capped++
					capped = true
				} else {
					s.Complete++
				}
			})
			return nil
		}, func(line string) {
			log.Printf("[app sweep %s %s] %s", app.Value, direction, line)
			m.update(func(s *appSweepStatus) {
				if s.Status != "cancelling" {
					s.Message = line
				}
			})
		})
		if sinkErr != nil {
			runErr = fmt.Errorf("saving %s (%s): %w", app.Value, direction, sinkErr)
			break
		}
		coverage := "complete"
		if capped || len(gaps) > 0 || visitErr != nil {
			partial = true
			coverage = "partial"
		}
		fs, e := w.finish(gaps, visitErr)
		if e != nil {
			runErr = fmt.Errorf("saving %s (%s): %w", app.Value, direction, e)
			break
		}
		for _, name := range []string{fs.CSV, fs.Coverage, fs.Detail} {
			m.publish(name, app.Value, direction, coverage)
		}
		if visitErr != nil {
			runErr = visitErr
			break
		}
		m.update(func(s *appSweepStatus) {
			s.DirectionsDone++
			if direction == sweepDestination {
				s.AppsDone++
			}
		})
	}
	summary, e := a.finishRun()
	result := "complete"
	switch {
	case e != nil:
		result = "failed"
	case runErr != nil && !errors.Is(runErr, context.Canceled):
		result = "failed"
	case ctx.Err() != nil || errors.Is(runErr, context.Canceled):
		result = "cancelled"
	case partial || strings.HasSuffix(summary, "_PARTIAL.csv"):
		result = "partial"
	}
	if _, statErr := root.Stat(sweepCoverageName); statErr == nil {
		m.publish(sweepCoverageName, "", "", result)
	}
	if e == nil {
		m.publish(summary, "", "", result)
	}
	log.Printf("[app sweep] %s", client.TrafficQueryStatistics())
	if e != nil {
		return result, "Could not finalize sweep outputs: " + e.Error()
	}
	if result == "cancelled" {
		return result, "Sweep stopped. Already published files remain in the output folder; check coverage for unqueried intervals and applications."
	}
	if runErr != nil {
		return result, runErr.Error()
	}
	if result == "partial" {
		return result, "Sweep finished with incomplete coverage. Review the coverage files before using totals."
	}
	return result, "Sweep finished. The combined dependency CSV counts each relationship from one direction only."
}
