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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

type appSweepRequest struct {
	inPlace               bool                  // only the reviewed resume endpoint can enable this
	resumeParent          *os.Root              // owned by the worker after a successful launch
	SkipAppHrefs          []string              `json:"-"` // validated by the resume endpoint, never part of the filter
	Profile               string                `json:"profile_name"`
	StartDate             string                `json:"start_date,omitempty"`
	EndDate               string                `json:"end_date"`
	Folder                string                `json:"save_path"`
	Detail                bool                  `json:"include_detail"`
	Order                 string                `json:"order"`
	Concurrency           int                   `json:"concurrency,omitempty"`
	ExcludeSrc            string                `json:"exclude_src"`
	ExcludeDst            string                `json:"exclude_dst"`
	ExcludeSrcObjects     []sweepEndpointObject `json:"exclude_src_objects,omitempty"`
	ExcludeDstObjects     []sweepEndpointObject `json:"exclude_dst_objects,omitempty"`
	CatalogID             string                `json:"catalog_id,omitempty"`
	KeepDirectionalDetail bool                  `json:"keep_directional_detail"`
}

const maxSweepConcurrency = 10

type sweepActiveQuery struct {
	App           string `json:"app"`
	Direction     string `json:"direction"`
	LabelHref     string `json:"label_href"`
	SkipRequested bool   `json:"skip_requested"`
	Saving        bool   `json:"saving,omitempty"`
}

type sweepDownload struct {
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
	App       string `json:"app"`
	Direction string `json:"direction"`
	Coverage  string `json:"coverage"`
	URL       string `json:"url"`
}

type appSweepStatus struct {
	Running               bool               `json:"running"`
	Status                string             `json:"status"`
	RunID                 string             `json:"run_id"`
	Profile               string             `json:"profile_name"`
	StartDate             string             `json:"start_date"`
	EndDate               string             `json:"end_date"`
	App                   string             `json:"current_app"`
	Direction             string             `json:"current_direction"`
	AppsTotal             int                `json:"apps_total"`
	AppsDone              int                `json:"apps_done"`
	SkippedApps           int                `json:"skipped_apps"`
	SkipWarnings          []string           `json:"skip_warnings,omitempty"`
	DirectionsDone        int                `json:"directions_done"`
	Order                 string             `json:"order"`
	Concurrency           int                `json:"concurrency"`
	Performance           *sweepMetrics      `json:"performance,omitempty"`
	Detail                bool               `json:"include_detail"`
	ExcludeSrc            string             `json:"exclude_src"`
	ExcludeDst            string             `json:"exclude_dst"`
	KeepDirectionalDetail bool               `json:"keep_directional_detail"`
	ExcludedApps          int                `json:"excluded_apps"`
	ExcludedDirections    int                `json:"excluded_directions"`
	CleanupWarnings       int                `json:"cleanup_warnings"`
	LastCleanupWarning    string             `json:"last_cleanup_warning,omitempty"`
	ReusedDirections      int                `json:"reused_directions,omitempty"`
	ReusedWindows         int                `json:"reused_windows,omitempty"`
	ActiveQueries         []sweepActiveQuery `json:"active_queries"`
	Complete              int                `json:"complete_windows"`
	Capped                int                `json:"capped_windows"`
	Missing               int                `json:"missing_windows"`
	OutputDir             string             `json:"output_dir"`
	PCEWaitReason         string             `json:"pce_wait_reason,omitempty"`
	PCEWaitSince          string             `json:"pce_wait_since,omitempty"`
	PCERetryAt            string             `json:"pce_retry_at,omitempty"`
	Message               string             `json:"message"`
	Artifacts             []sweepDownload    `json:"artifacts"`
	ArtifactCount         int                `json:"artifact_count"`
}

type appSweepManager struct {
	parent       context.Context
	mu           sync.Mutex
	inspecting   bool
	status       appSweepStatus
	performance  *sweepPerformance
	cancel       context.CancelFunc
	skips        map[string]bool
	queries      map[string]context.CancelCauseFunc
	done         chan struct{}
	downloadRoot *os.Root
	allowed      map[string]bool
}

// Both dates in the form are inclusive. The query engine, checkpoints and
// coverage files instead use [start, end) so adjacent windows never overlap.
func sweepDates(first, last string, now time.Time) (time.Time, time.Time, error) {
	today := now.UTC().Truncate(24 * time.Hour)
	end := today
	first, last = strings.TrimSpace(first), strings.TrimSpace(last)
	if last != "" {
		date, err := time.Parse(time.DateOnly, last)
		if err != nil || !date.Before(today) || date.Year() < 2 {
			return time.Time{}, time.Time{}, errors.New("end date must be a completed UTC day (YYYY-MM-DD), yesterday or earlier")
		}
		end = date.AddDate(0, 0, 1)
	} else if first != "" {
		return time.Time{}, time.Time{}, errors.New("choose an end date for the selected sweep range")
	}
	// RC14 and earlier clients send only the last date, or neither date.
	start := end.AddDate(0, 0, -30)
	if first != "" {
		var err error
		start, err = time.Parse(time.DateOnly, first)
		if err != nil || !start.Before(end) {
			return time.Time{}, time.Time{}, errors.New("start date must be a valid UTC date (YYYY-MM-DD) on or before the end date")
		}
	}
	if start.Year() < 2 {
		return time.Time{}, time.Time{}, errors.New("sweep start date must be 0002-01-01 or later")
	}
	return start, end, nil
}

func (m *appSweepManager) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/app-sweep/inspect", m.inspectHandler)
	mux.HandleFunc("/assets/sweep-compare.js", func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedAsset(w, r, "frontend/sweep-compare.js", "text/javascript; charset=utf-8")
	})
	mux.HandleFunc("/assets/app-sweep.js", func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedAsset(w, r, "frontend/app-sweep.js", "text/javascript; charset=utf-8")
	})
	mux.HandleFunc("/app-sweep", func(w http.ResponseWriter, r *http.Request) {
		if requireMethod(w, r, http.MethodGet) {
			serveEmbeddedHTML(w, "frontend/app-sweep.html")
		}
	})
	mux.HandleFunc("/api/app-sweep/start", m.start)
	mux.HandleFunc("/api/app-sweep/skip", m.skipApp)
	mux.HandleFunc("/api/app-sweep/resume/preview", m.resumeHandler(true))
	mux.HandleFunc("/api/app-sweep/resume", m.resumeHandler(false))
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
	if m.performance != nil {
		s.Performance = m.performance.snapshot()
	}
	if s.Status == "" {
		s.Status = "idle"
	}
	if id != s.RunID || offset < 0 || offset > len(s.Artifacts) {
		offset = 0
	}
	s.ArtifactCount = len(s.Artifacts)
	s.Artifacts = append([]sweepDownload{}, s.Artifacts[offset:]...)
	s.ActiveQueries = append([]sweepActiveQuery{}, s.ActiveQueries...)
	s.SkipWarnings = slices.Clone(s.SkipWarnings)
	return s
}

func (m *appSweepManager) start(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !requireSameOrigin(w, r) {
		return
	}
	// Clients predating configurable concurrency keep their sequential behavior.
	req := appSweepRequest{Concurrency: 1}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	req.Profile = strings.TrimSpace(req.Profile)
	req.ExcludeSrc, req.ExcludeDst = strings.TrimSpace(req.ExcludeSrc), strings.TrimSpace(req.ExcludeDst)
	if req.Concurrency < 1 || req.Concurrency > maxSweepConcurrency {
		writeJSONError(w, 400, fmt.Sprintf("concurrency must be between 1 and %d", maxSweepConcurrency))
		return
	}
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
	if err := validateSweepPicks(cfg, req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	start, end, err := sweepDates(req.StartDate, req.EndDate, time.Now())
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

	m.launch(w, req, cfg, start, end, nil)
}

// On success the worker takes ownership of the pinned resume input.
func (m *appSweepManager) launch(w http.ResponseWriter, req appSweepRequest, cfg Config, start, end time.Time, src *sweepResumeInput) bool {
	state.Mu.Lock()
	m.mu.Lock()
	if m.inspecting {
		m.mu.Unlock()
		state.Mu.Unlock()
		writeJSONError(w, 409, "wait for the read-only sweep comparison to finish or cancel it before starting a sweep")
		return false
	}
	if state.CancelFunc != nil || state.SweepActive || m.cancel != nil {
		m.mu.Unlock()
		state.Mu.Unlock()
		writeJSONError(w, 409, "an extraction is already running; wait for it to finish")
		return false
	}
	if m.parent.Err() != nil {
		m.mu.Unlock()
		state.Mu.Unlock()
		writeJSONError(w, 503, "the application is shutting down")
		return false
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
	m.skips = make(map[string]bool, len(req.SkipAppHrefs))
	for _, href := range req.SkipAppHrefs {
		m.skips[href] = true
	}
	m.queries = make(map[string]context.CancelCauseFunc)
	m.status.SkippedApps = len(m.skips)
	m.status.Order = req.Order
	m.status.Concurrency = req.Concurrency
	m.performance = newSweepPerformance(req.Concurrency)
	m.status.Detail = req.Detail
	m.status.ExcludeSrc = describeSweepExclusions(req.ExcludeSrc, req.ExcludeSrcObjects)
	m.status.ExcludeDst = describeSweepExclusions(req.ExcludeDst, req.ExcludeDstObjects)
	m.status.KeepDirectionalDetail = req.KeepDirectionalDetail
	result := m.status
	result.Performance = m.performance.snapshot()
	m.mu.Unlock()
	state.Mu.Unlock()
	go func() {
		status, msg := m.run(ctx, cfg, req, start, end, src)
		if src != nil {
			src.Close()
		}
		// Release the shared PCE slot only after the final artifacts are closed.
		state.Mu.Lock()
		m.mu.Lock()
		m.status.Running = false
		m.status.Performance = m.performance.snapshot()
		m.status.Performance.CooldownSeconds = 0
		m.performance = nil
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
	return true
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

func (m *appSweepManager) reportOutage(wait sweepOutageStatus) {
	m.update(func(s *appSweepStatus) {
		s.PCEWaitReason, s.PCEWaitSince, s.PCERetryAt = "", "", ""
		if s.Status == "cancelling" {
			return
		}
		if wait.Stage == "" {
			if s.OutputDir == "" {
				s.Status = "discovering"
			} else {
				s.Status = "running"
			}
			s.Message = "PCE connection wait ended."
		} else {
			s.Status = "waiting_for_pce"
			s.PCEWaitReason = wait.Stage
			s.PCEWaitSince = wait.Since.Format(time.RFC3339)
			s.Message = "Waiting for the PCE connection: " + wait.Stage + "."
			if wait.RetryAt.IsZero() {
				s.Message += " Retrying now."
			} else {
				s.PCERetryAt = wait.RetryAt.Format(time.RFC3339)
				s.Message += " Next retry: " + s.PCERetryAt + "."
			}
		}
		log.Printf("[app sweep] %s", s.Message)
	})
}

func (m *appSweepManager) trackDirection(ctx context.Context, q sweepActiveQuery) (context.Context, func()) {
	queryCtx, cancel := context.WithCancelCause(ctx)
	m.update(func(s *appSweepStatus) {
		m.queries[q.LabelHref] = cancel
		if m.skips[q.LabelHref] {
			q.SkipRequested = true
			cancel(errSkipSweepApp)
		}
		s.ActiveQueries = append(s.ActiveQueries, q)
		s.App, s.Direction = s.ActiveQueries[0].App, s.ActiveQueries[0].Direction
		if s.Status != "cancelling" && s.Status != "waiting_for_pce" {
			if q.SkipRequested {
				s.Message = "Keeping saved results for " + q.App + " and skipping its unfinished queries."
			} else {
				s.Message = "Querying " + q.App + " as " + q.Direction + "."
			}
		}
	})
	return queryCtx, func() {
		m.update(func(s *appSweepStatus) {
			delete(m.queries, q.LabelHref)
			s.ActiveQueries = slices.DeleteFunc(s.ActiveQueries, func(v sweepActiveQuery) bool { return v.LabelHref == q.LabelHref })
			s.App, s.Direction = "", ""
			if len(s.ActiveQueries) > 0 {
				s.App, s.Direction = s.ActiveQueries[0].App, s.ActiveQueries[0].Direction
			}
		})
		cancel(nil)
	}
}

// Each worker owns one app at a time and waits for each query (including
// splits) to finish before submitting another. In sources-first mode the
// phase boundary is a barrier, not just a preferred queue order.
func runSweepPlan(ctx context.Context, apps, limit int, order string, direction func(context.Context, int, string) error) error {
	workCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	phase := func(directions ...string) {
		jobs := make(chan int)
		var workers sync.WaitGroup
		for range min(limit, apps) {
			workers.Go(func() {
				for i := range jobs {
					for _, axis := range directions {
						if workCtx.Err() != nil {
							return
						}
						if err := direction(workCtx, i, axis); err != nil {
							cancel(err)
							return
						}
					}
				}
			})
		}
	dispatch:
		for i := range apps {
			select {
			case <-workCtx.Done():
				break dispatch
			case jobs <- i:
			}
		}
		close(jobs)
		workers.Wait()
	}
	if order == "per_app" {
		phase(sweepSource, sweepDestination)
	} else {
		phase(sweepSource)
		if workCtx.Err() == nil {
			phase(sweepDestination)
		}
	}
	return context.Cause(workCtx)
}

func (m *appSweepManager) publish(name, app, direction, coverage, kind string) {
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
	m.status.Artifacts = append(m.status.Artifacts, sweepDownload{Name: name, App: app, Direction: direction, Coverage: coverage, Kind: kind, URL: "/api/app-sweep/artifact?" + query.Encode()})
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

func (m *appSweepManager) run(ctx context.Context, cfg Config, req appSweepRequest, start, end time.Time, src *sweepResumeInput) (string, string) {
	if req.resumeParent != nil {
		defer req.resumeParent.Close()
	}
	client := illumio.NewClient(cfg.PCEURL, cfg.OrgID, cfg.APIKey, cfg.APISecret)
	client.SweepObserver = m.performance
	client.SweepQueryTimeout = maxChunkQueryTime
	gate := newSweepOutage(5*time.Second, time.Minute, m.reportOutage)
	gate.clientTimesQueries = true
	var dims []string
	var allLabels []illumio.Label
	apps, err := discoverSweepApps(ctx, func(c context.Context) ([]illumio.Label, error) {
		labels, e := duringSweepPCE(c, gate, "Loading application labels", 15*time.Minute, client.GetLabels)
		if e == nil {
			allLabels = labels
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
	var filters sweepExclusions
	if err == nil {
		filters, err = duringSweepPCE(ctx, gate, "Checking exclusions", 15*time.Minute, func(c context.Context) (sweepExclusions, error) {
			return resolvePickedSweepExclusions(c, allLabels, req, client.GetLabelGroups, client.GetIPLists)
		})
	}
	if ctx.Err() != nil {
		return "cancelled", "Cancelled before any application queries ran."
	}
	if err != nil {
		return "failed", "Sweep setup failed before any traffic queries ran: " + err.Error()
	}
	scope := sweepRunScope{
		Source: describeSweepExclusions(req.ExcludeSrc, req.ExcludeSrcObjects), Destination: describeSweepExclusions(req.ExcludeDst, req.ExcludeDstObjects),
		SourceObjects: req.ExcludeSrcObjects, DestinationObjects: req.ExcludeDstObjects,
	}
	apps = slices.DeleteFunc(apps, func(app illumio.Label) bool {
		if filters.excludesAnchor(app, sweepSource) && filters.excludesAnchor(app, sweepDestination) {
			scope.OmittedApps = append(scope.OmittedApps, app.Value)
			return true
		}
		return false
	})
	m.update(func(s *appSweepStatus) { s.ExcludedApps = len(scope.OmittedApps) })
	if src != nil {
		if err := verifySweepResumePlan(src, apps, filters); err != nil {
			return "failed", "No traffic queries were submitted: " + err.Error()
		}
		apps = src.Apps // Retain original indices, filenames and estate ownership.
		if len(src.Keys) > 0 {
			dims = src.Keys
		}
		if src.Scope != nil {
			scope.OmittedApps = slices.Clone(src.Scope.OmittedApps)
		}
		m.update(func(s *appSweepStatus) { s.ExcludedApps = len(scope.OmittedApps) })
	}
	if len(apps) == 0 {
		return "failed", "All discovered applications are excluded on both sides. No traffic queries were submitted."
	}
	var a *sweepArtifacts
	if req.inPlace {
		a, err = src.continueInPlace()
	} else if req.resumeParent != nil {
		// Fail closed if a drive was remapped or a directory was renamed
		// while discovery or the PCE connection was waiting.
		if err = validateResumeParent(ctx, src.root, req.resumeParent); err == nil {
			a, err = newSweepArtifactsIn(req.resumeParent, apps, start, end, req.Detail, dims...)
		}
	} else {
		a, err = newSweepArtifacts(req.Folder, apps, start, end, req.Detail, dims...)
	}
	if err != nil {
		if isSweepDiskFull(err) {
			return "failed", "Output disk full while setting up the sweep. No traffic queries ran. Free space or use another output drive; if resuming, select the original saved folder again."
		}
		if req.inPlace {
			return "failed", "Could not resume in the same folder: " + err.Error()
		}
		return "failed", "Could not create sweep output: " + err.Error()
	}
	defer a.Close()
	if src != nil && len(src.Keys) > 0 && !slices.Equal(a.keys, src.Keys) {
		return "failed", "The original traffic CSV schema could not be reproduced; no queries ran."
	}
	a.cleanupDetail = !req.KeepDirectionalDetail && req.Detail
	if !req.inPlace {
		a.resume = newSweepResumeBinding(cfg, req, a.keys, filters)
		if src != nil {
			// A separate output must not point to files left in the original.
			// Its omitted directions stay unstarted and can be queried later.
			a.omissions = src.missing
		}
	}
	a.checkpointWindows = true
	if scope.Source != "" || scope.Destination != "" {
		a.scope = &scope
		for i, app := range apps {
			a.records[2*i].ExcludedByFilter = filters.excludesAnchor(app, sweepSource)
			a.records[2*i+1].ExcludedByFilter = filters.excludesAnchor(app, sweepDestination)
		}
	}
	if err := a.startSweepManifest(); err != nil {
		if isSweepDiskFull(err) {
			return "failed", "Output disk full before the sweep settings could be saved. No traffic queries ran. Free space or use another output drive; if resuming, select the original saved folder again."
		}
		return "failed", "Could not record sweep settings: " + err.Error()
	}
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
	publishApp := func(i int, normalFinish bool) error {
		report, err := a.finishAppReport(i, normalFinish)
		if report.CSV != "" {
			m.publish(report.CSV, report.Application, "both", report.Coverage, "app_report")
		}
		if report.CleanupWarning != "" {
			log.Printf("App sweep cleanup: %s", report.CleanupWarning)
			m.update(func(s *appSweepStatus) { s.CleanupWarnings++; s.LastCleanupWarning = report.CleanupWarning })
		}
		if a.cleanupDetail {
			for _, rec := range a.retainedDetails(i) {
				kind := ""
				if rec.Recovery != "" && rec.Detail == rec.Recovery {
					kind = "overlap_recovery"
				}
				m.publish(rec.Detail, rec.Application, rec.Direction, rec.Status, kind)
			}
		}
		return err
	}
	handled := make([]bool, len(apps))
	if src != nil {
		for i, app := range apps {
			if ctx.Err() != nil {
				return "cancelled", "Stopped during resume preparation. Keep the original folder; no new traffic queries ran."
			}
			if omitted, ok := a.omissions[app.Href]; ok {
				// The exact href and missing filenames were reviewed before
				// launch. Keep all original references recoverable in place.
				// Do not verify, stage, publish, or aggregate either direction.
				handled[i] = true
				note := fmt.Sprintf("Skipped %s (%s): missing %s. Its unverified results are not included in this run's totals. Original app files were left untouched.", app.Value, app.Href, strings.Join(omitted.Files, ", "))
				log.Printf("[app sweep] %s", note)
				m.update(func(s *appSweepStatus) {
					s.SkipWarnings = append(s.SkipWarnings, note)
					s.AppsDone++
					s.DirectionsDone += 2
					for _, rec := range src.Directions[2*i : 2*i+2] {
						if rec.ExcludedByFilter {
							s.ExcludedDirections++
						} else {
							s.Missing++
						}
					}
				})
				continue
			}
			m.update(func(s *appSweepStatus) {
				s.Message = "Checking saved results for " + app.Value + " before querying missing traffic."
			})
			var ok bool
			var err error
			if req.inPlace {
				ok, err = src.reuseInPlace(ctx, i, slices.Contains(req.SkipAppHrefs, app.Href))
			} else {
				ok, err = src.importFinishedApp(ctx, a, i)
			}
			if err != nil {
				if ctx.Err() != nil {
					return "cancelled", "Stopped during resume preparation. The original folder is unchanged."
				}
				if isSweepDiskFull(err) {
					return "failed", "Output disk full while copying saved results. No new traffic queries ran. Keep the original folder: " + src.root.Name() + ". Free space or select another output drive; resume from the original, not the incomplete copy."
				}
				return "failed", "Could not verify saved results for " + app.Value + ": " + err.Error() + ". No new traffic queries ran."
			}
			if !ok {
				continue
			}
			handled[i] = true
			for side := range 2 {
				rec := a.records[2*i+side]
				cov, err := src.coverage(ctx, 2*i+side)
				if err != nil {
					return "failed", err.Error()
				}
				if cov == nil {
					// Skipped one-sided app: its unstarted direction stays missing.
					m.update(func(s *appSweepStatus) { s.Missing++ })
					continue
				}
				m.update(func(s *appSweepStatus) {
					s.ReusedDirections++
					if rec.ExcludedByFilter {
						s.ExcludedDirections++
					} else {
						s.Complete += len(cov.Complete)
						s.Capped += len(cov.Capped)
						s.Missing += len(cov.Missing)
						s.ReusedWindows += len(cov.Complete) + len(cov.Capped)
					}
				})
				for _, name := range []string{rec.CSV, rec.Coverage, rec.Detail} {
					m.publish(name, app.Value, rec.Direction, rec.Status, "")
				}
				m.publish(rec.Recovery, app.Value, rec.Direction, rec.Status, "overlap_recovery")
			}
			report := a.appReports[i]
			m.publish(report.CSV, app.Value, "both", report.Coverage, "app_report")
			m.update(func(s *appSweepStatus) { s.AppsDone++; s.DirectionsDone += 2 })
		}
	}
	prepared := make([]bool, len(apps))
	runErr := runSweepPlan(ctx, len(apps), req.Concurrency, req.Order, func(ctx context.Context, i int, direction string) error {
		if handled[i] {
			return nil
		}
		app := apps[i]
		// Only the PCE work uses the skippable context. Restoring previously
		// committed data and finalizing reports still use the whole-run context.
		queryCtx, untrack := m.trackDirection(ctx, sweepActiveQuery{App: app.Value, LabelHref: app.Href, Direction: direction})
		defer untrack()
		if req.inPlace {
			// Resume always schedules both directions on the same worker.
			if direction == sweepSource {
				if err := src.prepareInPlaceApp(ctx, a, i, errors.Is(context.Cause(queryCtx), errSkipSweepApp)); err != nil {
					return fmt.Errorf("preparing %s in place: %w", app.Value, err)
				}
				prepared[i] = true
			}
			slot := 2 * i
			if direction == sweepDestination {
				slot++
			}
			if rec := a.records[slot]; rec.CSV != "" {
				c, err := src.coverage(ctx, slot)
				if err != nil {
					return err
				}
				m.publish(rec.CSV, app.Value, direction, rec.Status, "")
				m.publish(rec.Coverage, app.Value, direction, rec.Status, "")
				if !a.cleanupDetail {
					m.publish(rec.Detail, app.Value, direction, rec.Status, "")
				}
				if direction == sweepDestination {
					if err := publishApp(i, true); err != nil {
						return err
					}
				}
				m.update(func(s *appSweepStatus) {
					s.DirectionsDone++
					s.ReusedDirections++
					if direction == sweepDestination {
						s.AppsDone++
					}
					if rec.ExcludedByFilter {
						s.ExcludedDirections++
					} else {
						s.Complete += len(c.Complete)
						s.Capped += len(c.Capped)
						s.Missing += len(c.Missing)
						s.ReusedWindows += len(c.Complete) + len(c.Capped)
					}
				})
				return nil
			}
		}
		w := a.beginDirection(i, direction)
		var gaps []ExtractionWindow
		capped := false
		var sinkErr error
		excluded := filters.excludesAnchor(app, direction)
		windows := []ExtractionWindow{{Start: start, EndExclusive: end}}
		var needsFullReplay bool
		if src != nil {
			var err error
			windows, err = src.seedDirection(ctx, w)
			if err != nil {
				w.abort()
				return fmt.Errorf("restoring %s (%s): %w", app.Value, direction, err)
			}
			capped = len(w.capped) > 0
			// A spreadsheet-escaped legacy summary can require a full replay
			// when its raw edge identities can't be verified. Never silently
			// replace its rows with an empty report on a skip.
			old := src.Directions[w.slot]
			needsFullReplay = old.CSV != "" && old.Rows > 0 && len(w.complete) == 0 && !capped
			m.update(func(s *appSweepStatus) {
				if !excluded {
					s.Complete += len(w.complete)
					s.Capped += len(w.capped)
					s.ReusedWindows += len(w.complete) + len(w.capped)
				}
				if len(windows) == 0 {
					s.ReusedDirections++
				}
			})
		}
		// A resumed direction may span several 30-day windows but is
		// excluded just once, regardless of how many gaps were restored.
		if excluded {
			m.update(func(s *appSweepStatus) { s.ExcludedDirections++ })
		}
		var visitErr error
		for j, gap := range windows {
			visitErr = runFilteredSweepDirectionWithGate(queryCtx, gate, app, direction, gap.Start, gap.EndExclusive, filters, client.FetchDayOfTraffic, func(window ExtractionWindow, rows []illumio.TrafficFlow) error {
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
					} else if !excluded {
						s.Complete++
					}
				})
				return nil
			}, func(line string) {
				log.Printf("[app sweep %s %s] %s", app.Value, direction, line)
				m.update(func(s *appSweepStatus) {
					if s.Status != "cancelling" && s.Status != "waiting_for_pce" {
						s.Message = line
					}
				})
			})
			if visitErr != nil {
				skipped := errors.Is(visitErr, context.Canceled) && errors.Is(context.Cause(queryCtx), errSkipSweepApp)
				for _, pending := range windows[j+1:] {
					pending.Reason = "sweep stopped: " + visitErr.Error()
					if skipped {
						pending.Reason = errSkipSweepApp.Error()
					}
					gaps = append(gaps, pending)
				}
				m.update(func(s *appSweepStatus) { s.Missing += len(windows) - j - 1 })
				if skipped && ctx.Err() == nil && sinkErr == nil {
					if needsFullReplay {
						note := fmt.Sprintf("%s (%s): older CSV values were ambiguous. Those rows remain in the original folder only. Resume without skipping this app to query missing traffic.", app.Value, direction)
						for k := range gaps {
							gaps[k].Reason += " " + note
						}
						m.update(func(s *appSweepStatus) { s.SkipWarnings = append(s.SkipWarnings, note) })
					}
					visitErr = nil // finish as partial and let this worker take another app
				}
				break
			}
		}
		m.savingDirection(app.Href, direction)
		// A peer may already have hit ENOSPC. Do not expand our committed
		// archives into another large CSV merely to finalize the cancellation.
		if diskErr := context.Cause(ctx); isSweepDiskFull(diskErr) {
			w.abort()
			return diskErr
		}
		if sinkErr != nil {
			w.abort()
			return fmt.Errorf("saving %s (%s): %w", app.Value, direction, sinkErr)
		}
		coverage := "complete"
		if capped || len(gaps) > 0 || visitErr != nil {
			coverage = "partial"
		}
		fs, e := w.finish(gaps, visitErr)
		if e != nil {
			return fmt.Errorf("saving %s (%s): %w", app.Value, direction, e)
		}
		for _, name := range []string{fs.CSV, fs.Coverage} {
			m.publish(name, app.Value, direction, coverage, "")
		}
		if !a.cleanupDetail {
			m.publish(fs.Detail, app.Value, direction, coverage, "")
		}
		if direction == sweepDestination {
			if err := publishApp(i, visitErr == nil && ctx.Err() == nil); err != nil {
				return err
			}
		}
		if visitErr != nil {
			return visitErr
		}
		m.update(func(s *appSweepStatus) {
			s.DirectionsDone++
			if direction == sweepDestination {
				s.AppsDone++
			}
		})
		return nil
	})
	// After an interruption, make one-sided observations shareable too. Apps
	// never queried get no file; a missing direction must not imply no traffic.
	if isSweepDiskFull(runErr) {
		// Each committed window is already on disk. Retrying merges for
		// every app on this same full volume cannot improve recoverability.
		return "failed", sweepDiskFullMessage(a.Dir)
	}
	var salvageErr error
	if runErr != nil {
		for i := range apps {
			if handled[i] || (req.inPlace && !prepared[i]) {
				continue // no reports from untouched or unverified prior directions
			}
			err := publishApp(i, false)
			if isSweepDiskFull(err) {
				return "failed", sweepDiskFullMessage(a.Dir)
			}
			if err != nil && salvageErr == nil {
				salvageErr = err
			}
		}
	}
	if req.inPlace && runErr != nil {
		// Unvisited inputs have not necessarily been verified. Keep the last
		// published summary rather than mixing them with this attempt's data.
		m.publish(sweepCoverageName, "", "", "partial", "")
		if salvageErr != nil || !errors.Is(runErr, context.Canceled) {
			return "failed", errors.Join(runErr, salvageErr).Error() + ". The combined summary was not refreshed. Keep the run folder for recovery."
		}
		return "cancelled", "Sweep stopped. Saved app results and checkpoints are in the same folder. The previous combined summary was not refreshed."
	}
	summary, e := a.finishRun()
	if isSweepDiskFull(e) {
		return "failed", sweepDiskFullMessage(a.Dir)
	}
	result := "complete"
	switch {
	case e != nil || salvageErr != nil:
		result = "failed"
	case runErr != nil && !errors.Is(runErr, context.Canceled):
		result = "failed"
	case ctx.Err() != nil || errors.Is(runErr, context.Canceled):
		result = "cancelled"
	case strings.HasSuffix(summary, "_PARTIAL.csv"):
		result = "partial"
	}
	if _, statErr := root.Stat(sweepCoverageName); statErr == nil {
		m.publish(sweepCoverageName, "", "", result, "")
	}
	if e == nil {
		m.publish(summary, "", "", result, "")
	}
	log.Printf("[app sweep] %s", client.TrafficQueryStatistics())
	if err := errors.Join(e, salvageErr); err != nil {
		return result, "Could not finalize sweep outputs: " + err.Error()
	}
	if result == "cancelled" {
		return result, "Sweep stopped. Already published files remain in the output folder; check coverage for unqueried intervals and applications."
	}
	if runErr != nil {
		return result, runErr.Error()
	}
	if result == "partial" {
		if len(a.omissions) != 0 {
			return result, fmt.Sprintf("Sweep finished with incomplete coverage. Omitted %d skipped application(s) with missing files from the combined results. See the warnings and summary_omissions in sweep-coverage.json.", len(a.omissions))
		}
		return result, "Sweep finished with incomplete coverage. Review the coverage files before using totals."
	}
	return result, "Sweep finished. The combined dependency CSV counts each relationship from one direction only."
}
