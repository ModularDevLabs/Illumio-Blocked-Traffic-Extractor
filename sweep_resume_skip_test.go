package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestResumeSkipPreviewCandidates(t *testing.T) {
	for _, capped := range []bool{false, true} {
		old := makeRC8ResumePair(t, true, true, capped)
		r, err := openSweepResume(old.Dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		got, err := r.skippableApps(t.Context(), nil)
		if err != nil || len(got) != 1 || got[0].LabelHref != r.Apps[1].Href || got[0].Started {
			t.Fatalf("complete or terminal-capped pair offered to skip: %+v %v", got, err)
		}
		for _, bad := range [][]string{{r.Apps[0].Href}, {""}, {" "}, {r.Apps[1].Value}, {r.Apps[1].Href, r.Apps[1].Href}, {r.Apps[1].Href, "/orgs/1/labels/unlisted"}} {
			if _, err := r.skippableApps(t.Context(), bad); err == nil {
				t.Fatalf("accepted %q", bad)
			}
		}
		if _, err := r.skippableApps(t.Context(), []string{r.Apps[1].Href}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResumeSkipDistinguishesUnfinishedLabels(t *testing.T) {
	a, win := handoffFixture(t, true, "Duplicate", "Duplicate", "Fully filtered", "One side filtered")
	handoffDirection(t, a, win, sweepSource, true)
	handoffDirection(t, a, win, sweepDestination, false)
	for _, i := range []int{4, 5, 6} {
		a.records[i].ExcludedByFilter = true
	}
	if err := a.writeRunManifest("in progress", "", true); err != nil {
		t.Fatal(err)
	}
	r, err := openSweepResume(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.skippableApps(t.Context(), nil)
	if err != nil || len(got) != 3 || !got[0].Started || got[0].Complete != 2 || got[1].Started || got[0].LabelHref == got[1].LabelHref || got[2].LabelHref != a.apps[3].Href {
		t.Fatal(got, err)
	}
	// Even if the requested side is unfinished, a missing coverage file
	// for its sibling must not be hidden by skipping this app.
	if err := a.root.Remove(a.records[0].Coverage); err != nil {
		t.Fatal(err)
	}
	if _, err = r.skippableApps(t.Context(), []string{got[0].LabelHref}); err == nil {
		t.Fatal("accepted missing coverage")
	}
}

func TestResumeSkipCheckpointPreviewAndHTTPRejection(t *testing.T) {
	a, win := checkpointFixture(t, true)
	w := a.beginDirection(0, sweepSource)
	half := ExtractionWindow{Start: win.Start, EndExclusive: win.Start.Add(sweepMaxWindow / 2)}
	commitWindow(t, w, half)
	w.closeCheckpoints(false)
	other := a.beginDirection(1, sweepSource)
	if err := os.Mkdir(filepath.Join(a.Dir, other.checkpointDir()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.Dir, other.checkpointDir(), ".pending-unknown"), []byte("unsaved"), 0600); err != nil {
		t.Fatal(err)
	}
	old := state
	defer func() { state = old }()
	state = &AppState{Profiles: map[string]PCEProfile{"fixture": {PCEURL: a.resume.PCEURL, OrgID: "1", APIKey: "mock", APISecret: "mock"}}}
	m := &appSweepManager{parent: t.Context()}
	mux := http.NewServeMux()
	m.register(mux)
	req := map[string]any{"resume_from": a.Dir, "profile_name": "fixture"}
	body, _ := json.Marshal(req)
	got := callSweepAPI(mux, "POST", "/api/app-sweep/resume/preview", string(body))
	var preview struct {
		Token   string               `json:"resume_token"`
		Options []sweepSkipCandidate `json:"skip_candidates"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &preview); got.Code != 200 || err != nil || len(preview.Options) != 2 || !preview.Options[0].HasCheckpoints || !preview.Options[0].Started || preview.Options[1].Started {
		t.Fatalf("preview: %d %s", got.Code, got.Body)
	}
	req["resume_token"] = preview.Token
	req["skip_app_hrefs"] = []string{"App"}
	body, _ = json.Marshal(req)
	got = callSweepAPI(mux, "POST", "/api/app-sweep/resume", string(body))
	if got.Code != 400 || m.snapshot("", 0).Running {
		t.Fatalf("accepted unreviewed app name: %d %s", got.Code, got.Body)
	}
}
