package main

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func handoffFixture(t *testing.T, detail bool, names ...string) (*sweepArtifacts, ExtractionWindow) {
	t.Helper()
	win := ExtractionWindow{Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), EndExclusive: time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)}
	var labels []illumio.Label
	for i, name := range names {
		labels = append(labels, illumio.Label{Key: "app", Value: name, Href: "/orgs/1/labels/" + strconv.Itoa(i+1)})
	}
	a, err := newSweepArtifacts(t.TempDir(), labels, win.Start, win.EndExclusive, detail, "bu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, win
}

func handoffDirection(t *testing.T, a *sweepArtifacts, win ExtractionWindow, axis string, complete bool, rows ...illumio.TrafficFlow) {
	t.Helper()
	w := a.beginDirection(0, axis)
	var missing []ExtractionWindow
	if !complete {
		end := win.EndExclusive
		win.EndExclusive = win.Start.Add(5 * time.Minute)
		missing = []ExtractionWindow{{Start: win.EndExclusive, EndExclusive: end, Reason: "missing fixture interval"}}
	}
	if err := w.commit(win, rows); err != nil {
		t.Fatal(err)
	}
	if _, err := w.finish(missing, nil); err != nil {
		t.Fatal(err)
	}
}

func handoffReport(t *testing.T, a *sweepArtifacts, wantName string) []map[string]string {
	t.Helper()
	name, err := a.writeAppReport(0, a.records[0], a.records[1])
	if err != nil || name != wantName {
		t.Fatalf("app report: name=%q, err=%v, wanted %q", name, err, wantName)
	}
	return readSweepCSV(t, a.Dir, name)
}

func TestAppHandoffBothDirectionsPreserveTrafficAndSummary(t *testing.T) {
	for _, mode := range []string{"traffic", "dependencies"} {
		t.Run(mode, func(t *testing.T) {
			detail := mode == "traffic"
			a, win := handoffFixture(t, detail, "Alpha", "Beta", "Gamma")
			outbound := testSweepFlow("Alpha", "Beta", 11, win)
			inbound := testSweepFlow("Gamma", "Alpha", 17, win)
			inbound.SrcIP, inbound.DstIP = "192.0.2.73", "192.0.2.19"
			internal := testSweepFlow("Alpha", "Alpha", 23, win)
			handoffDirection(t, a, win, "source", true, outbound, internal, internal)
			handoffDirection(t, a, win, "destination", true, inbound, internal, internal)
			output := handoffReport(t, a, "000001-Alpha-"+mode+".csv")
			checkCounts := map[string]int{"Inbound": 1, "Outbound": 1, "Internal": 1}
			if detail {
				checkCounts["Internal"] = 2 // Even identical rows in the chosen view must survive.
			}
			for _, row := range output {
				side := row["Direction"]
				checkCounts[side]--
				if row["Application"] != "Alpha" || row["App Coverage"] != "complete" {
					t.Fatalf("unexpected report context: %v", row)
				}
				traffic, peer, observed := outbound, "Beta", "Source"
				switch side {
				case "Inbound":
					traffic, peer, observed = inbound, "Gamma", "Destination"
				case "Internal":
					traffic, peer = internal, "Alpha"
				}
				if row["Observed As"] != observed || row["Peer Application"] != peer {
					t.Fatalf("wrong peer or observation: %v", row)
				}
				wantFlows := traffic.NumConnections
				if !detail && side == "Internal" {
					wantFlows *= 2
				}
				if row["Flows"] != strconv.Itoa(wantFlows) {
					t.Fatalf("incorrect flow count for %s: %v", side, row)
				}
				// All original columns must survive unchanged, including direction,
				// source/destination orientation, time window and custom dimensions.
				rec := a.records[0]
				if side == "Inbound" {
					rec = a.records[1]
				}
				original := rec.CSV
				if detail {
					original = rec.Detail
				}
				matched := false
				for _, expected := range readSweepCSV(t, a.Dir, original) {
					same := true
					for k, v := range expected {
						if actual, ok := row[k]; !ok || actual != v {
							same = false
							break
						}
					}
					if same {
						matched = true
						break
					}
				}
				if !matched || (detail && (row["Source IP"] != traffic.SrcIP || row["Destination IP"] != traffic.DstIP)) {
					t.Fatalf("changed or missing original columns: %v", row)
				}
			}
			for k, remaining := range checkCounts {
				if remaining != 0 {
					t.Fatalf("wrong %s row count: delta=%d", k, remaining)
				}
			}
		})
	}
}

func TestAppHandoffPartialInternalViews(t *testing.T) {
	for _, tc := range []struct {
		name             string
		srcFull, dstFull bool
		observed         []string
	}{
		{"complete source", true, false, []string{"Source"}},
		{"complete destination", false, true, []string{"Destination"}},
		{"neither complete", false, false, []string{"Destination", "Source"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, win := handoffFixture(t, true, "Alpha")
			internal := testSweepFlow("Alpha", "Alpha", 5, win)
			handoffDirection(t, a, win, "source", tc.srcFull, internal)
			handoffDirection(t, a, win, "destination", tc.dstFull, internal)
			rows := handoffReport(t, a, "000001-Alpha-traffic_PARTIAL.csv")
			var observed []string
			for _, row := range rows {
				observed = append(observed, row["Observed As"])
				if row["Direction"] != "Internal" || row["App Coverage"] != "partial" || row["Flows"] != "5" || (len(tc.observed) == 2 && row["Overlap Note"] == "") {
					t.Fatal(row)
				}
			}
			slices.Sort(observed)
			if !slices.Equal(observed, tc.observed) {
				t.Fatalf("observed=%v want=%v", observed, tc.observed)
			}
		})
	}
}

func TestAppHandoffOneDirectionAndEmptyReport(t *testing.T) {
	a, win := handoffFixture(t, true, "Alpha")
	handoffDirection(t, a, win, "source", true, testSweepFlow("Alpha", "Beta", 2, win))
	rows := handoffReport(t, a, "000001-Alpha-traffic_PARTIAL.csv")
	if len(rows) != 1 || rows[0]["Direction"] != "Outbound" || rows[0]["App Coverage"] != "partial" || rows[0]["Outbound Coverage"] != "complete" || rows[0]["Inbound Coverage"] != "not started" {
		t.Fatal(rows)
	}

	b, win := handoffFixture(t, true, "Alpha")
	handoffDirection(t, b, win, "source", true)
	handoffDirection(t, b, win, "destination", true)
	if got := handoffReport(t, b, "000001-Alpha-traffic.csv"); len(got) != 0 {
		t.Fatal(got)
	}
	f, err := os.Open(filepath.Join(b.Dir, "000001-Alpha-traffic.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head, err := csv.NewReader(f).Read()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"Direction", "Application", "App Coverage", "Peer Application", "Observed As", "Overlap Note", "Flows", "Port", "Source IP", "Destination IP", "Src bu"} {
		if !slices.Contains(head, key) {
			t.Fatalf("missing %q in header %v", key, head)
		}
	}
}

func TestAppHandoffAmbiguousNamesAreNotCollapsed(t *testing.T) {
	a, win := handoffFixture(t, true, "Alpha", "Alpha")
	ambiguous := testSweepFlow("Alpha", "Alpha", 1, win)
	known := testSweepFlow("Alpha", "Alpha", 2, win)
	known.SrcLabels[0].Href, known.DstLabels[0].Href = a.apps[0].Href, a.apps[0].Href
	handoffDirection(t, a, win, "source", true, known, ambiguous)
	handoffDirection(t, a, win, "destination", true, known, ambiguous)
	rows := handoffReport(t, a, "000001-Alpha-traffic.csv")
	var duplicateName, sameLabel int
	for _, r := range rows {
		if r["Flows"] == "1" {
			duplicateName++
			if r["Overlap Note"] == "" {
				t.Fatalf("ambiguous label not flagged: %v", r)
			}
		} else if r["Flows"] == "2" && r["Direction"] == "Internal" && r["Observed As"] == "Source" {
			sameLabel++
		}
	}
	if len(rows) != 3 || duplicateName != 2 || sameLabel != 1 {
		t.Fatal(rows)
	}
}

func TestAppHandoffAddedTextIsSpreadsheetSafe(t *testing.T) {
	a, win := handoffFixture(t, true, "=Alpha", "+Beta")
	handoffDirection(t, a, win, "source", true, testSweepFlow("=Alpha", "+Beta", 1, win))
	handoffDirection(t, a, win, "destination", true)
	rows := handoffReport(t, a, "000001-_Alpha-traffic.csv")
	if len(rows) != 1 || rows[0]["Application"] != "'=Alpha" || rows[0]["Peer Application"] != "'+Beta" || rows[0]["Src app"] != "'=Alpha" {
		t.Fatal(rows)
	}
}

func TestAppHandoffMissingLabelRetained(t *testing.T) {
	a, win := handoffFixture(t, true, "Alpha")
	inbound := testSweepFlow("", "Alpha", 9, win)
	handoffDirection(t, a, win, "source", true)
	handoffDirection(t, a, win, "destination", true, inbound)
	rows := handoffReport(t, a, "000001-Alpha-traffic.csv")
	if len(rows) != 1 || rows[0]["Direction"] != "Inbound" || rows[0]["Src app"] != "" || rows[0]["Flows"] != "9" || rows[0]["Overlap Note"] == "" {
		t.Fatal(rows)
	}
}

func TestAppHandoffRefusesInvalidInputWithoutPublishing(t *testing.T) {
	a, win := handoffFixture(t, true, "Alpha")
	for _, axis := range []string{"source", "destination"} {
		handoffDirection(t, a, win, axis, true)
	}
	if err := os.WriteFile(filepath.Join(a.Dir, a.records[1].Detail), []byte("bad header\nbad data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.writeAppReport(0, a.records[0], a.records[1]); err == nil {
		t.Fatal("invalid header published")
	}
	files, err := os.ReadDir(a.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(f.Name(), ".pending-") || f.Name() == "000001-Alpha-traffic.csv" {
			t.Fatal("unfinished output left behind:", f.Name())
		}
	}
}
