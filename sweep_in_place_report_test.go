package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestInPlaceDerivedOwnerMatchesOriginals(t *testing.T) {
	for _, mode := range []string{"summary", "traffic"} {
		for _, shape := range []string{"complete", "stopped", "one side", "empty"} {
			t.Run(mode+"/"+shape, func(t *testing.T) {
				a, win := handoffFixture(t, mode == "traffic", "=Billing", "Peer")
				internal := testSweepFlow("=Billing", "=Billing", 7, win)
				out := testSweepFlow("=Billing", "Peer", 5, win)
				out.ProcessName = "=long,\nquoted " + strings.Repeat("X", 150*1024)
				if shape == "empty" {
					handoffDirection(t, a, win, sweepSource, true)
					handoffDirection(t, a, win, sweepDestination, true)
				} else {
					handoffDirection(t, a, win, sweepSource, shape != "one side", internal, out, out)
					if shape != "one side" {
						handoffDirection(t, a, win, sweepDestination, shape != "stopped", internal, testSweepFlow("Peer", "=Billing", 11, win))
					}
				}
				rep, err := a.finishAppReport(0, false)
				if err != nil {
					t.Fatal(err)
				}
				input, err := openSweepResume(a.Dir)
				if err != nil {
					t.Fatal(err)
				}
				defer input.Close()
				before, err := a.root.Lstat(rep.CSV)
				if err != nil {
					t.Fatal(err)
				}
				if err := input.checkDerivedReport(t.Context(), 0); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if err := input.checkDerivedReport(ctx, 0); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled comparison: %v", err)
				}
				after, err := a.root.Lstat(rep.CSV)
				if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
					t.Fatal("comparison rewrote the report", err)
				}
			})
		}
	}
}

func TestInPlaceRejectsTruncatedOrEditedDerivedOwner(t *testing.T) {
	for _, mode := range []string{"summary", "traffic"} {
		t.Run(mode, func(t *testing.T) {
			a, win := handoffFixture(t, mode == "traffic", "App", "Peer")
			handoffDirection(t, a, win, sweepSource, true, testSweepFlow("App", "Peer", 27, win))
			handoffDirection(t, a, win, sweepDestination, true, testSweepFlow("Peer", "App", 29, win))
			rep, err := a.finishAppReport(0, true)
			if err != nil {
				t.Fatal(err)
			}
			input, err := openSweepResume(a.Dir)
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			original, err := a.root.ReadFile(rep.CSV)
			if err != nil {
				t.Fatal(err)
			}
			for kind, altered := range map[string][]byte{
				"header only":      original[:bytes.IndexByte(original, '\n')+1],
				"missing last row": original[:bytes.LastIndexByte(original[:len(original)-1], '\n')+1],
				"wrong peer":       bytes.Replace(original, []byte("Peer"), []byte("Else"), 1),
				"extra content":    append(bytes.Clone(original), '\n'),
			} {
				if err := a.root.WriteFile(rep.CSV, altered, 0600); err != nil {
					t.Fatal(err)
				}
				if ok, err := input.reuseInPlace(t.Context(), 0, false); err == nil || ok {
					t.Fatalf("accepted %s", kind)
				}
				if got, err := a.root.ReadFile(rep.CSV); err != nil || !bytes.Equal(got, altered) {
					t.Fatalf("%s: validation changed the existing file: %v", kind, err)
				}
			}
		})
	}
}
