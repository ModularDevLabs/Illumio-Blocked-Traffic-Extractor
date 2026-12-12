package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

func TestSweepOutageOneProbeAcrossWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var transitions []sweepOutageStatus
		g := newSweepOutage(time.Second, time.Minute, func(s sweepOutageStatus) { transitions = append(transitions, s) })
		worker := func(stage string, f func(context.Context) (int, error)) <-chan int {
			done := make(chan int, 1)
			go func() {
				n, err := duringSweepPCE(t.Context(), g, stage, time.Hour, f)
				if err != nil {
					t.Error(err)
				}
				done <- n
			}()
			return done
		}
		finishStale, finishProbe := make(chan struct{}), make(chan struct{})
		stale := worker("already admitted", func(context.Context) (int, error) { <-finishStale; return 10, nil })
		synctest.Wait()
		probes := 0
		owner := worker("outbound window", func(context.Context) (int, error) {
			probes++
			if probes == 1 {
				return 123, illumio.ErrPCEUnavailable
			}
			<-finishProbe
			return 20, nil
		})
		synctest.Wait()
		starts := 0
		waiter := worker("next app", func(context.Context) (int, error) { starts++; return 30, nil })
		time.Sleep(time.Second)
		synctest.Wait()
		if probes != 2 || starts != 0 {
			t.Fatalf("recovery must send the owner's window only: probe attempts=%d, queued-worker calls=%d", probes, starts)
		}
		close(finishStale)
		if <-stale != 10 {
			t.Fatal("lost a successful in-flight result")
		}
		synctest.Wait()
		if starts != 0 || len(transitions) != 2 || transitions[0].Stage != "outbound window" || transitions[0].RetryAt.IsZero() || !transitions[1].RetryAt.IsZero() {
			t.Fatal("earlier success reopened the gate or incorrect retry status", starts, transitions)
		}
		close(finishProbe)
		if <-owner != 20 || <-waiter != 30 || starts != 1 || len(transitions) != 3 || transitions[2].Stage != "" {
			t.Fatal("recovery lost/duplicated a result or left workers paused", starts, transitions)
		}
	})
}

func TestSweepOutageLongerThanQueryDeadlinePreservesCappedWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newSweepOutage(12*time.Hour, 24*time.Hour, nil)
		start := sweepTestStart
		var delays []time.Duration
		begin := time.Now()
		emits := 0
		err := runFilteredSweepDirectionWithGate(t.Context(), g, sweepTestApp, sweepSource, start, start.Add(sweepMinWindow), sweepExclusions{},
			func(c context.Context, q illumio.AsyncQueryRequest, _ func(string)) ([]illumio.TrafficFlow, error) {
				a, b := sweepQueryBoundsForTest(t, q)
				deadline, ok := c.Deadline()
				if a != start || b != start.Add(sweepMinWindow) || !ok || time.Until(deadline) != maxChunkQueryTime {
					t.Fatal("window bounds changed or the per-attempt deadline expired while disconnected")
				}
				delays = append(delays, time.Since(begin))
				if len(delays) <= maxChunkAttempts+1 {
					return []illumio.TrafficFlow{{NumConnections: 999}}, illumio.ErrPCEUnavailable
				}
				return []illumio.TrafficFlow{{NumConnections: 7}}, &illumio.TruncatedQueryError{Matches: 220000, Available: 1, Retained: true}
			}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
				emits++
				if w.RetainedRows != 1 || len(rows) != 1 || rows[0].NumConnections != 7 || w.Reason == "" {
					t.Fatalf("invalid coverage/retained rows: %+v %+v", w, rows)
				}
				return nil
			}, nil)
		if err != nil || emits != 1 || !slices.Equal(delays, []time.Duration{0, 12 * time.Hour, 36 * time.Hour, 60 * time.Hour, 84 * time.Hour}) {
			t.Fatal("outage consumed window retries or changed backoff", err, emits, delays)
		}
	})
}

func TestSweepOutageStopAndDenied(t *testing.T) {
	for _, denied := range []bool{false, true} {
		name := "stop"
		if denied {
			name = "denied"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				g := newSweepOutage(time.Hour, time.Hour, nil)
				done := make(chan error, 3)
				run := func(f func(context.Context) (int, error)) {
					go func() {
						_, err := duringSweepPCE(ctx, g, "request", time.Hour, f)
						done <- err
					}()
				}
				want, n := error(context.Canceled), 2
				respond := make(chan struct{})
				if denied {
					want, n = illumio.ErrTrafficAccessDenied, 3
					run(func(context.Context) (int, error) { <-respond; return 0, illumio.ErrTrafficAccessDenied })
					synctest.Wait()
				}
				calls := 0
				run(func(context.Context) (int, error) { calls++; return 0, illumio.ErrPCEUnavailable })
				synctest.Wait()
				run(func(context.Context) (int, error) { t.Error("queued worker reached PCE"); return 0, nil })
				synctest.Wait()
				before := time.Now()
				if denied {
					close(respond)
				} else {
					cancel()
				}
				for range n {
					if err := <-done; !errors.Is(err, want) {
						t.Fatal(err, want)
					}
				}
				if time.Since(before) != 0 || calls != 1 {
					t.Fatal("workers waited for the next reconnect retry after stop/denial", calls)
				}
			})
		})
	}
}

func TestSweepStopKeepsAlreadyValidatedDownload(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := newSweepOutage(time.Second, time.Minute, nil)
	start := sweepTestStart
	saved := 0
	err := runFilteredSweepDirectionWithGate(ctx, g, sweepTestApp, sweepDestination, start, start.Add(sweepMinWindow), sweepExclusions{},
		func(context.Context, illumio.AsyncQueryRequest, func(string)) ([]illumio.TrafficFlow, error) {
			cancel()
			return []illumio.TrafficFlow{{NumConnections: 15}}, nil
		}, func(w ExtractionWindow, rows []illumio.TrafficFlow) error {
			if w.Reason != "" || len(rows) != 1 || rows[0].NumConnections != 15 {
				t.Fatal("Stop discarded a download that had already finished", w, rows)
			}
			saved++
			return nil
		}, nil)
	if err != nil || saved != 1 {
		t.Fatal(err, saved)
	}
}
