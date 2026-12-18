package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestSweepPerformanceRollingAndFinalSnapshots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newSweepPerformance(3)
		m := appSweepManager{performance: p}
		p.RequestStarted()
		p.Downloaded(20 << 20)
		p.QueryCompleted(2 * time.Second)
		time.Sleep(9 * time.Second)
		p.RequestStarted()
		p.Downloaded(5 << 20)
		p.QueryCompleted(4 * time.Second)
		if s := m.snapshot("", 0).Performance; s.RequestsLastMinute != 2 || s.DownloadMiBPerSecond != 2.5 || s.AverageQuerySeconds != 3 || s.CompletedQueries != 2 {
			t.Fatal(s)
		}
		time.Sleep(time.Second)
		if s := p.snapshot(); s.RequestsLastMinute != 2 || s.DownloadMiBPerSecond != 0.5 {
			t.Fatal(s)
		}
		time.Sleep(50 * time.Second)
		if s := p.snapshot(); s.RequestsLastMinute != 1 || s.DownloadMiBPerSecond != 0 {
			t.Fatal(s)
		}
		p.RequestStarted() // wraps to the same bucket as the first request
		m.status.Performance = p.snapshot()
		m.performance = nil
		time.Sleep(24 * time.Hour)
		if s := m.snapshot("", 0).Performance; s.RequestsLastMinute != 2 || s.TotalRequests != 3 || p.snapshot().RequestsLastMinute != 0 {
			t.Fatal(s)
		}
		m.performance = newSweepPerformance(10)
		if s := m.snapshot("", 0).Performance; *s != (sweepMetrics{EffectiveConcurrency: 10}) {
			t.Fatal(s)
		}
	})
}

func TestSweepThrottleDrainsThenRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newSweepPerformance(10)
		take := func() {
			t.Helper()
			if err := p.AcquireQuery(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for range 10 {
			take()
		}
		p.RateLimited(5 * time.Second)
		p.RateLimited(9 * time.Second)
		p.RateLimited(0)
		if s := p.snapshot(); s.ActiveQueries != 10 || s.EffectiveConcurrency != 5 || s.RateLimitEvents != 3 || s.CooldownSeconds != 9 {
			t.Fatal(s)
		}
		p.ReleaseQuery(false)
		next := make(chan error, 1)
		go func() { next <- p.AcquireQuery(t.Context()) }()
		time.Sleep(9 * time.Second)
		for range 4 {
			p.ReleaseQuery(true)
		}
		synctest.Wait()
		if len(next) != 0 || p.snapshot().ActiveQueries != 5 {
			t.Fatal("admitted new query before draining", p.snapshot())
		}
		p.ReleaseQuery(true)
		if err := <-next; err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		p.ReleaseQuery(true)
		time.Sleep(time.Second)
		p.ReleaseQuery(false)
		if p.snapshot().EffectiveConcurrency != 5 {
			t.Fatal("recovered too early or after failure")
		}
		p.ReleaseQuery(true)
		p.ReleaseQuery(true)
		if p.snapshot().EffectiveConcurrency != 6 {
			t.Fatal("expected one increase per minute")
		}
		for want := 7; want <= 11; want++ {
			time.Sleep(time.Minute)
			p.ReleaseQuery(true)
			if p.snapshot().EffectiveConcurrency != min(want, 10) {
				t.Fatal(p.snapshot())
			}
			take()
		}
		p.ReleaseQuery(true)
	})
}

func TestSweepThrottleFloorAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newSweepPerformance(10)
		for _, want := range []int{5, 2, 1, 1} {
			p.RateLimited(time.Second)
			if p.snapshot().EffectiveConcurrency != want {
				t.Fatal(p.snapshot())
			}
			time.Sleep(time.Second)
		}
		p.RateLimited(time.Hour)
		start := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 2)
		for range 2 {
			go func() { result <- p.AcquireQuery(ctx) }()
		}
		synctest.Wait()
		cancel()
		for range 2 {
			if !errors.Is(<-result, context.Canceled) {
				t.Fatal("Stop did not cancel queued queries")
			}
		}
		if time.Since(start) != 0 || p.snapshot().ActiveQueries != 0 {
			t.Fatal("Stop waited on cooldown or leaked a slot")
		}
		if err := p.AcquireQuery(t.Context()); err != nil || time.Since(start) != time.Hour {
			t.Fatal("did not honor cooldown", err)
		}
		p.ReleaseQuery(true)
	})
}
