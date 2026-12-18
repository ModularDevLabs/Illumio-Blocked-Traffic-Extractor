package main

import (
	"context"
	"log"
	"math"
	"sync"
	"time"
)

type sweepMetrics struct {
	RequestsLastMinute   int64   `json:"requests_last_minute"`
	TotalRequests        int64   `json:"total_requests"`
	RateLimitEvents      int64   `json:"rate_limit_events"`
	DownloadMiBPerSecond float64 `json:"download_mib_per_second"`
	AverageQuerySeconds  float64 `json:"average_query_seconds"`
	CompletedQueries     int64   `json:"completed_queries"`
	EffectiveConcurrency int     `json:"effective_concurrency"`
	ActiveQueries        int     `json:"active_queries"`
	CooldownSeconds      int64   `json:"cooldown_seconds"`
}

type sweepSecond struct {
	second, requests, bytes int64
}

// One controller per live sweep. Workers own applications, but the permit
// covers just one PCE job (including result transfer and cleanup). No permit
// is revoked while the job is running, even when the target decreases.
type sweepPerformance struct {
	mu                           sync.Mutex
	ceiling                      int
	metrics                      sweepMetrics
	started                      time.Time
	seconds                      [60]sweepSecond
	cooldown, nextCut, nextRaise time.Time
	turn, released               chan struct{}
}

func newSweepPerformance(limit int) *sweepPerformance {
	return &sweepPerformance{
		ceiling:  limit,
		metrics:  sweepMetrics{EffectiveConcurrency: limit},
		started:  time.Now(),
		turn:     make(chan struct{}, 1),
		released: make(chan struct{}, 1),
	}
}

// Keep memory fixed even on multi-day runs with millions of body reads.
func (p *sweepPerformance) currentSecond() *sweepSecond {
	sec := int64(time.Since(p.started) / time.Second)
	b := &p.seconds[sec%int64(len(p.seconds))]
	if b.second != sec {
		*b = sweepSecond{second: sec}
	}
	return b
}

func (p *sweepPerformance) RequestStarted() {
	p.mu.Lock()
	p.metrics.TotalRequests++
	p.currentSecond().requests++
	p.mu.Unlock()
}

func (p *sweepPerformance) Downloaded(n int) {
	p.mu.Lock()
	p.currentSecond().bytes += int64(n)
	p.mu.Unlock()
}

func (p *sweepPerformance) QueryCompleted(elapsed time.Duration) {
	p.mu.Lock()
	p.metrics.CompletedQueries++
	p.metrics.AverageQuerySeconds += (elapsed.Seconds() - p.metrics.AverageQuerySeconds) / float64(p.metrics.CompletedQueries)
	p.mu.Unlock()
}

func (p *sweepPerformance) snapshot() *sweepMetrics {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.metrics
	now := time.Now()
	sec := int64(now.Sub(p.started) / time.Second)
	var bytes int64
	for _, b := range p.seconds {
		if sec-b.second < 60 {
			s.RequestsLastMinute += b.requests
		}
		if sec-b.second < 10 {
			bytes += b.bytes
		}
	}
	s.DownloadMiBPerSecond = float64(bytes) / (10 * 1024 * 1024)
	s.CooldownSeconds = int64(math.Ceil(max(0, p.cooldown.Sub(now)).Seconds()))
	return &s
}

func (p *sweepPerformance) RateLimited(delay time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.metrics.RateLimitEvents++
	// Several in-flight jobs can receive 429 together. Count every response
	// but cut once per cooldown, even for a burst with Retry-After: 0.
	if !now.Before(p.nextCut) {
		p.metrics.EffectiveConcurrency = max(1, p.metrics.EffectiveConcurrency/2)
		log.Printf("[app sweep] PCE HTTP 429: new query target %d/%d; retry delay %s", p.metrics.EffectiveConcurrency, p.ceiling, delay)
	}
	if until := now.Add(delay); until.After(p.cooldown) {
		p.cooldown = until
	}
	p.nextCut = now.Add(max(time.Second, p.cooldown.Sub(now)))
	p.nextRaise = p.cooldown.Add(time.Minute)
}

func (p *sweepPerformance) AcquireQuery(ctx context.Context) error {
	// Queue workers behind a single waiter so a busy application cannot
	// repeatedly take the next slot ahead of another waiting direction.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.turn <- struct{}{}:
		defer func() { <-p.turn }()
	}
	for {
		p.mu.Lock()
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return err
		}
		delay := time.Until(p.cooldown)
		if delay <= 0 && p.metrics.ActiveQueries < p.metrics.EffectiveConcurrency {
			p.metrics.ActiveQueries++
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-p.released:
			}
		}
	}
}

func (p *sweepPerformance) ReleaseQuery(success bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.metrics.ActiveQueries--
	if now := time.Now(); success && p.metrics.EffectiveConcurrency < p.ceiling && !now.Before(p.nextRaise) {
		p.metrics.EffectiveConcurrency++
		p.nextRaise = now.Add(time.Minute)
		log.Printf("[app sweep] PCE queries recovering: target %d/%d", p.metrics.EffectiveConcurrency, p.ceiling)
	}
	select {
	case p.released <- struct{}{}:
	default:
	}
}
