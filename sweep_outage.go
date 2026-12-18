package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"illumio-traffic-tool-v2/illumio"
)

// Per live sweep, not per worker or HTTP client. The first interrupted worker
// holds its exact operation and becomes the only recovery probe. Work already
// admitted before the outage can finish; its success cannot reopen the gate.
type sweepOutage struct {
	mu                 sync.Mutex
	initial, max       time.Duration
	notify             func(sweepOutageStatus)
	wait               chan struct{} // open during an outage; closed when work can proceed
	state              sweepOutageStatus
	fatal              error // non-recoverable authentication/authorization failure
	clientTimesQueries bool  // start the query deadline after adaptive slot admission
}

type sweepOutageStatus struct {
	Stage          string
	Since, RetryAt time.Time // RetryAt is zero when a recovery request is in flight
}

func newSweepOutage(initial, max time.Duration, notify func(sweepOutageStatus)) *sweepOutage {
	return &sweepOutage{initial: initial, max: max, notify: notify}
}

func (g *sweepOutage) admit(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		g.mu.Lock()
		w, fatal := g.wait, g.fatal
		g.mu.Unlock()
		if fatal != nil || w == nil {
			return fatal
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w:
		}
	}
}

func (g *sweepOutage) update() {
	// Called with g.mu held to keep transitions ordered. The observer only
	// updates the manager's snapshot; it must not call back into the gate.
	if g.notify != nil {
		g.notify(g.state)
	}
}

func (g *sweepOutage) begin(stage string) <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.wait != nil || g.fatal != nil {
		return nil
	}
	g.wait = make(chan struct{})
	g.state = sweepOutageStatus{Stage: stage, Since: time.Now().UTC()}
	return g.wait
}

func (g *sweepOutage) setRetry(t time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.wait != nil && g.fatal == nil {
		g.state.RetryAt = t
		g.update()
	}
}

func (g *sweepOutage) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.endLocked()
}

func (g *sweepOutage) endLocked() {
	if g.wait != nil {
		close(g.wait)
		g.wait = nil
		g.state = sweepOutageStatus{}
		g.update()
	}
}

func (g *sweepOutage) deny(err error) {
	g.mu.Lock()
	g.fatal = err
	g.endLocked()
	g.mu.Unlock()
	// runSweepPlan cancels the other workers when the caller returns. The
	// latch also prevents a queued worker from making a new request meanwhile.
}

func duringSweepPCE[T any](ctx context.Context, g *sweepOutage, stage string, timeout time.Duration, call func(context.Context) (T, error)) (T, error) {
	var zero T
	request := func() (T, error) {
		work := ctx
		if timeout > 0 {
			var cancel context.CancelFunc
			work, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if g != nil {
			work = illumio.WithPCEConnectivityReporting(work)
		}
		return call(work)
	}
	if g == nil {
		return request()
	}
	var owned <-chan struct{}
	delay := g.initial
	for {
		if owned == nil {
			if err := g.admit(ctx); err != nil {
				return zero, err
			}
		} else {
			// A timer, Stop, and a denial from another in-flight request can
			// all arrive together. Check again immediately before probing.
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-owned:
				return zero, g.admit(ctx)
			default:
			}
		}
		result, err := request()
		if !illumio.IsPCEUnavailable(err) {
			if errors.Is(err, illumio.ErrTrafficAccessDenied) {
				g.deny(err)
			}
			// As in RC9, honor an already validated download even if Stop was
			// clicked at completion. A capped floor window can carry rows and
			// its cap error; pass both to the existing coverage/commit logic.
			return result, err
		}
		if stop := ctx.Err(); stop != nil {
			return zero, stop
		}
		// Never hand the sink rows from an interrupted attempt. Backoff and
		// all subsequent attempts live outside the individual query timeout.
		if owned == nil {
			owned = g.begin(stage)
			if owned == nil {
				continue // another worker owns backoff/probes
			}
			defer g.end()
		}
		g.setRetry(time.Now().UTC().Add(delay))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-owned: // another in-flight request received an access denial
			timer.Stop()
			return zero, g.admit(ctx)
		case <-timer.C:
		}
		g.setRetry(time.Time{})
		delay = min(delay*2, g.max)
	}
}

func (g *sweepOutage) fetch(ctx context.Context, stage string, q illumio.AsyncQueryRequest, fetch trafficChunkFetcher, logFn func(string)) ([]illumio.TrafficFlow, error) {
	timeout := maxChunkQueryTime
	if g != nil && g.clientTimesQueries {
		timeout = 0
	}
	return duringSweepPCE(ctx, g, stage+" ("+q.StartDate+" to "+q.EndDate+")", timeout, func(work context.Context) ([]illumio.TrafficFlow, error) {
		return fetch(work, q, logFn)
	})
}
