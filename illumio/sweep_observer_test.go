package illumio

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The fake transport and callbacks in these tests run on one calling goroutine.
type sweepProbe struct {
	requests, bytes    int
	limited, elapsed   []time.Duration
	acquired, released []time.Time
	success            []bool
}

func (p *sweepProbe) RequestStarted()                { p.requests++ }
func (p *sweepProbe) RateLimited(d time.Duration)    { p.limited = append(p.limited, d) }
func (p *sweepProbe) Downloaded(n int)               { p.bytes += n }
func (p *sweepProbe) QueryCompleted(d time.Duration) { p.elapsed = append(p.elapsed, d) }
func (p *sweepProbe) AcquireQuery(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.acquired = append(p.acquired, time.Now())
	return nil
}
func (p *sweepProbe) ReleaseQuery(ok bool) {
	p.released = append(p.released, time.Now())
	p.success = append(p.success, ok)
}

func TestSweepObserverRetriesThrottledCollectionGETs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient("https://pce.example", "1", "", "")
		p := &sweepProbe{}
		c.SweepObserver = p
		start := time.Now()
		var calls []string
		c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			switch len(calls) {
			case 1:
				return testJobResponse(429, "", "19"), nil
			case 2:
				if r.Header.Get("Prefer") != "respond-async" || time.Since(start) != 19*time.Second {
					t.Fatal("lost Prefer or ignored Retry-After")
				}
				resp := testJobResponse(202, "", "")
				resp.Header.Set("Location", "/orgs/1/jobs/one")
				return resp, nil
			case 3:
				return testJobResponse(200, `{"status":"done","result":{"href":"/orgs/1/jobs/one/result"}}`, ""), nil
			case 4:
				return testJobResponse(429, "", "0"), nil
			case 5:
				if time.Since(start) != 20*time.Second {
					t.Fatal("expected one-second minimum retry delay")
				}
				return testJobResponse(200, `[{"key":"app","value":"Reporting"}]`, ""), nil
			default:
				return testJobResponse(204, "", ""), nil
			}
		})
		labels, err := c.GetLabels(WithPCEConnectivityReporting(t.Context()))
		const labelsPath = "GET /api/v2/orgs/1/labels"
		const jobPath = "/api/v2/orgs/1/jobs/one"
		want := []string{labelsPath, labelsPath, "GET " + jobPath, "GET " + jobPath + "/result", "GET " + jobPath + "/result", "DELETE " + jobPath}
		if err != nil || len(labels) != 1 || labels[0].Value != "Reporting" || !slices.Equal(calls, want) || len(p.limited) != 2 || len(p.acquired) != 0 || p.bytes != 0 {
			t.Fatalf("collection retry: labels=%v err=%v requests=%v observer=%+v", labels, err, calls, p)
		}
	})
}

func TestSweepObserverCollectionRetryBounds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sweep   bool
		timeout time.Duration
		want    int
	}{
		{"non-sweep unchanged", false, time.Minute, 1},
		{"bounded retries", true, time.Minute, 3},
		{"canceled while throttled", true, time.Millisecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewClient("https://pce.example", "1", "", "")
				if tc.sweep {
					c.SweepObserver = &sweepProbe{}
				}
				n := 0
				c.HTTP.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
					n++
					return testJobResponse(429, "", "0"), nil
				})
				ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
				defer cancel()
				_, err := c.GetLabels(ctx)
				if err == nil || n != tc.want || (ctx.Err() != nil && !errors.Is(err, ctx.Err())) {
					t.Fatalf("requests=%d err=%v", n, err)
				}
			})
		})
	}
}

type queuedSweepProbe struct{ sweepProbe }

func (p *queuedSweepProbe) AcquireQuery(ctx context.Context) error {
	if err := waitForTraffic(ctx, 3*time.Minute); err != nil {
		return err
	}
	return p.sweepProbe.AcquireQuery(ctx)
}

func TestSweepObserverTimeoutStartsAfterAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient("https://pce.example", "1", "fixture", "test")
		p := &queuedSweepProbe{}
		c.SweepObserver = p
		c.SweepQueryTimeout = 20 * time.Second
		deleted := false
		c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.Method {
			case "POST":
				if d, ok := r.Context().Deadline(); !ok || time.Until(d) != c.SweepQueryTimeout {
					t.Fatalf("incorrect deadline after admission: %v", d)
				}
				if len(p.acquired) == 1 {
					return testJobResponse(429, "", "13"), nil
				}
				return testJobResponse(201, `{"href":"/orgs/1/traffic_flows/async_queries/test"}`, ""), nil
			case "DELETE":
				deleted = true
				return testJobResponse(204, "", ""), nil
			default:
				return testJobResponse(200, `{"status":"working"}`, ""), nil
			}
		})
		q := AsyncQueryRequest{StartDate: "2026-01-01"}
		ctx := WithPCEConnectivityReporting(t.Context())
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := c.FetchDayOfTraffic(short, q, nil); !errors.Is(err, context.DeadlineExceeded) || p.requests != 0 || len(p.released) != 0 {
			t.Fatalf("expected cancellation while queued, got %v %+v", err, p)
		}
		_, err := c.FetchDayOfTraffic(ctx, q, nil)
		if !errors.Is(err, context.DeadlineExceeded) || !deleted || !slices.Equal(p.success, []bool{false, false}) || len(p.acquired) != 2 || p.released[1].Sub(p.acquired[1]) != c.SweepQueryTimeout {
			t.Fatalf("expected timeout and cleanup after second admission, got %v %+v", err, p)
		}
	})
}

func TestSweepObserverAcrossRetriesAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewClient("https://pce.example", "1", "fixture", "test")
		p := &sweepProbe{}
		c.SweepObserver = p
		start := time.Now()
		c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch p.requests {
			case 1: // TestConnection and its redirect are both requests, not jobs.
				resp := testJobResponse(302, "", "")
				resp.Header.Set("Location", "/labels")
				return resp, nil
			case 2:
				return testJobResponse(200, "[]", ""), nil
			case 3:
				if r.Method != "POST" || len(p.acquired) != 1 {
					t.Fatal("first job attempted without admission")
				}
				return testJobResponse(429, "", "43"), nil
			case 4:
				if r.Method != "POST" || len(p.acquired) != 2 || len(p.released) != 1 {
					t.Fatal("retry did not release and reacquire")
				}
				time.Sleep(4 * time.Second)
				return testJobResponse(201, `{"href":"/orgs/1/traffic_flows/async_queries/test"}`, ""), nil
			case 5:
				return testJobResponse(429, "", "6"), nil
			case 6:
				time.Sleep(2 * time.Second)
				return testJobResponse(200, `{"status":"completed"}`, ""), nil
			case 7:
				time.Sleep(7 * time.Second)
				return testJobResponse(200, "[", ""), nil
			case 8:
				if p.bytes != 1 || !strings.HasSuffix(r.URL.Path, "/test/download") {
					t.Fatal("partial bytes not counted before retrying same download")
				}
				return testJobResponse(200, "[]", ""), nil
			case 9:
				if r.Method != "DELETE" || len(p.released) != 1 {
					t.Fatal("job slot released before cleanup")
				}
				return testJobResponse(429, "", "invalid"), nil
			case 10:
				if r.Method != "DELETE" {
					t.Fatal("non-cleanup request bypassed cooldown")
				}
				return testJobResponse(204, "", ""), nil
			default:
				t.Fatalf("unexpected request %d: %s %s", p.requests, r.Method, r.URL.Path)
				return nil, nil
			}
		})
		ctx := WithPCEConnectivityReporting(t.Context())
		if err := c.TestConnection(ctx); err != nil {
			t.Fatal(err)
		}
		q := AsyncQueryRequest{StartDate: "2026-01-01"}
		if _, err := c.FetchDayOfTraffic(ctx, q, nil); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.success, []bool{false, true}) || len(p.acquired) != 2 || !p.released[0].Equal(start) || p.acquired[1].Sub(start) != 43*time.Second {
			t.Fatalf("unexpected admissions or release timing: %+v", p)
		}
		if !slices.Equal(p.elapsed, []time.Duration{12 * time.Second}) || p.bytes != 3 || !slices.Equal(p.limited, []time.Duration{43 * time.Second, 6 * time.Second, time.Minute}) {
			t.Fatalf("incorrect observer stats: %+v", p)
		}
		now := time.Now()
		c.deleteAsyncResource("jobs/other")
		if p.requests != 10 || !now.Equal(time.Now()) || time.Until(c.CooldownUntil) != time.Minute {
			t.Fatalf("failed to honor cleanup cooldown: %+v", p)
		}
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := c.FetchDayOfTraffic(short, q, nil); !errors.Is(err, context.DeadlineExceeded) || len(p.acquired) != 2 || p.requests != 10 {
			t.Fatalf("expected cancellation before admission: %v %+v", err, p)
		}
	})
}

func TestSweepObserverReleaseOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		postStatus           int
		keep                 bool
		result               string
		wantErr              error
		wantSuccess          bool
		wantCount, completed int
	}{
		{"access denied", 403, false, "", ErrTrafficAccessDenied, false, 1, 0},
		{"unavailable", 503, false, "", ErrPCEUnavailable, false, 1, 0},
		{"split capped job", 201, false, "", ErrQueryResultTruncated, true, 3, 1},
		{"no rows despite cap", 201, true, "[]", nil, false, 4, 1},
		{"retained capped job", 201, true, `[{"src":{"ip":"192.0.2.2"},"num_connections":7,"timestamp_range":{"first_detected":"2026-01-01T00:00:00Z"}}]`, ErrQueryResultTruncated, true, 4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient("https://pce.example", "1", "fixture", "test")
			p := &sweepProbe{}
			c.SweepObserver = p
			c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == "POST":
					return testJobResponse(tc.postStatus, `{"href":"/orgs/1/traffic_flows/async_queries/test"}`, ""), nil
				case r.Method == "DELETE":
					return testJobResponse(204, "", ""), nil
				case strings.HasSuffix(r.URL.Path, "/download"):
					return testJobResponse(200, tc.result, ""), nil
				default:
					return testJobResponse(200, `{"status":"completed","matches_count":220000,"flows_count":1}`, ""), nil
				}
			})
			q := AsyncQueryRequest{StartDate: "2026-01-01", KeepTruncated: func(int, int) bool { return tc.keep }}
			_, err := c.FetchDayOfTraffic(WithPCEConnectivityReporting(t.Context()), q, nil)
			if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || len(p.acquired) != 1 || !slices.Equal(p.success, []bool{tc.wantSuccess}) || p.requests != tc.wantCount || len(p.elapsed) != tc.completed {
				t.Fatalf("unexpected release or job outcome: %v %+v", err, p)
			}
		})
	}
}
