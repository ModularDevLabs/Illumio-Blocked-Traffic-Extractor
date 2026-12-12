package illumio

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
)

func TestReportPCEConnectivityAtTrafficStages(t *testing.T) {
	const href = "/orgs/1/traffic_flows/async_queries/sweep-test"
	const row = `{"src":{"ip":"192.0.2.7"},"num_connections":3,"timestamp_range":{"first_detected":"2026-01-01T00:00:00Z"}}`
	broken := func(code int, prefix, location string) *http.Response {
		resp := testJobResponse(code, "", "")
		if location != "" {
			resp.Header.Set("Location", location)
		}
		resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(prefix), iotest.ErrReader(io.ErrUnexpectedEOF)))
		return resp
	}
	for _, tc := range []struct {
		name, stage string
		respond     func() (*http.Response, error)
		outage      bool
		wantErr     error
		wantSuccess bool
	}{
		{"dns-create", "create", func() (*http.Response, error) { return nil, &net.DNSError{Err: "network unavailable"} }, true, nil, false},
		{"reset-create-body", "create", func() (*http.Response, error) { return broken(201, `{"href":`, ""), nil }, true, nil, false},
		{"accepted-location-survives-reset", "create", func() (*http.Response, error) { return broken(201, "{", href), nil }, false, nil, true},
		{"clean-unusable-ack", "create", func() (*http.Response, error) { return testJobResponse(201, "{}", ""), nil }, false, ErrUnusableQueryResponse, false},
		{"gateway-poll", "poll", func() (*http.Response, error) { return testJobResponse(502, "bad gateway", ""), nil }, true, nil, false},
		{"clean-malformed-status", "poll", func() (*http.Response, error) { return testJobResponse(200, "{", ""), nil }, false, nil, false},
		{"denied-poll", "poll", func() (*http.Response, error) { return testJobResponse(403, "", ""), nil }, false, ErrTrafficAccessDenied, false},
		{"denied-with-broken-body", "create", func() (*http.Response, error) { return broken(401, "", ""), nil }, false, ErrTrafficAccessDenied, false},
		{"service-unavailable-download", "download", func() (*http.Response, error) { return testJobResponse(503, "", ""), nil }, true, nil, false},
		{"midstream-after-one-row", "download", func() (*http.Response, error) { return broken(200, "["+row+",", ""), nil }, true, nil, false},
		{"intact-invalid-json", "download", func() (*http.Response, error) { return testJobResponse(200, "[{broken}]", ""), nil }, false, nil, false},
		{"intact-incomplete-json", "download", func() (*http.Response, error) { return testJobResponse(200, "["+row, ""), nil }, false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewClient("https://pce.example", "1", "", "")
				hits := 0
				c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					var stage string
					switch {
					case r.Method == http.MethodDelete:
						return testJobResponse(204, "", ""), nil
					case r.Method == http.MethodPost:
						stage = "create"
					case strings.HasSuffix(r.URL.Path, "/download"):
						stage = "download"
					default:
						stage = "poll"
					}
					if stage == tc.stage {
						hits++
						return tc.respond()
					}
					switch stage {
					case "create":
						return testJobResponse(201, `{"href":"`+href+`"}`, ""), nil
					case "poll":
						return testJobResponse(200, `{"status":"completed"}`, ""), nil
					default:
						return testJobResponse(200, "[]", ""), nil
					}
				})
				rows, err := c.FetchDayOfTraffic(WithPCEConnectivityReporting(t.Context()), AsyncQueryRequest{StartDate: "2026-01-01"}, nil)
				if (err == nil) != tc.wantSuccess || IsPCEUnavailable(err) != tc.outage ||
					tc.wantErr != nil && !errors.Is(err, tc.wantErr) || len(rows) != 0 ||
					(tc.outage || tc.wantSuccess) && hits != 1 {
					t.Fatalf("rows=%d err=%v classified=%v hits=%d", len(rows), err, IsPCEUnavailable(err), hits)
				}
			})
		})
	}
}

func TestConnectivityClassificationBoundaries(t *testing.T) {
	ctx := WithPCEConnectivityReporting(t.Context())
	for _, code := range []int{401, 403, 404, 409, 422, 429, 500, 501} {
		if err := gatewayUnavailable(ctx, code); err != nil {
			t.Fatalf("unexpected outage on %d: %v", code, err)
		}
	}
	for _, code := range []int{408, 502, 503, 504} {
		if !IsPCEUnavailable(gatewayUnavailable(ctx, code)) || gatewayUnavailable(t.Context(), code) != nil {
			t.Fatalf("gateway %d must be opt-in", code)
		}
	}
	complete, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if IsPCEUnavailable(transportFailure(complete, context.DeadlineExceeded, false)) ||
		IsPCEUnavailable(transportFailure(ctx, gzip.ErrChecksum, true)) ||
		IsPCEUnavailable(transportFailure(ctx, x509.UnknownAuthorityError{}, false)) ||
		IsPCEUnavailable(transportFailure(ctx, errors.New("cross-origin redirect rejected"), false)) {
		t.Fatal("classified a query limit, malformed entity, or authentication/redirect error as a PCE outage")
	}
	if !IsPCEUnavailable(transportFailure(ctx, context.DeadlineExceeded, false)) {
		t.Fatal("HTTP timeout on a still-live window should reach the gate")
	}
}

func TestCollectionGatewayOutageWhilePolling(t *testing.T) {
	c := NewClient("https://pce.example", "1", "", "")
	c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/labels") {
			resp := testJobResponse(202, "", "")
			resp.Header.Set("Location", "/orgs/1/jobs/1")
			return resp, nil
		}
		return testJobResponse(504, "", ""), nil
	})
	if _, err := c.GetLabels(WithPCEConnectivityReporting(t.Context())); !IsPCEUnavailable(err) {
		t.Fatalf("poll outage lost during discovery: %v", err)
	}
}

type mockPCERead func([]byte) (int, error)

func (f mockPCERead) Read(b []byte) (int, error) { return f(b) }

func TestSweepPCEIOWatchStallVsProgress(t *testing.T) {
	for _, mode := range []string{"no-headers", "no-body-progress", "streaming", "slow-consumer", "cooldown", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const idle = time.Second
				// A normal traffic download may take hours; only a single wait
				// without any incoming bytes is considered a loss of connectivity.
				ctx, cancel := context.WithCancel(context.WithValue(t.Context(), connectivityKey{}, idle))
				defer cancel()
				c := NewClient("https://private-pce.example", "1", "", "")
				want := ` [ ] `
				left := want
				c.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if mode == "no-headers" {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					resp := testJobResponse(200, "", "")
					resp.Body = io.NopCloser(mockPCERead(func(buf []byte) (int, error) {
						switch mode {
						case "no-body-progress", "cancel":
							<-r.Context().Done()
							return 0, r.Context().Err()
						case "streaming":
							time.Sleep(idle * 2 / 3)
						}
						if left == "" {
							return 0, io.EOF
						}
						buf[0] = left[0]
						left = left[1:]
						return 1, nil
					}))
					return resp, nil
				})
				if mode == "cooldown" {
					c.CooldownUntil = time.Now().Add(3 * idle)
				}
				if mode == "cancel" {
					time.AfterFunc(idle/2, cancel)
				}
				start := time.Now()
				resp, err := c.openResponseWithClient(ctx, c.HTTP, true, "GET", "labels", nil, nil)
				if err == nil {
					if mode == "slow-consumer" {
						time.Sleep(3 * idle) // not waiting for network IO
					}
					body, readErr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					err = readErr
					if err == nil && string(body) != want {
						t.Fatalf("body %q", body)
					}
				}
				switch mode {
				case "no-headers", "no-body-progress":
					if !IsPCEUnavailable(err) || strings.Contains(err.Error(), "private-pce") ||
						time.Since(start) < idle || time.Since(start) > 2*idle {
						t.Fatalf("stall err=%v after %v", err, time.Since(start))
					}
				case "cancel":
					if !errors.Is(err, context.Canceled) || IsPCEUnavailable(err) {
						t.Fatalf("cancellation misclassified: %v", err)
					}
				default:
					if err != nil || time.Since(start) < 2*idle {
						t.Fatalf("healthy transfer err=%v after %v", err, time.Since(start))
					}
				}
			})
		})
	}
}

func TestStreamingSocketStallDiscardsIncompleteRows(t *testing.T) {
	served := make(chan struct{})
	pce := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(served)
		io.WriteString(w, `[{"src":{"ip":"192.0.2.1"},"num_connections":2,"timestamp_range":{"first_detected":"2026-01-01T00:00:00Z"}},`)
		w.(http.Flusher).Flush()
		<-r.Context().Done() // no EOF, no reset, no next byte
	}))
	defer pce.Close()
	c := NewClient(pce.URL, "1", "", "")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	rows, _, err := c.downloadTrafficFlows(context.WithValue(ctx, connectivityKey{}, 300*time.Millisecond), "traffic_flows/async_queries/1/download", false, nil)
	select {
	case <-served:
	default:
		t.Fatal("download never reached test server")
	}
	if len(rows) != 0 || !IsPCEUnavailable(err) || ctx.Err() != nil {
		t.Fatalf("stalled socket returned %d rows, %v (query deadline: %v)", len(rows), err, ctx.Err())
	}
}
