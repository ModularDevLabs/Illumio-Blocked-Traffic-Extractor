package illumio

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// ErrPCEUnavailable marks a transport interruption, or a gateway reporting a
// transient upstream outage. Only explicit opt-in callers get this classification.
var ErrPCEUnavailable = errors.New("PCE connection unavailable")

type connectivityKey struct{}

const pceReadIdleTimeout = 90 * time.Second

// WithPCEConnectivityReporting lets a sweep coordinate retries across its
// workers instead of running an independent in-client retry for every worker.
func WithPCEConnectivityReporting(ctx context.Context) context.Context {
	return context.WithValue(ctx, connectivityKey{}, pceReadIdleTimeout)
}

func IsPCEUnavailable(err error) bool { return errors.Is(err, ErrPCEUnavailable) }

func pceIdleTimeout(ctx context.Context) time.Duration {
	d, _ := ctx.Value(connectivityKey{}).(time.Duration)
	return d
}
func reportConnectivity(ctx context.Context) bool { return pceIdleTimeout(ctx) > 0 }

func gatewayUnavailable(ctx context.Context, code int) error {
	if reportConnectivity(ctx) && ctx.Err() == nil {
		switch code {
		case http.StatusRequestTimeout, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return fmt.Errorf("%w (HTTP %d)", ErrPCEUnavailable, code)
		}
	}
	return nil
}

// Classify errors at the I/O boundary. An exhausted query deadline while
// polling a healthy but slow job, a rejected redirect/certificate, a cleanly
// delivered malformed JSON document, and HTTP 429 are NOT a loss of connection.
func transportFailure(ctx context.Context, err error, readingBody bool) error {
	if err == nil || IsPCEUnavailable(err) || !reportConnectivity(ctx) {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var reqErr *url.Error
	if errors.As(err, &reqErr) {
		// Never put the entire request URL into reconnect status or console logs.
		err = reqErr.Err
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	var tlsCert *tls.CertificateVerificationError
	var auth x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &tlsCert) || errors.As(err, &auth) || errors.As(err, &host) || errors.As(err, &invalid) {
		return errors.New("PCE TLS certificate verification failed; check the configured hostname and certificate trust")
	}
	var corrupt flate.CorruptInputError
	if errors.Is(err, gzip.ErrChecksum) || errors.Is(err, gzip.ErrHeader) || errors.As(err, &corrupt) {
		return err
	}
	var op *net.OpError
	var dns *net.DNSError
	var timeout net.Error
	if readingBody || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.As(err, &op) || errors.As(err, &dns) || (errors.As(err, &timeout) && timeout.Timeout()) {
		// net/http errors can include a PCE URL and proxy configuration.
		// The sweep coordinator only needs the category.
		return fmt.Errorf("%w: network request or response stream interrupted", ErrPCEUnavailable)
	}
	return err
}

var errReadIdle = errors.New("no PCE response progress during network read")

// The streaming download deliberately has no total HTTP timeout. Detect a
// black-holed VPN mid-transfer (which may send neither EOF nor an RST) without
// imposing a time limit on a large, progressing stream. The sole timer checks
// only time spent in RoundTrip or one outstanding Read. JSON processing,
// cooldowns, and the sleep between healthy async-job polls do not count.
type pceIOWatch struct {
	mu      sync.Mutex
	timeout time.Duration
	waiting time.Time
	stopped bool
	timer   *time.Timer
	ctx     context.Context
	cancel  context.CancelCauseFunc
}

func startPCEWatch(parent context.Context, timeout time.Duration) *pceIOWatch {
	ctx, cancel := context.WithCancelCause(parent)
	w := &pceIOWatch{ctx: ctx, cancel: cancel, timeout: timeout, waiting: time.Now()}
	w.mu.Lock()
	w.timer = time.AfterFunc(timeout, w.tick)
	w.mu.Unlock()
	return w
}
func (w *pceIOWatch) tick() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	next := w.timeout
	if !w.waiting.IsZero() {
		next -= time.Since(w.waiting)
		if next <= 0 {
			w.cancel(errReadIdle)
			return
		}
	}
	w.timer.Reset(next)
}
func (w *pceIOWatch) mark(t time.Time) {
	w.mu.Lock()
	w.waiting = t
	w.mu.Unlock()
}
func (w *pceIOWatch) close() {
	w.mu.Lock()
	w.stopped = true
	w.timer.Stop()
	w.cancel(context.Canceled)
	w.mu.Unlock()
}
func (w *pceIOWatch) endWait(err error) error {
	w.mark(time.Time{})
	if errors.Is(context.Cause(w.ctx), errReadIdle) {
		return fmt.Errorf("%w: PCE sent no response bytes for %s", ErrPCEUnavailable, w.timeout)
	}
	return err
}

type pceWatchedBody struct {
	io.ReadCloser
	w *pceIOWatch
}

func (b *pceWatchedBody) Read(buf []byte) (int, error) {
	b.w.mark(time.Now())
	n, err := b.ReadCloser.Read(buf)
	return n, b.w.endWait(err)
}
func (b *pceWatchedBody) Close() error {
	defer b.w.close()
	return b.ReadCloser.Close()
}
