package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"time"
)

const (
	// sendfileChunkSize bounds each ReadFrom chunk so write inactivity deadlines
	// refresh during multi-GB downloads while keeping zero-copy sendfile active.
	sendfileChunkSize = 4 << 20
)

type requestIDKey struct{}
type logMetaKey struct{}

type logMeta struct {
	userID      string
	authMethod  string
	rateLimiter string
}

// Rate limiter names used as the limiter label of davd_rate_limited_total.
const (
	LimiterIP             = "ip"
	LimiterPrincipal      = "principal"
	LimiterAuthFailureIP  = "auth_failure_ip"
	LimiterAuthFailureKey = "auth_failure_key"
	LimiterOAuthRegister  = "oauth_register"
	LimiterConcurrency    = "concurrency"
)

// Limiters lists every rate limiter name.
var Limiters = []string{LimiterIP, LimiterPrincipal, LimiterAuthFailureIP, LimiterAuthFailureKey, LimiterOAuthRegister, LimiterConcurrency}

// Access log abort reasons (docs/OBSERVABILITY.md §2.3).
const (
	abortClientDisconnect  = "client_disconnect"
	abortInactivityTimeout = "inactivity_timeout"
)

// RequestIDFromContext returns the generated request ID for the current request.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// SetLogPrincipal records the authenticated user ID and auth method for access logging.
func SetLogPrincipal(ctx context.Context, userID, authMethod string) {
	if meta, ok := ctx.Value(logMetaKey{}).(*logMeta); ok && meta != nil {
		meta.userID = userID
		meta.authMethod = authMethod
	}
}

// SetRateLimited records which limiter rejected the request with 429, so AccessLog can
// count it in davd_rate_limited_total.
func SetRateLimited(ctx context.Context, limiter string) {
	if meta, ok := ctx.Value(logMetaKey{}).(*logMeta); ok && meta != nil {
		meta.rateLimiter = limiter
	}
}

// RateLimitHandler returns a 429 handler that tags the request with limiter before replying.
func RateLimitHandler(limiter string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		SetRateLimited(r.Context(), limiter)
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
	}
}

// RequestID generates a random request ID for every request and emits X-Request-Id.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		id := hex.EncodeToString(b[:])
		w.Header().Set("X-Request-Id", id)
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Recoverer catches panics, logs them via slog without leaking details to the client,
// and re-panics http.ErrAbortHandler per net/http conventions.
func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	logger = WithRequestContext(logger)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(rec)
					}
					logger.ErrorContext(r.Context(), "panic recovered",
						"dav_method", r.Method,
						"path", r.URL.Path,
						"panic", rec,
						"stack", string(debug.Stack()),
					)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// AccessLog logs one structured record per request without secrets or query strings,
// optionally records Prometheus request/byte/in-flight/rate-limit metrics, enforces a
// per-request body inactivity deadline via http.ResponseController, and preserves
// io.ReaderFrom (sendfile) and http.Flusher. Successful health probes are not logged;
// the record's level follows docs/OBSERVABILITY.md §2.3.
func AccessLog(logger *slog.Logger, bodyInactivity time.Duration, metrics ...*Metrics) func(http.Handler) http.Handler {
	logger = WithRequestContext(logger)
	refreshInterval := min(time.Second, bodyInactivity/4)
	var m *Metrics
	if len(metrics) > 0 {
		m = metrics[0]
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rc := http.NewResponseController(w)
			route := RouteClass(r.URL.Path)
			if m != nil {
				done := m.trackInFlight(route)
				defer done()
			}

			meta := &logMeta{}
			ctx := context.WithValue(r.Context(), logMetaKey{}, meta)
			r = r.WithContext(ctx)

			var bodyReader *inactivityBodyReader
			if r.Body != nil {
				bodyReader = &inactivityBodyReader{
					ReadCloser:      r.Body,
					rc:              rc,
					inactivity:      bodyInactivity,
					refreshInterval: refreshInterval,
				}
				r.Body = bodyReader
			}

			rw := &responseWriter{
				ResponseWriter:  w,
				rc:              rc,
				inactivity:      bodyInactivity,
				refreshInterval: refreshInterval,
			}

			defer func() {
				// Clear per-request deadlines so keep-alive connections do not inherit them.
				if bodyInactivity > 0 {
					_ = rc.SetReadDeadline(time.Time{})
					_ = rc.SetWriteDeadline(time.Time{})
				}

				status := rw.status
				if status == 0 {
					status = http.StatusOK
				}
				var (
					bytesIn int64
					readErr error
				)
				if bodyReader != nil {
					bytesIn = bodyReader.bytesRead
					readErr = bodyReader.err
				}
				dur := time.Since(start)
				if m != nil {
					m.RecordRequest(route, r.Method, status, bytesIn, rw.bytesWritten, dur)
					if meta.rateLimiter != "" {
						m.RecordRateLimited(meta.rateLimiter)
					}
				}
				if route == RouteProbe && status == http.StatusOK {
					return
				}

				attrs := []slog.Attr{
					slog.String("user_id", meta.userID),
					slog.String("auth_method", meta.authMethod),
					slog.String("dav_method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Int("status", status),
					slog.Int64("bytes_in", bytesIn),
					slog.Int64("bytes_out", rw.bytesWritten),
					slog.Int64("duration_ms", dur.Milliseconds()),
				}
				if reason := abortReason(r.Context(), readErr, rw.writeErr); reason != "" {
					attrs = append(attrs, slog.String("abort_reason", reason))
				}
				logger.LogAttrs(r.Context(), accessLogLevel(route, status), "http request", attrs...)
			}()

			next.ServeHTTP(rw, r)
		})
	}
}

func accessLogLevel(route string, status int) slog.Level {
	switch {
	case route == RouteProbe:
		return slog.LevelWarn
	case status == 507:
		return slog.LevelWarn
	case status >= 500:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// abortReason classifies an incomplete transfer, or returns "" when the request completed.
func abortReason(ctx context.Context, readErr, writeErr error) string {
	for _, err := range []error{writeErr, readErr} {
		if err == nil {
			continue
		}
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			continue
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return abortInactivityTimeout
		}
		return abortClientDisconnect
	}
	if ctx.Err() != nil {
		return abortClientDisconnect
	}
	return ""
}

type inactivityBodyReader struct {
	io.ReadCloser
	rc              *http.ResponseController
	inactivity      time.Duration
	refreshInterval time.Duration
	lastSet         time.Time
	bytesRead       int64
	// err is the first read error other than io.EOF.
	err error
}

func (b *inactivityBodyReader) Read(p []byte) (int, error) {
	if b.inactivity > 0 {
		now := time.Now()
		if b.lastSet.IsZero() || now.Sub(b.lastSet) >= b.refreshInterval {
			_ = b.rc.SetReadDeadline(now.Add(b.inactivity))
			b.lastSet = now
		}
	}
	n, err := b.ReadCloser.Read(p)
	b.bytesRead += int64(n)
	if err != nil && !errors.Is(err, io.EOF) && b.err == nil {
		b.err = err
	}
	return n, err
}

type responseWriter struct {
	http.ResponseWriter
	rc              *http.ResponseController
	inactivity      time.Duration
	refreshInterval time.Duration
	lastSet         time.Time
	status          int
	wroteHeader     bool
	bytesWritten    int64
	// writeErr is the first error returned while writing the response body.
	writeErr error
}

func (w *responseWriter) recordWriteErr(err error) {
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
}

func (w *responseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *responseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseWriter) refreshWriteDeadline() {
	if w.inactivity <= 0 {
		return
	}
	now := time.Now()
	if w.lastSet.IsZero() || now.Sub(w.lastSet) >= w.refreshInterval {
		_ = w.rc.SetWriteDeadline(now.Add(w.inactivity))
		w.lastSet = now
	}
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.refreshWriteDeadline()
	n, err := w.ResponseWriter.Write(p)
	w.bytesWritten += int64(n)
	w.recordWriteErr(err)
	return n, err
}

func (w *responseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

type writerOnly struct {
	io.Writer
}

func (w *responseWriter) ReadFrom(src io.Reader) (int64, error) {
	rf, ok := w.ResponseWriter.(io.ReaderFrom)
	if !ok {
		// Hide our ReadFrom method so io.Copy falls back to w.Write without recursing.
		return io.Copy(writerOnly{w}, src)
	}

	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}

	// Unwrap at most one io.LimitedReader so net/http's sendfile detection still sees
	// *io.LimitedReader{R: *os.File} directly when we pass chunked windows.
	var outerLR *io.LimitedReader
	inner := src
	if lr, isLR := src.(*io.LimitedReader); isLR {
		outerLR = lr
		inner = lr.R
	}

	var total int64
	for {
		chunk := int64(sendfileChunkSize)
		if outerLR != nil {
			if outerLR.N <= 0 {
				break
			}
			if outerLR.N < chunk {
				chunk = outerLR.N
			}
		}

		w.refreshWriteDeadline()
		sub := &io.LimitedReader{R: inner, N: chunk}
		n, err := rf.ReadFrom(sub)
		total += n
		w.bytesWritten += n
		if outerLR != nil {
			outerLR.N -= n
		}
		if err != nil {
			w.recordWriteErr(err)
			return total, err
		}
		if n < chunk {
			break
		}
	}
	return total, nil
}
