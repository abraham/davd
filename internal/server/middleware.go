package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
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
	userID     string
	authMethod string
}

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
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(rec)
					}
					logger.ErrorContext(r.Context(), "panic recovered",
						"request_id", RequestIDFromContext(r.Context()),
						"dav_method", r.Method,
						"path", r.URL.Path,
						"panic", rec,
					)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// AccessLog logs structured request metrics without logging secrets or query strings,
// optionally records Prometheus request/byte metrics, enforces a per-request body
// inactivity deadline via http.ResponseController, and preserves io.ReaderFrom (sendfile)
// and http.Flusher.
func AccessLog(logger *slog.Logger, bodyInactivity time.Duration, metrics ...*Metrics) func(http.Handler) http.Handler {
	refreshInterval := min(time.Second, bodyInactivity/4)
	var m *Metrics
	if len(metrics) > 0 {
		m = metrics[0]
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rc := http.NewResponseController(w)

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
				var bytesIn int64
				if bodyReader != nil {
					bytesIn = bodyReader.bytesRead
				}
				dur := time.Since(start)
				if m != nil {
					m.RecordRequest(r.Method, status, bytesIn, rw.bytesWritten, dur)
				}
				clientIP := ""
				if ci := ClientInfoFromContext(r.Context()); ci.IP.IsValid() {
					clientIP = ci.IP.String()
				}

				logger.InfoContext(r.Context(), "http request",
					"request_id", RequestIDFromContext(r.Context()),
					"client_ip", clientIP,
					"user_id", meta.userID,
					"auth_method", meta.authMethod,
					"dav_method", r.Method,
					"path", r.URL.Path,
					"status", status,
					"bytes_in", bytesIn,
					"bytes_out", rw.bytesWritten,
					"duration_ms", dur.Milliseconds(),
				)
			}()

			next.ServeHTTP(rw, r)
		})
	}
}

type inactivityBodyReader struct {
	io.ReadCloser
	rc              *http.ResponseController
	inactivity      time.Duration
	refreshInterval time.Duration
	lastSet         time.Time
	bytesRead       int64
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
			return total, err
		}
		if n < chunk {
			break
		}
	}
	return total, nil
}
