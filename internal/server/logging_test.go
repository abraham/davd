package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/server"
)

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func decodeLogLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		if strings.Count(line, `"request_id"`) > 1 || strings.Count(line, `"client_ip"`) > 1 {
			t.Errorf("duplicate correlation keys in log line: %s", line)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestContextHandlerCorrelatesHandlerLogsWithAccessLog(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Handler code logs through a plain logger sharing the wrapped handler chain.
			server.WithRequestContext(logger).InfoContext(r.Context(), "handler work")
			w.WriteHeader(http.StatusNoContent)
		})),
	)
	req := httptest.NewRequest(http.MethodDelete, "/dav/home/x", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	lines := decodeLogLines(t, &logBuf)
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2: %s", len(lines), logBuf.String())
	}
	wantID := rec.Header().Get("X-Request-Id")
	for _, l := range lines {
		if l["request_id"] != wantID || l["client_ip"] != "198.51.100.7" {
			t.Errorf("log %q: request_id=%v client_ip=%v, want %s/198.51.100.7", l["msg"], l["request_id"], l["client_ip"], wantID)
		}
	}

	// Outside a request no correlation fields are added.
	logBuf.Reset()
	server.WithRequestContext(logger).InfoContext(t.Context(), "background")
	if l := decodeLogLines(t, &logBuf)[0]; l["request_id"] != nil || l["client_ip"] != nil {
		t.Errorf("background log gained correlation fields: %v", l)
	}
}

func TestAccessLogLevelsAndProbeSuppression(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	tests := []struct {
		name      string
		path      string
		status    int
		ready     bool
		wantLevel string // "" means no access log line
	}{
		{name: "healthy probe is silent", path: "/healthz", ready: true},
		{name: "ready probe is silent", path: "/readyz", ready: true},
		{name: "failing readiness probe warns", path: "/readyz", wantLevel: "WARN"},
		{name: "client error is info", path: "/dav/a", status: http.StatusNotFound, ready: true, wantLevel: "INFO"},
		{name: "insufficient storage warns", path: "/dav/a", status: 507, ready: true, wantLevel: "WARN"},
		{name: "server error is error", path: "/dav/a", status: http.StatusBadGateway, ready: true, wantLevel: "ERROR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
			srv := server.New(cfg, logger,
				server.WithReadyCheck("dep", func(context.Context) error {
					if tt.ready {
						return nil
					}
					return errors.New("dependency down")
				}),
				server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tt.status)
				})),
			)
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.RemoteAddr = "127.0.0.1:12345"
			if strings.HasPrefix(tt.path, "/dav") {
				req.Header.Set("X-Forwarded-Proto", "https")
			}
			srv.Handler().ServeHTTP(httptest.NewRecorder(), req)

			var access []map[string]any
			for _, l := range decodeLogLines(t, &logBuf) {
				if l["msg"] == "http request" {
					access = append(access, l)
				}
			}
			if tt.wantLevel == "" {
				if len(access) != 0 {
					t.Fatalf("expected no access log, got %v", access)
				}
				return
			}
			if len(access) != 1 || access[0]["level"] != tt.wantLevel {
				t.Fatalf("access log = %v, want one %s record", access, tt.wantLevel)
			}
		})
	}
}

func TestAccessLogAbortReason(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	tests := []struct {
		name string
		body io.Reader
		want any
	}{
		{name: "complete upload", body: strings.NewReader("data"), want: nil},
		{name: "client disconnect", body: errReader{err: io.ErrUnexpectedEOF}, want: "client_disconnect"},
		{name: "inactivity timeout", body: errReader{err: os.ErrDeadlineExceeded}, want: "inactivity_timeout"},
		{name: "oversized body is not an abort", body: http.MaxBytesReader(nil, io.NopCloser(strings.NewReader("too long")), 2), want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
			srv := server.New(cfg, logger,
				server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.ReadAll(r.Body)
					w.WriteHeader(http.StatusCreated)
				})),
			)
			req := httptest.NewRequest(http.MethodPut, "/dav/home/f", tt.body)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("X-Forwarded-Proto", "https")
			srv.Handler().ServeHTTP(httptest.NewRecorder(), req)

			var access []map[string]any
			for _, l := range decodeLogLines(t, &logBuf) {
				if l["msg"] == "http request" {
					access = append(access, l)
				}
			}
			if len(access) != 1 {
				t.Fatalf("got %d access log lines: %s", len(access), logBuf.String())
			}
			if got := access[0]["abort_reason"]; got != tt.want {
				t.Errorf("abort_reason = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRecovererLogsStackWithoutLeakingToClient(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("boom")
		})),
	)
	req := httptest.NewRequest(http.MethodGet, "/dav/x", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	var panicLog, accessLog map[string]any
	for _, l := range decodeLogLines(t, &logBuf) {
		switch l["msg"] {
		case "panic recovered":
			panicLog = l
		case "http request":
			accessLog = l
		}
	}
	if panicLog == nil || !strings.Contains(panicLog["stack"].(string), "TestRecovererLogsStackWithoutLeakingToClient") {
		t.Fatalf("panic log missing stack trace: %v", panicLog)
	}
	if panicLog["request_id"] != rec.Header().Get("X-Request-Id") {
		t.Errorf("panic log request_id = %v, want %s", panicLog["request_id"], rec.Header().Get("X-Request-Id"))
	}
	if accessLog == nil || accessLog["level"] != "ERROR" {
		t.Errorf("access log for recovered panic = %v, want ERROR", accessLog)
	}
	if strings.Contains(rec.Body.String(), "goroutine") {
		t.Errorf("stack trace leaked to client: %q", rec.Body.String())
	}
}

func TestRouteClass(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/healthz": "probe", "/readyz": "probe",
		"/dav": "dav", "/dav/home/a": "dav", "/davx": "other",
		"/_/oauth/token": "oauth", "/.well-known/oauth-authorization-server": "oauth",
		"/.well-known/oauth-protected-resource/dav/home/v": "oauth",
		"/": "portal", "/_/account": "portal", "/robots.txt": "other",
	} {
		if got := server.RouteClass(path); got != want {
			t.Errorf("RouteClass(%q) = %q, want %q", path, got, want)
		}
	}
}
