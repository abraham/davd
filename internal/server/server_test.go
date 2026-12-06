package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func testConfig(t *testing.T, listen, dataDir string) *config.Config {
	t.Helper()
	netw, addr, err := config.ParseListen(listen)
	if err != nil {
		t.Fatalf("ParseListen(%q): %v", listen, err)
	}
	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	return &config.Config{
		PublicURL:     pubURL,
		Listen:        listen,
		ListenNetwork: netw,
		ListenAddress: addr,
		DataDir:       dataDir,
		TrustedProxies: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		},
		OIDC: config.OIDCConfig{
			Issuer:           issURL,
			ClientID:         "davd",
			ClientSecretFile: "/dev/null",
			ClientSecret:     "test-secret",
		},
	}
}

func waitForAddr(t *testing.T, srv *server.Server) net.Addr {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if addr := srv.Addr(); addr != nil {
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for server to bind listener")
	return nil
}

func TestHealthzAndReadyz(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	cfg := testConfig(t, "127.0.0.1:0", dataDir)
	logger := slog.New(slog.DiscardHandler)

	srv := server.New(cfg, logger,
		server.WithReadyCheck("data_dir", server.DirWritableCheck(dataDir)),
	)

	// /healthz returns 200 without X-Forwarded-Proto.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Errorf("/healthz = (%d, %q), want (200, ok)", rec.Code, rec.Body.String())
	}

	// /readyz returns 200 when data_dir is writable.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ready" {
		t.Errorf("/readyz = (%d, %q), want (200, ready)", rec.Code, rec.Body.String())
	}

	// /readyz returns 503 when a check fails.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	srvNotReady := server.New(cfg, logger,
		server.WithReadyCheck("data_dir", server.DirWritableCheck(missingDir)),
		server.WithReadyCheck("db", func(context.Context) error { return errors.New("db down") }),
	)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	srvNotReady.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("/readyz failing = %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "data_dir") || !strings.Contains(rec.Body.String(), "db") {
		t.Errorf("/readyz failing body = %q, want both check names", rec.Body.String())
	}

	// HEAD is served for both probes.
	for _, path := range []string{"/healthz", "/readyz"} {
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodHead, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("HEAD %s = %d, want 200", path, rec.Code)
		}
	}
}

func TestHealthEndpointsHiddenFromProxiedRequests(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	srv := server.New(cfg, slog.New(slog.DiscardHandler))

	for _, path := range []string{"/healthz", "/readyz"} {
		for _, hdr := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "Forwarded", "X-Real-IP"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.RemoteAddr = "127.0.0.1:40000"
			req.Header.Set(hdr, "https")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("GET %s with %s = %d, want 404", path, hdr, rec.Code)
			}
		}
	}
}

func TestReadyzCoalescesAndCachesChecks(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	var calls atomic.Int32
	srv := server.New(cfg, slog.New(slog.DiscardHandler),
		server.WithReadyCheck("slow", func(context.Context) error {
			calls.Add(1)
			time.Sleep(50 * time.Millisecond)
			return nil
		}),
	)

	done := make(chan int, 10)
	for range 10 {
		go func() {
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			done <- rec.Code
		}()
	}
	for range 10 {
		if code := <-done; code != http.StatusOK {
			t.Errorf("/readyz = %d, want 200", code)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("readiness check ran %d times for 10 concurrent probes within 1s, want 1", n)
	}
}

func TestWellKnownMetadataRequiresHTTPS(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := server.New(cfg, slog.New(slog.DiscardHandler),
		server.WithProtectedResourceMetadata(ok),
		server.WithAuthorizationServerMetadata(ok),
	)

	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/dav/home/Notes",
		"/.well-known/oauth-authorization-server",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s without HTTPS = %d, want 403", path, rec.Code)
		}

		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s via HTTPS proxy = %d, want 200", path, rec.Code)
		}
	}
}

func TestShutdownForceClosesStalledRequestsAndRunsHooksOnFreshContext(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	started := make(chan struct{})
	var hookCtxErr atomic.Value
	srv := server.New(cfg, slog.New(slog.DiscardHandler),
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done() // stalls until the connection is force-closed
		})),
		server.WithShutdownHook(func(ctx context.Context) error {
			hookCtxErr.Store(fmt.Sprint(ctx.Err()))
			return nil
		}),
		server.WithShutdownTimeout(100*time.Millisecond),
	)

	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() { runErr <- srv.Run(ctx) }()
	addr := waitForAddr(t, srv)

	reqErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr.String()+"/dav/stall", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		reqErr <- err
	}()
	<-started
	cancel()

	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run after forced close = %v, want nil (termination was requested)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after drain timeout; stalled connection was not force-closed")
	}
	if err := <-reqErr; err == nil {
		t.Error("stalled request completed normally, want connection error from forced close")
	}
	if got := hookCtxErr.Load(); got != "<nil>" {
		t.Errorf("shutdown hook context err = %v, want <nil> (fresh context, not the expired drain context)", got)
	}
}

func TestMainListenerCapsRequestHeaders(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	srv := server.New(cfg, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() { runErr <- srv.Run(ctx) }()
	addr := waitForAddr(t, srv)
	defer func() {
		cancel()
		if err := <-runErr; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(headerBytes int) int {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr.String()+"/healthz", nil)
		req.Header.Set("X-Big", strings.Repeat("a", headerBytes))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request with %d-byte header: %v", headerBytes, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(32 << 10); code != http.StatusOK {
		t.Errorf("32 KiB header = %d, want 200", code)
	}
	if code := get(128 << 10); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("128 KiB header = %d, want 431", code)
	}
}

func TestGracefulShutdownDrainsInFlightRequests(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	logger := slog.New(slog.DiscardHandler)

	started := make(chan struct{})
	release := make(chan struct{})
	var hookCalled atomic.Bool

	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("drained"))
		})),
		server.WithShutdownHook(func(ctx context.Context) error {
			hookCalled.Store(true)
			return nil
		}),
		server.WithShutdownTimeout(5*time.Second),
	)

	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() {
		runErr <- srv.Run(ctx)
	}()

	addr := waitForAddr(t, srv)

	// Start an in-flight request.
	respCh := make(chan *http.Response, 1)
	reqErrCh := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr.String()+"/dav/test", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			reqErrCh <- err
			return
		}
		respCh <- resp
	}()

	<-started
	// Trigger shutdown while request is in flight.
	cancel()

	// Server should stay alive briefly waiting for the request to finish.
	select {
	case err := <-runErr:
		t.Fatalf("server exited before in-flight request drained: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)

	select {
	case err := <-reqErrCh:
		t.Fatalf("in-flight request failed: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "drained" {
			t.Errorf("in-flight response = (%d, %q), want (200, drained)", resp.StatusCode, string(body))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight response")
	}

	if err := <-runErr; err != nil {
		t.Fatalf("server Run returned error: %v", err)
	}
	if !hookCalled.Load() {
		t.Errorf("expected shutdown hook to be called")
	}
}

func TestUnixSocketListenerAndCleanup(t *testing.T) {
	t.Parallel()
	// Use /tmp directly because macOS t.TempDir paths can approach the 104-byte Unix socket limit.
	//nolint:usetesting // t.TempDir() path can exceed macOS 104-byte Unix socket sun_path limit
	tmpDir, err := os.MkdirTemp("", "davd-sock-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "davd.sock")

	// Pre-create a stale socket to verify it is cleaned up before binding.
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	// Close without removing socket file? net.UnixListener removes on Close by default unless SetUnlinkOnClose(false).
	if ul, ok := staleLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = staleLn.Close()

	cfg := testConfig(t, "unix:"+sockPath, t.TempDir())
	cfg.TrustedProxies = nil // Verify Unix peers are trusted even with no TCP CIDRs.
	logger := slog.New(slog.DiscardHandler)

	var gotInfo server.ClientInfo
	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotInfo = server.ClientInfoFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		})),
	)

	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() {
		runErr <- srv.Run(ctx)
	}()

	waitForAddr(t, srv)

	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o660 {
		t.Errorf("socket mode = %04o, want 0660", perm)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}

	req, _ := http.NewRequest(http.MethodGet, "http://localhost/dav/file", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.88")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unix request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !gotInfo.TrustedProxy || !gotInfo.IsHTTPS || gotInfo.IP.String() != "203.0.113.88" {
		t.Errorf("got ClientInfo = %+v, want TrustedProxy=true IsHTTPS=true IP=203.0.113.88", gotInfo)
	}

	cancel()
	if err := <-runErr; err != nil {
		t.Fatalf("Run error: %v", err)
	}

	// Socket file must be cleaned up on shutdown.
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected unix socket %q to be removed on shutdown, stat err = %v", sockPath, err)
	}
}

func TestUnixListenRefusesLiveSocket(t *testing.T) {
	t.Parallel()
	//nolint:usetesting // t.TempDir() path can exceed macOS 104-byte Unix socket sun_path limit
	tmpDir, err := os.MkdirTemp("", "davd-live-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "davd.sock")

	live, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer live.Close()

	srv := server.New(testConfig(t, "unix:"+sockPath, t.TempDir()), slog.New(slog.DiscardHandler))
	if err := srv.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("Run on live socket = %v, want in-use error", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Errorf("live socket was removed: %v", err)
	}
}

func TestUnixListenRefusesUnprobeableSocket(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses socket permission checks")
	}
	//nolint:usetesting // t.TempDir() path can exceed macOS 104-byte Unix socket sun_path limit
	tmpDir, err := os.MkdirTemp("", "davd-noperm-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "davd.sock")

	live, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer live.Close()
	// A live socket davd cannot connect to (EACCES) must not be mistaken for a stale one.
	if err := os.Chmod(sockPath, 0); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	srv := server.New(testConfig(t, "unix:"+sockPath, t.TempDir()), slog.New(slog.DiscardHandler))
	if err := srv.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "could not be probed") {
		t.Fatalf("Run on unprobeable socket = %v, want probe error", err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Errorf("unprobeable live socket was removed: %v", err)
	}
}

func TestUnixListenRefusesToRemoveRegularFile(t *testing.T) {
	t.Parallel()
	regularFile := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(regularFile, []byte("keep me"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	cfg := testConfig(t, "unix:"+regularFile, t.TempDir())
	srv := server.New(cfg, slog.New(slog.DiscardHandler))

	err := srv.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("expected error refusing non-socket file, got: %v", err)
	}
	// Ensure the file was untouched.
	data, err := os.ReadFile(regularFile)
	if err != nil || string(data) != "keep me" {
		t.Errorf("regular file was modified or deleted: err=%v data=%q", err, string(data))
	}
}

func TestAccessLogFieldsAndSecretRedaction(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			server.SetLogPrincipal(r.Context(), "user-hash-123", "app_password")
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("hello world"))
		})),
	)

	req := httptest.NewRequest(http.MethodPut, "/dav/home/doc.txt?token=super-secret-query", strings.NewReader("payload"))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("Authorization", "Basic dXNlcjpzZWNyZXQtcGFzc3dvcmQ=")
	req.Header.Set("Cookie", "__Host-davd=very-secret-cookie")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Errorf("expected X-Request-Id response header")
	}

	rawLog := logBuf.String()
	for _, secret := range []string{"super-secret-query", "dXNlcjpzZWNyZXQtcGFzc3dvcmQ=", "very-secret-cookie", "Authorization", "Cookie"} {
		if strings.Contains(rawLog, secret) {
			t.Errorf("access log leaked %q: %s", secret, rawLog)
		}
	}

	var entry map[string]any
	if err := json.Unmarshal(logBuf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal access log JSON: %v (raw=%s)", err, rawLog)
	}
	checks := map[string]any{
		"user_id":     "user-hash-123",
		"auth_method": "app_password",
		"dav_method":  "PUT",
		"path":        "/dav/home/doc.txt",
		"client_ip":   "203.0.113.10",
		"status":      float64(http.StatusCreated),
		"bytes_in":    float64(len("payload")),
		"bytes_out":   float64(len("hello world")),
	}
	for k, want := range checks {
		if got := entry[k]; got != want {
			t.Errorf("log[%q] = %#v, want %#v", k, got, want)
		}
	}
	if entry["request_id"] == "" {
		t.Errorf("expected non-empty request_id in log")
	}
	if _, ok := entry["duration_ms"]; !ok {
		t.Errorf("expected duration_ms in log")
	}
}

type readerFromRecorder struct {
	*httptest.ResponseRecorder
	readFromCalls int
	flushed       bool
}

func (r *readerFromRecorder) ReadFrom(src io.Reader) (int64, error) {
	r.readFromCalls++
	return io.Copy(r.ResponseRecorder, src)
}

func (r *readerFromRecorder) Flush() {
	r.flushed = true
	r.ResponseRecorder.Flush()
}

func TestMiddlewarePreservesReaderFromAndFlusher(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	logger := slog.New(slog.DiscardHandler)

	// Create a real file to pass through io.Copy / http.ServeContent.
	fPath := filepath.Join(t.TempDir(), "sample.bin")
	payload := bytes.Repeat([]byte("A"), 8192)
	if err := os.WriteFile(fPath, payload, 0o600); err != nil {
		t.Fatalf("write sample file: %v", err)
	}

	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f, err := os.Open(fPath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer f.Close()

			fi, _ := f.Stat()
			http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			} else {
				t.Errorf("ResponseWriter does not implement http.Flusher")
			}
		})),
	)

	rec := &readerFromRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodGet, "/dav/sample.bin", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")

	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.readFromCalls == 0 {
		t.Errorf("expected io.ReaderFrom fast path to be invoked through middleware")
	}
	if !rec.flushed {
		t.Errorf("expected http.Flusher to be preserved through middleware")
	}
	if !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Errorf("body mismatch: got %d bytes, want %d", rec.Body.Len(), len(payload))
	}
}

func TestBodyInactivityDeadlineTimesOutStalledUpload(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	logger := slog.New(slog.DiscardHandler)

	readErrCh := make(chan error, 1)
	srv := server.New(cfg, logger,
		server.WithBodyInactivityTimeout(150*time.Millisecond),
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.Copy(io.Discard, r.Body)
			readErrCh <- err
			if err != nil {
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.WriteHeader(http.StatusCreated)
		})),
	)

	ctx, cancel := context.WithCancel(t.Context())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	addr := waitForAddr(t, srv)

	// Open raw TCP connection, send headers + partial body, then stall past 150ms.
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	_, err = fmt.Fprintf(conn,
		"PUT /dav/stall HTTP/1.1\r\nHost: dav.example.com\r\nX-Forwarded-Proto: https\r\nContent-Length: 100\r\n\r\nhello")
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatal("expected read timeout error on stalled body, got nil")
		}
		if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
			t.Errorf("expected timeout net.Error, got %T: %v", err, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled upload did not time out within expected window")
	}
}

func TestRecovererCatchesPanics(t *testing.T) {
	t.Parallel()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())

	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("secret internal boom")
		})),
	)

	req := httptest.NewRequest(http.MethodGet, "/dav/boom", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret internal boom") {
		t.Errorf("response body leaked panic message: %q", rec.Body.String())
	}
	if !strings.Contains(logBuf.String(), "panic recovered") {
		t.Errorf("expected panic log entry, got: %s", logBuf.String())
	}
}

func TestRouterPassesAllWebDAVMethodsToMount(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	logger := slog.New(slog.DiscardHandler)

	var seen string
	srv := server.New(cfg, logger,
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = r.Method
			w.WriteHeader(http.StatusOK)
		})),
	)

	methods := []string{"OPTIONS", "GET", "HEAD", "PUT", "DELETE", "MKCOL", "COPY", "MOVE", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK"}
	for _, m := range methods {
		seen = ""
		req := httptest.NewRequest(m, "/dav/home/item", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || seen != m {
			t.Errorf("method %s: status=%d seen=%q, want (200, %q)", m, rec.Code, seen, m)
		}
	}
}

func TestRootRedirectsToAccountPortal(t *testing.T) {
	t.Parallel()
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	logger := slog.New(slog.DiscardHandler)

	srv := server.New(cfg, logger,
		server.WithAccountHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/_/account" {
			t.Errorf("%s / = (%d, %q), want (302, /_/account)", method, rec.Code, rec.Header().Get("Location"))
		}
	}

	// Plaintext requests are still rejected by RequireHTTPS.
	plainReq := httptest.NewRequest(http.MethodGet, "/", nil)
	plainReq.RemoteAddr = "127.0.0.1:12345"
	plainRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(plainRec, plainReq)
	if plainRec.Code != http.StatusForbidden {
		t.Errorf("plaintext GET / = %d, want 403", plainRec.Code)
	}

	// Non-GET/HEAD methods are not redirected.
	propReq := httptest.NewRequest("PROPFIND", "/", nil)
	propReq.RemoteAddr = "127.0.0.1:12345"
	propReq.Header.Set("X-Forwarded-Proto", "https")
	propRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(propRec, propReq)
	if propRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PROPFIND / = %d, want 405", propRec.Code)
	}

	// Without an account handler mounted, root is 404.
	noPortalSrv := server.New(cfg, logger)
	noPortalReq := httptest.NewRequest(http.MethodGet, "/", nil)
	noPortalReq.RemoteAddr = "127.0.0.1:12345"
	noPortalReq.Header.Set("X-Forwarded-Proto", "https")
	noPortalRec := httptest.NewRecorder()
	noPortalSrv.Handler().ServeHTTP(noPortalRec, noPortalReq)
	if noPortalRec.Code != http.StatusNotFound {
		t.Errorf("GET / without account handler = %d, want 404", noPortalRec.Code)
	}
}

func TestOptionsOnRootAdvertisesDAVForWindowsClients(t *testing.T) {
	t.Parallel()
	dav := server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	account := server.WithAccountHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	for _, tc := range []struct {
		desc      string
		opts      []server.Option
		wantAllow string
	}{
		{"dav only", []server.Option{dav}, "OPTIONS"},
		{"dav and portal", []server.Option{dav, account}, "OPTIONS, GET, HEAD"},
	} {
		srv := server.New(testConfig(t, "127.0.0.1:0", t.TempDir()), slog.New(slog.DiscardHandler), tc.opts...)
		req := httptest.NewRequest(http.MethodOptions, "/", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("%s: OPTIONS / = %d, want 200", tc.desc, rec.Code)
		}
		for header, want := range map[string]string{"DAV": "1, 2", "MS-Author-Via": "DAV", "Allow": tc.wantAllow} {
			if got := rec.Header().Get(header); got != want {
				t.Errorf("%s: %s = %q, want %q", tc.desc, header, got, want)
			}
		}
	}

	// The root probe still requires the trusted-proxy HTTPS signal.
	srv := server.New(testConfig(t, "127.0.0.1:0", t.TempDir()), slog.New(slog.DiscardHandler), dav)
	req := httptest.NewRequest(http.MethodOptions, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("OPTIONS / without HTTPS = %d, want 403", rec.Code)
	}
}
