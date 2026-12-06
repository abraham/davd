package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"

	"github.com/abraham/davd/internal/config"
)

const (
	// DefaultIPRateLimit is the fixed per-client-IP request rate limit (requests per minute).
	DefaultIPRateLimit       = 600
	DefaultIPRateLimitWindow = time.Minute
)

func init() {
	// chi/v5 only routes standard HTTP methods through Mount unless WebDAV methods
	// are explicitly registered.
	for _, m := range []string{"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"} {
		chi.RegisterMethod(m)
	}
}

const (
	// Fixed HTTP server limits per docs/DEPLOYMENT.md §4.
	ReadHeaderTimeout     = 10 * time.Second
	IdleTimeout           = 120 * time.Second
	BodyInactivityTimeout = 60 * time.Second
	MaxHeaderBytes        = 64 << 10
	ShutdownDrainTimeout  = 30 * time.Second
	// ShutdownHookTimeout bounds shutdown hooks on a fresh context, independent of the drain.
	ShutdownHookTimeout = 3 * time.Second

	// readyCacheTTL coalesces /readyz probes so they cannot amplify disk and SQLite work.
	readyCacheTTL = time.Second
	// readyCheckTimeout bounds a single readiness evaluation.
	readyCheckTimeout = 5 * time.Second
	// forcedCloseGrace bounds the wait for handlers to observe a forced connection close.
	forcedCloseGrace = time.Second
	// unixSocketMode lets only the service user and its group connect.
	unixSocketMode = 0o660
	// unixSocketProbeTimeout bounds the liveness probe of an existing socket path.
	unixSocketProbeTimeout = time.Second
)

// forwardingHeaders mark a request as having passed through a reverse proxy.
var forwardingHeaders = []string{"X-Forwarded-For", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip"}

// ReadyCheck defines a single readiness probe executed by /readyz.
type ReadyCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

// Option customizes a Server instance.
type Option func(*Server)

// WithReadyCheck registers a readiness check executed by /readyz.
func WithReadyCheck(name string, fn func(ctx context.Context) error) Option {
	return func(s *Server) {
		s.readyChecks = append(s.readyChecks, ReadyCheck{Name: name, Check: fn})
	}
}

// WithShutdownHook registers a cleanup function invoked during graceful shutdown
// after in-flight HTTP requests have drained (or been force-closed). Hooks receive a
// fresh context bounded by ShutdownHookTimeout, never the expired drain context.
func WithShutdownHook(fn func(ctx context.Context) error) Option {
	return func(s *Server) {
		s.shutdownHooks = append(s.shutdownHooks, fn)
	}
}

// WithBodyInactivityTimeout overrides the body inactivity deadline (primarily for tests).
func WithBodyInactivityTimeout(d time.Duration) Option {
	return func(s *Server) {
		s.bodyInactivity = d
	}
}

// WithShutdownTimeout overrides the graceful shutdown drain timeout (primarily for tests).
func WithShutdownTimeout(d time.Duration) Option {
	return func(s *Server) {
		s.shutdownTimeout = d
	}
}

// WithDAVHandler mounts a handler at /dav behind RequireHTTPS.
func WithDAVHandler(h http.Handler) Option {
	return func(s *Server) {
		s.davHandler = h
	}
}

// WithAccountHandler mounts a handler at /_/ behind RequireHTTPS.
func WithAccountHandler(h http.Handler) Option {
	return func(s *Server) {
		s.accountHandler = h
	}
}

// WithProtectedResourceMetadata mounts the RFC 9728 metadata handler at
// /.well-known/oauth-protected-resource and every path below it (per-vault documents).
func WithProtectedResourceMetadata(h http.Handler) Option {
	return func(s *Server) {
		s.metadataHandler = h
	}
}

// WithAuthorizationServerMetadata mounts the RFC 8414 metadata handler at
// /.well-known/oauth-authorization-server.
func WithAuthorizationServerMetadata(h http.Handler) Option {
	return func(s *Server) {
		s.asMetadataHandler = h
	}
}

// WithIPRateLimit enables sliding-window per-client-IP rate limiting (keyed by
// trusted-proxy resolved ClientInfo.IP) on /dav and /_ routes.
func WithIPRateLimit(requestsPerWindow int, window time.Duration) Option {
	return func(s *Server) {
		s.ipRateLimit = requestsPerWindow
		s.ipRateWindow = window
	}
}

// WithMetrics attaches a Prometheus Metrics recorder to the server's AccessLog middleware.
// Metrics are NOT exposed on the main listener; serve them separately with MetricsServer on metrics_listen.
func WithMetrics(m *Metrics) Option {
	return func(s *Server) {
		s.metrics = m
	}
}

// Server wraps the chi router and HTTP/1.1 server lifecycle.
type Server struct {
	cfg               *config.Config
	logger            *slog.Logger
	router            chi.Router
	httpServer        *http.Server
	readyChecks       []ReadyCheck
	shutdownHooks     []func(ctx context.Context) error
	bodyInactivity    time.Duration
	shutdownTimeout   time.Duration
	ipRateLimit       int
	ipRateWindow      time.Duration
	metrics           *Metrics
	davHandler        http.Handler
	accountHandler    http.Handler
	metadataHandler   http.Handler
	asMetadataHandler http.Handler

	inflight atomic.Int64

	readyMu     sync.Mutex
	readyAt     time.Time
	readyFailed []string

	mu   sync.Mutex
	addr net.Addr
}

// New constructs a configured HTTP/1.1 server with chi/v5 routing and middleware.
func New(cfg *config.Config, logger *slog.Logger, opts ...Option) *Server {
	logger = WithRequestContext(logger)
	s := &Server{
		cfg:             cfg,
		logger:          logger,
		bodyInactivity:  BodyInactivityTimeout,
		shutdownTimeout: ShutdownDrainTimeout,
	}
	for _, opt := range opts {
		opt(s)
	}

	r := chi.NewRouter()
	r.Use(RequestID)
	r.Use(TrustedProxy(cfg.TrustedProxies, logger))
	r.Use(AccessLog(logger, s.bodyInactivity, s.metrics))
	r.Use(Recoverer(logger))

	// Health endpoints serve only direct local probes, without RequireHTTPS.
	r.Group(func(r chi.Router) {
		r.Use(rejectForwarded)
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			r.MethodFunc(m, "/healthz", s.handleHealthz)
			r.MethodFunc(m, "/readyz", s.handleReadyz)
		}
	})

	r.Group(func(r chi.Router) {
		r.Use(RequireHTTPS)
		if s.metadataHandler != nil {
			for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/*"} {
				r.Method(http.MethodGet, p, s.metadataHandler)
				r.Method(http.MethodHead, p, s.metadataHandler)
			}
		}
		if s.asMetadataHandler != nil {
			r.Method(http.MethodGet, "/.well-known/oauth-authorization-server", s.asMetadataHandler)
			r.Method(http.MethodHead, "/.well-known/oauth-authorization-server", s.asMetadataHandler)
		}
	})

	var ipLimiter func(http.Handler) http.Handler
	if s.ipRateLimit > 0 && s.ipRateWindow > 0 {
		ipLimiter = httprate.LimitBy(
			s.ipRateLimit,
			s.ipRateWindow,
			func(r *http.Request) (string, error) {
				ci := ClientInfoFromContext(r.Context())
				if ci.IP.IsValid() {
					return ci.IP.String(), nil
				}
				return "unix", nil
			},
			httprate.WithLimitHandler(RateLimitHandler(LimiterIP)),
		)
	}

	if s.davHandler != nil {
		// The Windows WebDAV Mini-Redirector probes OPTIONS on the server root
		// before the mapped /dav URL and gives up unless the root advertises DAV.
		rootAllow := "OPTIONS"
		if s.accountHandler != nil {
			rootAllow = "OPTIONS, GET, HEAD"
		}
		davRootOptions := func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", rootAllow)
			w.Header().Set("DAV", "1, 2")
			w.Header().Set("MS-Author-Via", "DAV")
			w.WriteHeader(http.StatusOK)
		}
		r.Group(func(r chi.Router) {
			r.Use(RequireHTTPS)
			if ipLimiter != nil {
				r.Use(ipLimiter)
			}
			r.Options("/", davRootOptions)
			r.Mount("/dav", s.davHandler)
		})
	}
	if s.accountHandler != nil {
		r.Group(func(r chi.Router) {
			r.Use(RequireHTTPS)
			if ipLimiter != nil {
				r.Use(ipLimiter)
			}
			redirectRoot := func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/_/account", http.StatusFound)
			}
			r.Get("/", redirectRoot)
			r.Head("/", redirectRoot)
			r.Mount("/_", s.accountHandler)
		})
	}

	s.router = r

	var protocols http.Protocols
	protocols.SetHTTP1(true)

	s.httpServer = &http.Server{
		Handler:           s.trackInflight(r),
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		Protocols:         &protocols,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if _, ok := c.(*net.UnixConn); ok {
				return WithUnixPeer(ctx)
			}
			return ctx
		},
	}

	return s
}

// Handler returns the root HTTP handler (useful for unit tests with httptest).
func (s *Server) Handler() http.Handler {
	return s.router
}

// Addr returns the bound listener address once Run has started listening, or nil.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Run opens the configured TCP or Unix listener, serves HTTP/1.1 requests until
// ctx is cancelled or the server fails, and performs a graceful drain shutdown.
func (s *Server) Run(ctx context.Context) error {
	ln, cleanup, err := listen(ctx, s.cfg.ListenNetwork, s.cfg.ListenAddress)
	if err != nil {
		return err
	}
	defer cleanup()

	s.mu.Lock()
	s.addr = ln.Addr()
	s.mu.Unlock()

	s.logger.Info("davd listening",
		"network", s.cfg.ListenNetwork,
		"address", ln.Addr().String(),
		"public_url", s.cfg.PublicURL.String(),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return s.shutdown(errCh)
	}
}

// shutdown drains in-flight requests, force-closes stragglers once the drain
// deadline expires, then runs shutdown hooks on a fresh bounded context.
func (s *Server) shutdown(errCh <-chan error) error {
	s.logger.Info("shutting down", "timeout", s.shutdownTimeout.String())
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancelDrain()

	var errs []error
	if err := s.httpServer.Shutdown(drainCtx); err != nil {
		forced := s.inflight.Load()
		if closeErr := s.httpServer.Close(); closeErr != nil {
			errs = append(errs, fmt.Errorf("http close: %w", closeErr))
		}
		s.logger.Warn("shutdown drain timed out; force-closed remaining connections",
			"timeout", s.shutdownTimeout.String(),
			"forced_requests", forced,
		)
		s.waitInflight(forcedCloseGrace)
	}
	if err := <-errCh; err != nil {
		errs = append(errs, fmt.Errorf("http serve: %w", err))
	}

	hookCtx, cancelHooks := context.WithTimeout(context.Background(), ShutdownHookTimeout)
	defer cancelHooks()
	for _, hook := range s.shutdownHooks {
		if err := hook(hookCtx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) trackInflight(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.inflight.Add(1)
		defer s.inflight.Add(-1)
		next.ServeHTTP(w, r)
	})
}

// waitInflight polls until all handlers return or grace elapses.
func (s *Server) waitInflight(grace time.Duration) {
	deadline := time.Now().Add(grace)
	for s.inflight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

// rejectForwarded hides local-only endpoints from requests relayed by a reverse proxy.
func rejectForwarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range forwardingHeaders {
			if _, ok := r.Header[h]; ok {
				http.NotFound(w, r)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	failed := s.evaluateReadiness(r.Context())
	if len(failed) > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "not ready: %s\n", strings.Join(failed, ", "))
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

// evaluateReadiness runs readiness checks at most once per readyCacheTTL. Holding
// readyMu during evaluation coalesces concurrent probes onto a single run.
func (s *Server) evaluateReadiness(ctx context.Context) []string {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if !s.readyAt.IsZero() && time.Since(s.readyAt) < readyCacheTTL {
		return s.readyFailed
	}

	// Detach from the caller so one aborted probe cannot cache a spurious failure.
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readyCheckTimeout)
	defer cancel()

	var failed []string
	for _, chk := range s.readyChecks {
		if err := chk.Check(checkCtx); err != nil {
			s.logger.WarnContext(ctx, "readiness check failed",
				"check", chk.Name,
				"error", err,
			)
			failed = append(failed, chk.Name)
		}
	}
	s.readyAt = time.Now()
	s.readyFailed = failed
	return failed
}

// DirWritableCheck returns a readiness check verifying that dir exists and is writable.
func DirWritableCheck(dir string) func(ctx context.Context) error {
	return func(context.Context) error {
		f, err := os.CreateTemp(dir, ".davd-readyz-*")
		if err != nil {
			return fmt.Errorf("data_dir %q not writable: %w", dir, err)
		}
		name := f.Name()
		closeErr := f.Close()
		removeErr := os.Remove(name)
		if closeErr != nil {
			return fmt.Errorf("close readyz probe: %w", closeErr)
		}
		if removeErr != nil {
			return fmt.Errorf("remove readyz probe: %w", removeErr)
		}
		return nil
	}
}

func listen(ctx context.Context, network, addr string) (net.Listener, func(), error) {
	if network == "unix" {
		if fi, err := os.Lstat(addr); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return nil, nil, fmt.Errorf("unix listen path %q exists and is not a socket", addr)
			}
			inUse, err := unixSocketInUse(ctx, addr)
			if err != nil {
				return nil, nil, fmt.Errorf("unix socket %q could not be probed (refusing to remove it): %w", addr, err)
			}
			if inUse {
				return nil, nil, fmt.Errorf("unix socket %q is in use by another process", addr)
			}
			if err := os.Remove(addr); err != nil {
				return nil, nil, fmt.Errorf("remove stale unix socket %q: %w", addr, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("stat unix listen path %q: %w", addr, err)
		}
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, network, addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen %s %q: %w", network, addr, err)
	}
	if network == "unix" {
		// Explicit chmod widens the umask-derived mode (e.g. 0600 under UMask=0077)
		// only after bind, so there is no window where the socket is too permissive.
		if err := os.Chmod(addr, unixSocketMode); err != nil {
			_ = ln.Close()
			return nil, nil, fmt.Errorf("chmod unix socket %q: %w", addr, err)
		}
	}

	cleanup := func() {
		_ = ln.Close()
		if network == "unix" {
			_ = os.Remove(addr)
		}
	}
	return ln, cleanup, nil
}

// unixSocketInUse reports whether a live process accepts connections on path.
// Only a refused connect (or a vanished path) proves the socket is stale; any other
// dial failure (EACCES, EAGAIN on a full backlog, timeout) is returned as an error so
// the caller fails closed instead of unlinking a socket another server still owns.
func unixSocketInUse(ctx context.Context, path string) (bool, error) {
	d := net.Dialer{Timeout: unixSocketProbeTimeout}
	conn, err := d.DialContext(ctx, "unix", path)
	if err == nil {
		_ = conn.Close()
		return true, nil
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		return false, nil
	}
	return false, err
}
