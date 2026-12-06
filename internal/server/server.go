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
	// Fixed HTTP server timeouts per architecture spec (§5, §7).
	ReadHeaderTimeout     = 10 * time.Second
	IdleTimeout           = 120 * time.Second
	BodyInactivityTimeout = 60 * time.Second
	ShutdownDrainTimeout  = 30 * time.Second
)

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
// after in-flight HTTP requests have drained.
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

	mu   sync.Mutex
	addr net.Addr
}

// New constructs a configured HTTP/1.1 server with chi/v5 routing and middleware.
func New(cfg *config.Config, logger *slog.Logger, opts ...Option) *Server {
	if logger == nil {
		logger = slog.Default()
	}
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
	r.Use(TrustedProxy(cfg.TrustedProxies))
	r.Use(AccessLog(logger, s.bodyInactivity, s.metrics))
	r.Use(Recoverer(logger))

	// Health endpoints are always reachable locally without RequireHTTPS.
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)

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
		Handler:           r,
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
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
		s.logger.Info("shutting down", "timeout", s.shutdownTimeout.String())
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		defer cancel()

		var errs []error
		if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("http shutdown: %w", err))
		}
		if err := <-errCh; err != nil {
			errs = append(errs, fmt.Errorf("http serve: %w", err))
		}
		for _, hook := range s.shutdownHooks {
			if err := hook(shutdownCtx); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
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

	var failed []string
	for _, chk := range s.readyChecks {
		if err := chk.Check(r.Context()); err != nil {
			s.logger.WarnContext(r.Context(), "readiness check failed",
				"check", chk.Name,
				"error", err,
			)
			failed = append(failed, chk.Name)
		}
	}
	if len(failed) > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "not ready: %s\n", strings.Join(failed, ", "))
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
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

	cleanup := func() {
		_ = ln.Close()
		if network == "unix" {
			_ = os.Remove(addr)
		}
	}
	return ln, cleanup, nil
}
