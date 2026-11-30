package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	oidcDiscoveryTimeout  = 10 * time.Second
	oidcRetryInitialDelay = 1 * time.Second
	oidcRetryMaxDelay     = 30 * time.Second
)

// ErrOIDCNotReady is returned if a bearer request arrives before initial OIDC discovery completes.
var ErrOIDCNotReady = errors.New("auth: OIDC discovery has not completed yet")

// OIDCService manages OIDC Discovery, the rate-limited JWKS KeySet, and startup readiness.
// Once initial discovery + JWKS warm succeeds, ReadyCheck continues passing even during
// transient IdP outages (§7).
type OIDCService struct {
	issuer     string
	httpClient *http.Client
	logger     *slog.Logger
	ksOpts     []KeySetOption

	mu          sync.RWMutex
	provider    *oidc.Provider
	keySet      *RateLimitedKeySet
	userInfoURL string

	ready atomic.Bool
}

// NewOIDCService creates an OIDCService for the given HTTPS issuer URL.
func NewOIDCService(issuer string, httpClient *http.Client, logger *slog.Logger, ksOpts ...KeySetOption) *OIDCService {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: oidcDiscoveryTimeout}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &OIDCService{
		issuer:     issuer,
		httpClient: httpClient,
		logger:     logger,
		ksOpts:     ksOpts,
	}
}

type discoveryClaims struct {
	JWKSURL     string `json:"jwks_uri"`
	UserInfoURL string `json:"userinfo_endpoint"`
}

// Init performs OIDC Discovery and warms the JWKS cache synchronously.
func (s *OIDCService) Init(ctx context.Context) error {
	initCtx, cancel := context.WithTimeout(ctx, oidcDiscoveryTimeout)
	defer cancel()

	clientCtx := oidc.ClientContext(initCtx, s.httpClient)
	provider, err := oidc.NewProvider(clientCtx, s.issuer)
	if err != nil {
		return fmt.Errorf("oidc discovery for %q: %w", s.issuer, err)
	}

	var disc discoveryClaims
	if err := provider.Claims(&disc); err != nil {
		return fmt.Errorf("decode discovery claims: %w", err)
	}
	if err := requireHTTPSURL("jwks_uri", disc.JWKSURL); err != nil {
		return err
	}
	if disc.UserInfoURL != "" {
		if err := requireHTTPSURL("userinfo_endpoint", disc.UserInfoURL); err != nil {
			return err
		}
	}

	ks, err := NewRateLimitedKeySet(disc.JWKSURL, s.httpClient, s.ksOpts...)
	if err != nil {
		return err
	}
	if err := ks.Warm(initCtx); err != nil {
		return fmt.Errorf("initial jwks fetch: %w", err)
	}

	s.mu.Lock()
	s.provider = provider
	s.keySet = ks
	s.userInfoURL = disc.UserInfoURL
	s.mu.Unlock()
	s.ready.Store(true)

	s.logger.Info("oidc discovery initialized",
		"issuer", s.issuer,
		"jwks_uri", disc.JWKSURL,
	)
	return nil
}

// StartAsync runs initial OIDC discovery in the background with exponential backoff
// until it succeeds once or ctx is cancelled.
func (s *OIDCService) StartAsync(ctx context.Context) {
	go func() {
		delay := oidcRetryInitialDelay
		for {
			if err := s.Init(ctx); err == nil {
				return
			} else if ctx.Err() != nil {
				return
			} else {
				s.logger.Warn("oidc discovery failed; retrying", "issuer", s.issuer, "retry_in", delay.String(), "error", err)
			}

			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			delay = min(delay*2, oidcRetryMaxDelay)
		}
	}()
}

// IsReady reports whether initial OIDC discovery and JWKS warm have succeeded.
func (s *OIDCService) IsReady() bool {
	return s.ready.Load()
}

// ReadyCheck returns nil once initial OIDC discovery and JWKS warm have succeeded.
func (s *OIDCService) ReadyCheck(context.Context) error {
	if !s.ready.Load() {
		return ErrOIDCNotReady
	}
	return nil
}

// Provider returns the discovered *oidc.Provider, or nil if Init has not succeeded yet.
func (s *OIDCService) Provider() *oidc.Provider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.provider
}

// KeySet returns the rate-limited JWKS KeySet, or nil if Init has not succeeded yet.
func (s *OIDCService) KeySet() *RateLimitedKeySet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keySet
}

// UserInfoURL returns the discovered HTTPS userinfo endpoint, or "".
func (s *OIDCService) UserInfoURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.userInfoURL
}

func requireHTTPSURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("oidc discovery %s must be an https URL (got %q)", field, raw)
	}
	return nil
}
