package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// DefaultMinJWKSRefreshInterval limits unknown-kid JWKS refetches to at most once per minute (§2.1).
	DefaultMinJWKSRefreshInterval = time.Minute
	maxJWKSBodyBytes              = 1 << 20 // 1 MiB
	jwksFetchTimeout              = 10 * time.Second
)

// AllowedSignatureAlgorithms pins the asymmetric JWS algorithms accepted for IdP ID tokens. It
// covers every key type Pocket ID can sign with (RSA and ECDSA at all SHA-2 sizes, Ed25519) and
// explicitly excludes "none" and symmetric HS* algorithms.
var AllowedSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.EdDSA,
}

var (
	// ErrUnknownKey is returned when no cached JWK verifies a token and refetching is rate-limited or still lacks the key.
	ErrUnknownKey = errors.New("auth: unknown signing key")
	// ErrJWKSUnavailable is returned when fetching the upstream JWKS fails.
	ErrJWKSUnavailable = errors.New("auth: jwks fetch failed")
)

type jwksFetchCall struct {
	done chan struct{}
	err  error
}

// RateLimitedKeySet caches a remote HTTPS JWKS in memory, coalesces concurrent refreshes,
// and limits refetches triggered by unknown kids to at most once per minRefreshInterval.
type RateLimitedKeySet struct {
	jwksURL            string
	httpClient         *http.Client
	minRefreshInterval time.Duration
	now                func() time.Time

	mu        sync.RWMutex
	keys      jose.JSONWebKeySet
	lastFetch time.Time
	inFlight  *jwksFetchCall

	rateLimitedRefetches atomic.Int64
	fetchErrors          atomic.Int64
}

// KeySetOption customizes a RateLimitedKeySet (primarily for tests).
type KeySetOption func(*RateLimitedKeySet)

// WithMinRefreshInterval overrides the 1-minute minimum interval between JWKS refetches.
func WithMinRefreshInterval(d time.Duration) KeySetOption {
	return func(k *RateLimitedKeySet) {
		k.minRefreshInterval = d
	}
}

// WithClock overrides time.Now on the KeySet (for deterministic unit tests).
func WithClock(fn func() time.Time) KeySetOption {
	return func(k *RateLimitedKeySet) {
		k.now = fn
	}
}

// NewRateLimitedKeySet constructs a RateLimitedKeySet for an HTTPS JWKS endpoint.
func NewRateLimitedKeySet(jwksURL string, httpClient *http.Client, opts ...KeySetOption) (*RateLimitedKeySet, error) {
	u, err := url.Parse(jwksURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("jwks_uri must be a valid https URL (got %q)", jwksURL)
	}
	if httpClient == nil {
		httpClient = NewHTTPClient(jwksFetchTimeout)
	}
	ks := &RateLimitedKeySet{
		jwksURL:            jwksURL,
		httpClient:         httpClient,
		minRefreshInterval: DefaultMinJWKSRefreshInterval,
		now:                time.Now,
	}
	for _, opt := range opts {
		opt(ks)
	}
	return ks, nil
}

// Warm performs the initial JWKS fetch during startup.
func (k *RateLimitedKeySet) Warm(ctx context.Context) error {
	return k.refresh(ctx, true)
}

// RateLimitedRefetches returns the number of unknown-kid refresh attempts suppressed by the rate limit.
func (k *RateLimitedKeySet) RateLimitedRefetches() int64 {
	return k.rateLimitedRefetches.Load()
}

// FetchErrors returns the cumulative number of failed JWKS fetches.
func (k *RateLimitedKeySet) FetchErrors() int64 {
	return k.fetchErrors.Load()
}

// VerifySignature verifies a JWS compact serialization against cached JWKS keys,
// enforcing AllowedSignatureAlgorithms and rate-limiting unknown-kid refreshes.
func (k *RateLimitedKeySet) VerifySignature(ctx context.Context, rawJWT string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(rawJWT, AllowedSignatureAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return k.verifyParsed(ctx, jws)
}

func (k *RateLimitedKeySet) verifyParsed(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: expected exactly 1 signature", ErrInvalidToken)
	}
	hdr := jws.Signatures[0].Header

	if payload, ok := k.verifyWithCached(jws, hdr); ok {
		return payload, nil
	}

	// Cache miss (unknown kid or rotated key): refresh at most once per minRefreshInterval.
	if err := k.refresh(ctx, false); err != nil {
		return nil, err
	}

	if payload, ok := k.verifyWithCached(jws, hdr); ok {
		return payload, nil
	}
	return nil, ErrUnknownKey
}

func (k *RateLimitedKeySet) verifyWithCached(jws *jose.JSONWebSignature, hdr jose.Header) ([]byte, bool) {
	k.mu.RLock()
	keys := k.keys.Keys
	k.mu.RUnlock()

	for i := range keys {
		jwk := &keys[i]
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		if hdr.KeyID != "" && jwk.KeyID != hdr.KeyID {
			continue
		}
		if jwk.Algorithm != "" && jwk.Algorithm != hdr.Algorithm {
			continue
		}
		if payload, err := jws.Verify(jwk.Key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

func (k *RateLimitedKeySet) refresh(ctx context.Context, force bool) error {
	k.mu.Lock()
	if call := k.inFlight; call != nil {
		k.mu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !force && !k.lastFetch.IsZero() && k.now().Sub(k.lastFetch) < k.minRefreshInterval {
		k.mu.Unlock()
		k.rateLimitedRefetches.Add(1)
		return ErrUnknownKey
	}

	call := &jwksFetchCall{done: make(chan struct{})}
	k.inFlight = call
	k.mu.Unlock()

	keys, fetchErr := k.fetchJWKS(ctx)

	k.mu.Lock()
	// Record fetch attempt timestamp even on error so an attacker cannot amplify
	// unknown-kid requests during an IdP outage either.
	k.lastFetch = k.now()
	if fetchErr == nil {
		k.keys = keys
	} else {
		k.fetchErrors.Add(1)
	}
	k.inFlight = nil
	call.err = fetchErr
	close(call.done)
	k.mu.Unlock()

	return fetchErr
}

func (k *RateLimitedKeySet) fetchJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, k.jwksURL, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: build request: %w", ErrJWKSUnavailable, err)
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")

	resp, err := k.httpClient.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: %w", ErrJWKSUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: unexpected status %d", ErrJWKSUnavailable, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: read body: %w", ErrJWKSUnavailable, err)
	}
	if len(body) > maxJWKSBodyBytes {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: response exceeded 1 MiB limit", ErrJWKSUnavailable)
	}

	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(body, &jwks); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: decode jwks: %w", ErrJWKSUnavailable, err)
	}
	return jwks, nil
}
