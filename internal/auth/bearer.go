package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/golang-lru/v2/expirable"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/store"
)

const (
	// ClockSkew is the fixed clock-skew allowance for exp, nbf, and iat checks (§2.1).
	ClockSkew = 30 * time.Second

	userStatusCacheSize = 4096
	userStatusCacheTTL  = 15 * time.Second
	userInfoCacheSize   = 4096
	userInfoCacheMaxTTL = time.Hour
	userInfoTimeout     = 10 * time.Second
	maxUserInfoBytes    = 256 << 10 // 256 KiB
	maxBearerTokenLen   = 16 << 10  // 16 KiB
)

var (
	// ErrInvalidToken indicates a malformed, expired, untrusted, or rejected bearer JWT.
	ErrInvalidToken = errors.New("auth: invalid bearer token")
	// ErrForbidden indicates a valid token whose user is disabled or lacks required_group.
	ErrForbidden = errors.New("auth: forbidden")
)

type userStatusEntry struct {
	disabled    bool
	displayName string
	email       string
	epoch       int64
}

type userInfoEntry struct {
	groups      []string
	displayName string
	email       string
	exp         time.Time
}

// BearerAuthenticator validates OIDC JWT access tokens per §2.1 & §5.
type BearerAuthenticator struct {
	oidc          *OIDCService
	store         store.Store
	issuer        string
	clientID      string
	requiredGroup string
	httpClient    *http.Client
	now           func() time.Time

	statusCache   *expirable.LRU[string, userStatusEntry]
	userInfoCache *expirable.LRU[[32]byte, userInfoEntry]
	authEpoch     atomic.Int64
}

// BearerOption customizes a BearerAuthenticator (primarily for tests).
type BearerOption func(*BearerAuthenticator)

// WithBearerClock overrides time.Now on the BearerAuthenticator.
func WithBearerClock(fn func() time.Time) BearerOption {
	return func(b *BearerAuthenticator) {
		b.now = fn
	}
}

// WithUserStatusCacheTTL overrides the disabled-flag cache TTL.
func WithUserStatusCacheTTL(ttl time.Duration) BearerOption {
	return func(b *BearerAuthenticator) {
		b.statusCache = expirable.NewLRU[string, userStatusEntry](userStatusCacheSize, nil, ttl)
	}
}

// BearerConfig holds dependencies and settings for NewBearerAuthenticator.
type BearerConfig struct {
	OIDC          *OIDCService
	Store         store.Store
	Issuer        string
	ClientID      string
	RequiredGroup string
	HTTPClient    *http.Client
}

// NewBearerAuthenticator constructs a strict OIDC Bearer JWT validator.
func NewBearerAuthenticator(cfg BearerConfig, opts ...BearerOption) *BearerAuthenticator {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = NewHTTPClient(userInfoTimeout)
	}
	b := &BearerAuthenticator{
		oidc:          cfg.OIDC,
		store:         cfg.Store,
		issuer:        cfg.Issuer,
		clientID:      cfg.ClientID,
		requiredGroup: cfg.RequiredGroup,
		httpClient:    httpClient,
		now:           time.Now,
		statusCache:   expirable.NewLRU[string, userStatusEntry](userStatusCacheSize, nil, userStatusCacheTTL),
		userInfoCache: expirable.NewLRU[[32]byte, userInfoEntry](userInfoCacheSize, nil, userInfoCacheMaxTTL),
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// InvalidateUserStatus immediately evicts a user from the short-TTL disabled-status cache.
func (b *BearerAuthenticator) InvalidateUserStatus(userID string) {
	b.statusCache.Remove(userID)
}

// ObserveAuthEpoch records the store's latest auth epoch; cached statuses loaded under an
// older epoch are re-read from the store, picking up changes made by other processes.
func (b *BearerAuthenticator) ObserveAuthEpoch(epoch int64) {
	b.authEpoch.Store(epoch)
}

// Authenticate validates a raw JWT access token and returns the authenticated Principal.
func (b *BearerAuthenticator) Authenticate(ctx context.Context, rawToken string) (*authz.Principal, error) {
	if rawToken == "" || len(rawToken) > maxBearerTokenLen {
		return nil, ErrInvalidToken
	}

	ks := b.oidc.KeySet()
	if ks == nil {
		return nil, ErrOIDCNotReady
	}

	// 1. Parse JWS with strict asymmetric algorithm allowlist and check JOSE typ header.
	jws, err := jose.ParseSignedCompact(rawToken, AllowedSignatureAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: multiple signatures not allowed", ErrInvalidToken)
	}
	if !isAllowedAccessTokenTyp(jws.Signatures[0].Header) {
		return nil, fmt.Errorf("%w: disallowed typ header", ErrInvalidToken)
	}

	// 2. Verify cryptographic signature against rate-limited cached JWKS.
	payload, err := ks.verifyParsed(ctx, jws)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	// 3. Parse claims and enforce strict access-token rules.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(payload, &rawMap); err != nil {
		return nil, fmt.Errorf("%w: malformed claims JSON", ErrInvalidToken)
	}
	// Reject any token carrying a nonce claim so portal ID tokens can never be replayed as bearer tokens (§2.1).
	if _, hasNonce := rawMap["nonce"]; hasNonce {
		return nil, fmt.Errorf("%w: nonce-bearing token rejected", ErrInvalidToken)
	}

	var claims jwtClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: decode claims: %w", ErrInvalidToken, err)
	}

	if claims.Issuer != b.issuer {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, fmt.Errorf("%w: missing sub", ErrInvalidToken)
	}
	if !slices.Contains(claims.Audience, b.clientID) {
		return nil, fmt.Errorf("%w: audience does not contain client_id", ErrInvalidToken)
	}

	now := b.now().UTC()
	if claims.Expiry == nil {
		return nil, fmt.Errorf("%w: missing exp", ErrInvalidToken)
	}
	expTime := time.Unix(*claims.Expiry, 0).UTC()
	if now.After(expTime.Add(ClockSkew)) {
		return nil, fmt.Errorf("%w: token expired", ErrInvalidToken)
	}
	if claims.NotBefore != nil {
		nbfTime := time.Unix(*claims.NotBefore, 0).UTC()
		if now.Add(ClockSkew).Before(nbfTime) {
			return nil, fmt.Errorf("%w: token not yet valid", ErrInvalidToken)
		}
	}
	if claims.IssuedAt != nil {
		iatTime := time.Unix(*claims.IssuedAt, 0).UTC()
		if iatTime.After(now.Add(ClockSkew)) {
			return nil, fmt.Errorf("%w: token issued in the future", ErrInvalidToken)
		}
	}

	displayName := firstNonEmpty(claims.Name, claims.PreferredUsername, claims.Email, claims.Subject)
	email := claims.Email

	// 4. Read groups from standard "groups" claim; if absent, fetch from userinfo and cache until exp.
	var groups []string
	if rawGroups, hasGroups := rawMap["groups"]; hasGroups {
		if err := json.Unmarshal(rawGroups, &groups); err != nil {
			return nil, fmt.Errorf("%w: invalid groups claim", ErrInvalidToken)
		}
	} else {
		ui, err := b.fetchUserInfoCached(ctx, rawToken, claims.Subject, expTime, now)
		if err != nil {
			return nil, err
		}
		groups = ui.groups
		if displayName == claims.Subject && ui.displayName != "" {
			displayName = ui.displayName
		}
		if email == "" && ui.email != "" {
			email = ui.email
		}
	}

	// 5. Enforce required_group if configured.
	if b.requiredGroup != "" && !slices.Contains(groups, b.requiredGroup) {
		return nil, ErrForbidden
	}

	// 6. Check per-request disabled status (short-TTL cached) and JIT-provision on first sight.
	userID := store.CanonicalUserID(b.issuer, claims.Subject)
	epoch := b.authEpoch.Load()
	if entry, ok := b.statusCache.Get(userID); ok && entry.epoch == epoch {
		if entry.disabled {
			return nil, ErrForbidden
		}
		b.store.RecordUserSeen(userID, now)
		if entry.displayName != "" {
			displayName = entry.displayName
		}
		if entry.email != "" {
			email = entry.email
		}
	} else {
		u, err := b.store.EnsureUser(ctx, store.UserIdentity{
			Issuer:      b.issuer,
			Subject:     claims.Subject,
			DisplayName: displayName,
			Email:       email,
		})
		if err != nil {
			return nil, fmt.Errorf("provision bearer user: %w", err)
		}
		b.statusCache.Add(userID, userStatusEntry{
			disabled:    u.Disabled,
			displayName: u.DisplayName,
			email:       u.Email,
			epoch:       epoch,
		})
		if u.Disabled {
			return nil, ErrForbidden
		}
		displayName = u.DisplayName
		email = u.Email
	}

	return &authz.Principal{
		UserID:      userID,
		Issuer:      b.issuer,
		Subject:     claims.Subject,
		DisplayName: displayName,
		Email:       email,
		Groups:      slices.Clone(groups),
		AuthMethod:  "oidc_bearer",
	}, nil
}

func (b *BearerAuthenticator) fetchUserInfoCached(ctx context.Context, rawToken, expectedSub string, exp, now time.Time) (userInfoEntry, error) {
	tokenHash := sha256.Sum256([]byte(rawToken))
	if cached, ok := b.userInfoCache.Get(tokenHash); ok && now.Before(cached.exp) {
		return cached, nil
	}

	uiURL := b.oidc.UserInfoURL()
	if uiURL == "" {
		return userInfoEntry{}, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, userInfoTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, uiURL, nil)
	if err != nil {
		return userInfoEntry{}, fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+rawToken)
	req.Header.Set("Accept", "application/json")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return userInfoEntry{}, fmt.Errorf("%w: userinfo request failed: %w", ErrInvalidToken, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return userInfoEntry{}, fmt.Errorf("%w: userinfo rejected token (%d)", ErrInvalidToken, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return userInfoEntry{}, fmt.Errorf("userinfo unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoBytes+1))
	if err != nil {
		return userInfoEntry{}, fmt.Errorf("read userinfo: %w", err)
	}
	if len(body) > maxUserInfoBytes {
		return userInfoEntry{}, fmt.Errorf("userinfo response exceeded limit")
	}

	var ui struct {
		Subject           string   `json:"sub"`
		Name              string   `json:"name"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
	}
	if err := json.Unmarshal(body, &ui); err != nil {
		return userInfoEntry{}, fmt.Errorf("decode userinfo: %w", err)
	}
	if ui.Subject != "" && ui.Subject != expectedSub {
		return userInfoEntry{}, fmt.Errorf("%w: userinfo sub mismatch", ErrInvalidToken)
	}

	entry := userInfoEntry{
		groups:      ui.Groups,
		displayName: firstNonEmpty(ui.Name, ui.PreferredUsername, ui.Email),
		email:       ui.Email,
		exp:         exp,
	}
	b.userInfoCache.Add(tokenHash, entry)
	return entry, nil
}

func isAllowedAccessTokenTyp(hdr jose.Header) bool {
	raw, ok := hdr.ExtraHeaders[jose.HeaderType]
	if !ok || raw == nil {
		return true
	}
	typ, ok := raw.(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "", "jwt", "at+jwt", "application/at+jwt":
		return true
	default:
		return false
	}
}

type jwtClaims struct {
	Issuer            string      `json:"iss"`
	Subject           string      `json:"sub"`
	Audience          audienceSet `json:"aud"`
	Expiry            *int64      `json:"exp"`
	NotBefore         *int64      `json:"nbf"`
	IssuedAt          *int64      `json:"iat"`
	Name              string      `json:"name"`
	PreferredUsername string      `json:"preferred_username"`
	Email             string      `json:"email"`
}

// audienceSet unmarshals RFC 7519 "aud" as either a single JSON string or an array of strings.
type audienceSet []string

func (a *audienceSet) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = multi
		return nil
	}
	return fmt.Errorf("invalid aud claim")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
