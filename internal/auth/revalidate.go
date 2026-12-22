package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/store"
)

const (
	// RevalidationInterval is the fixed background identity revalidation cadence (§2.4).
	RevalidationInterval = time.Hour
	revalidationTimeout  = 15 * time.Second
)

// RevalidationStats holds Prometheus-scrapable identity revalidation counters and staleness count.
type RevalidationStats struct {
	Success      int64
	InvalidGrant int64
	GroupRemoved int64
	Errors       int64
	StaleUsers   int64
	// LaggingUsers counts users whose identity was last confirmed more than 2 h ago.
	LaggingUsers int64
}

// Revalidator periodically refreshes IdP tokens and userinfo for users with active app
// passwords or OAuth grants, disabling accounts on invalid_grant or required_group removal (§3.4).
type Revalidator struct {
	oidc          *OIDCService
	store         store.Store
	masterKey     *MasterKey
	appPasswords  *AppPasswordService
	clientID      string
	clientSecret  string
	requiredGroup string
	httpClient    *http.Client
	logger        *slog.Logger
	now           func() time.Time

	statSuccess      atomic.Int64
	statInvalidGrant atomic.Int64
	statGroupRemoved atomic.Int64
	statErrors       atomic.Int64
	statStaleUsers   atomic.Int64
	statLagging      atomic.Int64
}

// Stats returns a point-in-time snapshot of revalidation counters and stale user count.
func (r *Revalidator) Stats() RevalidationStats {
	return RevalidationStats{
		Success:      r.statSuccess.Load(),
		InvalidGrant: r.statInvalidGrant.Load(),
		GroupRemoved: r.statGroupRemoved.Load(),
		Errors:       r.statErrors.Load(),
		StaleUsers:   r.statStaleUsers.Load(),
		LaggingUsers: r.statLagging.Load(),
	}
}

// RevalidatorOption configures a Revalidator (primarily for tests).
type RevalidatorOption func(*Revalidator)

// WithRevalidatorClock overrides time.Now on the Revalidator.
func WithRevalidatorClock(fn func() time.Time) RevalidatorOption {
	return func(r *Revalidator) {
		r.now = fn
	}
}

// RevalidatorConfig holds dependencies and settings for NewRevalidator.
type RevalidatorConfig struct {
	OIDC          *OIDCService
	Store         store.Store
	MasterKey     *MasterKey
	AppPasswords  *AppPasswordService
	ClientID      string
	ClientSecret  string
	RequiredGroup string
	HTTPClient    *http.Client
	Logger        *slog.Logger
}

// NewRevalidator builds an identity revalidation job (§2.4).
func NewRevalidator(cfg RevalidatorConfig, opts ...RevalidatorOption) *Revalidator {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = NewHTTPClient(revalidationTimeout)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	r := &Revalidator{
		oidc:          cfg.OIDC,
		store:         cfg.Store,
		masterKey:     cfg.MasterKey,
		appPasswords:  cfg.AppPasswords,
		clientID:      cfg.ClientID,
		clientSecret:  cfg.ClientSecret,
		requiredGroup: cfg.RequiredGroup,
		httpClient:    httpClient,
		logger:        logger,
		now:           time.Now,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Run executes the hourly background identity revalidation loop until ctx is cancelled.
func (r *Revalidator) Run(ctx context.Context) {
	ticker := time.NewTicker(RevalidationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.RevalidateAll(ctx); err != nil && ctx.Err() == nil {
				r.logger.Warn("identity revalidation sweep finished with errors", "error", err)
			}
		}
	}
}

// RevalidateAll revalidates every enabled user who has at least one active app password.
func (r *Revalidator) RevalidateAll(ctx context.Context) error {
	if r.oidc.Provider() == nil {
		return ErrOIDCNotReady
	}
	now := r.now().UTC()
	users, err := r.store.ListUsersWithActiveAppTokens(ctx, now)
	if err != nil {
		return fmt.Errorf("list users for revalidation: %w", err)
	}

	var (
		errs         []error
		staleCount   int64
		laggingCount int64
	)
	for _, u := range users {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if err := r.RevalidateUser(ctx, u); err != nil {
			errs = append(errs, fmt.Errorf("user %s: %w", u.ID, err))
			if u.IdentityValidatedAt == nil || now.Sub(*u.IdentityValidatedAt) > IdentityStaleAfter {
				staleCount++
			}
		} else if len(u.RefreshTokenEnc) == 0 && (u.IdentityValidatedAt == nil || now.Sub(*u.IdentityValidatedAt) > IdentityStaleAfter) {
			staleCount++
		}
	}
	// Re-read validation times after this sweep's refreshes to report who is still lagging.
	if refreshed, err := r.store.ListUsersWithActiveAppTokens(ctx, now); err == nil {
		for _, u := range refreshed {
			if u.IdentityValidatedAt == nil || r.now().UTC().Sub(*u.IdentityValidatedAt) > stalenessWarningAfter {
				laggingCount++
			}
		}
	}
	r.statStaleUsers.Store(staleCount)
	r.statLagging.Store(laggingCount)
	return errors.Join(errs...)
}

// RevalidateUser refreshes a single user's IdP session and groups snapshot.
func (r *Revalidator) RevalidateUser(ctx context.Context, u *store.User) error {
	provider := r.oidc.Provider()
	if provider == nil {
		return ErrOIDCNotReady
	}
	if len(u.RefreshTokenEnc) == 0 {
		// No refresh token available; identity_validated_at will fail closed after 24 h.
		return nil
	}

	refreshToken, encCurrent, err := r.masterKey.DecryptRefreshToken(u.ID, u.RefreshTokenEnc)
	if err != nil {
		audit.Warn(ctx, r.logger, audit.EventRevalidationError, "user_id", u.ID, "stage", "decrypt_refresh_token")
		return err
	}

	oauthCfg := oauth2.Config{
		ClientID:     r.clientID,
		ClientSecret: r.clientSecret,
		Endpoint:     provider.Endpoint(),
	}

	reqCtx, cancel := context.WithTimeout(ctx, revalidationTimeout)
	defer cancel()
	reqCtx = context.WithValue(reqCtx, oauth2.HTTPClient, r.httpClient)

	tok, err := oauthCfg.TokenSource(reqCtx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		if isInvalidGrant(err) {
			r.statInvalidGrant.Add(1)
			audit.Log(ctx, r.logger, audit.EventRevalidationInvalidGrant, "user_id", u.ID)
			return r.disableUser(ctx, u.ID)
		}
		if isAccessDenied(err) {
			// The IdP refused the refresh for this user (Pocket ID: user no longer in the
			// client's allowed groups), which is an explicit removal, not an outage.
			r.statGroupRemoved.Add(1)
			audit.Log(ctx, r.logger, audit.EventRevalidationGroupRemoved, "user_id", u.ID, "idp_error", "access_denied")
			return r.disableUser(ctx, u.ID)
		}
		r.statErrors.Add(1)
		// Transient IdP outage: do not disable; 24 h staleness check fails closed if outage persists.
		audit.Warn(ctx, r.logger, audit.EventRevalidationError, "user_id", u.ID, "error", err)
		return err
	}

	// Persist a rotated refresh token before anything else can fail: the IdP has already
	// consumed the old one, and presenting it again is reuse, which revokes the grant
	// (Pocket ID, authentik) and so disables the user at the next sweep. An unrotated token
	// is re-encrypted if it is still a legacy ciphertext or sealed under the previous key.
	newRT := tok.RefreshToken
	if newRT == "" {
		newRT = refreshToken
	}
	if newRT != refreshToken || !encCurrent {
		encRT, err := r.masterKey.EncryptRefreshToken(u.ID, newRT)
		if err == nil {
			err = r.store.SetUserRefreshToken(ctx, u.ID, encRT)
		}
		if err != nil {
			r.statErrors.Add(1)
			audit.Warn(ctx, r.logger, audit.EventRevalidationError, "user_id", u.ID, "stage", "store_refresh_token", "error", err)
			return fmt.Errorf("store rotated refresh token: %w", err)
		}
	}

	groups, err := r.refreshedGroups(reqCtx, tok, u)
	if err != nil {
		r.statErrors.Add(1)
		audit.Warn(ctx, r.logger, audit.EventRevalidationUserInfoError, "user_id", u.ID, "error", err)
		return err
	}

	if r.requiredGroup != "" && !slices.Contains(groups, r.requiredGroup) {
		r.statGroupRemoved.Add(1)
		audit.Log(ctx, r.logger, audit.EventRevalidationGroupRemoved, "user_id", u.ID)
		return r.disableUser(ctx, u.ID)
	}

	if err := r.store.UpdateUserIdentity(ctx, u.ID, groups, r.now().UTC(), nil); err != nil {
		r.statErrors.Add(1)
		return err
	}
	if r.appPasswords != nil {
		r.appPasswords.InvalidateUser(u.ID)
	}
	r.statSuccess.Add(1)
	audit.Log(ctx, r.logger, audit.EventRevalidationSuccess, "user_id", u.ID)
	return nil
}

func (r *Revalidator) disableUser(ctx context.Context, userID string) error {
	if err := r.store.SetUserDisabled(ctx, userID, true); err != nil {
		return err
	}
	if r.appPasswords != nil {
		r.appPasswords.InvalidateUser(userID)
	}
	return nil
}

// errGroupsUnavailable means neither the refreshed ID token nor userinfo carried a groups
// claim, so group membership cannot be confirmed (it is not evidence of removal).
var errGroupsUnavailable = errors.New("identity provider returned no groups claim on refresh")

// refreshedGroups returns the user's groups from the same sources as login (§3.4, §7): the
// verified refreshed ID token's groups claim, otherwise userinfo. When neither carries the
// claim and there is something to confirm (required_group or existing group-based access),
// revalidation fails so the 24 h staleness window applies instead of a false offboarding.
func (r *Revalidator) refreshedGroups(ctx context.Context, tok *oauth2.Token, u *store.User) ([]string, error) {
	if rawIDToken, _ := tok.Extra("id_token").(string); rawIDToken != "" {
		groups, ok, err := r.idTokenGroups(ctx, rawIDToken, u.Subject)
		if err != nil {
			return nil, err
		}
		if ok {
			return groups, nil
		}
	}
	groups, ok, err := r.fetchGroups(ctx, tok.AccessToken, u.Subject)
	if err != nil {
		return nil, err
	}
	if ok {
		return groups, nil
	}
	if r.requiredGroup == "" && len(u.GroupsSnapshot) == 0 {
		return []string{}, nil
	}
	return nil, errGroupsUnavailable
}

// idTokenGroups verifies an ID token returned by a refresh (OIDC Core §12.2: same issuer,
// audience, and subject) and returns its groups claim, reporting whether the claim was present.
func (r *Revalidator) idTokenGroups(ctx context.Context, rawIDToken, expectedSub string) ([]string, bool, error) {
	ks := r.oidc.KeySet()
	if ks == nil {
		return nil, false, ErrOIDCNotReady
	}
	verifier := oidc.NewVerifier(r.oidc.issuer, ks, &oidc.Config{
		ClientID:             r.clientID,
		SupportedSigningAlgs: allowedOIDCSigningAlgs(),
		Now:                  r.now,
	})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, false, fmt.Errorf("verify refreshed id_token: %w", err)
	}
	if idToken.Subject != expectedSub {
		return nil, false, errors.New("refreshed id_token subject mismatch")
	}
	var claims struct {
		Groups *[]string `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, false, fmt.Errorf("decode refreshed id_token claims: %w", err)
	}
	if claims.Groups == nil {
		return nil, false, nil
	}
	return nonNilGroups(*claims.Groups), true, nil
}

func nonNilGroups(groups []string) []string {
	if groups == nil {
		return []string{}
	}
	return groups
}

// fetchGroups returns the userinfo groups claim, reporting whether the claim was present.
func (r *Revalidator) fetchGroups(ctx context.Context, accessToken, expectedSub string) ([]string, bool, error) {
	uiURL := r.oidc.UserInfoURL()
	if uiURL == "" {
		return nil, false, nil
	}
	if _, err := url.Parse(uiURL); err != nil {
		return nil, false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uiURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, false, fmt.Errorf("userinfo status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > maxUserInfoBytes {
		return nil, false, errors.New("userinfo response exceeded limit")
	}

	var ui struct {
		Subject string    `json:"sub"`
		Groups  *[]string `json:"groups"`
	}
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, false, err
	}
	// OIDC Core §5.3.2: sub is always returned and MUST match the ID token's subject.
	if ui.Subject != expectedSub {
		return nil, false, errors.New("userinfo subject missing or mismatched")
	}
	if ui.Groups == nil {
		return nil, false, nil
	}
	return nonNilGroups(*ui.Groups), true, nil
}

// isAccessDenied reports whether the token endpoint answered with error=access_denied.
func isAccessDenied(err error) bool {
	rErr, ok := errors.AsType[*oauth2.RetrieveError](err)
	return ok && rErr.ErrorCode == "access_denied"
}

func isInvalidGrant(err error) bool {
	if rErr, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		if strings.EqualFold(rErr.ErrorCode, "invalid_grant") {
			return true
		}
		if strings.Contains(strings.ToLower(string(rErr.Body)), "invalid_grant") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "invalid_grant")
}
