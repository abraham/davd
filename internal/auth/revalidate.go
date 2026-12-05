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

	refreshToken, err := r.masterKey.DecryptRefreshToken(u.RefreshTokenEnc)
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
		r.statErrors.Add(1)
		// Transient IdP outage: do not disable; 24 h staleness check fails closed if outage persists.
		audit.Warn(ctx, r.logger, audit.EventRevalidationError, "user_id", u.ID, "error", err)
		return err
	}

	groups, err := r.fetchGroups(reqCtx, tok.AccessToken, u.Subject)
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

	var encRT []byte
	if tok.RefreshToken != "" && tok.RefreshToken != refreshToken {
		encRT, err = r.masterKey.EncryptRefreshToken(tok.RefreshToken)
		if err != nil {
			r.statErrors.Add(1)
			return fmt.Errorf("encrypt rotated refresh token: %w", err)
		}
	}

	if err := r.store.UpdateUserIdentity(ctx, u.ID, groups, r.now().UTC(), encRT); err != nil {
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

func (r *Revalidator) fetchGroups(ctx context.Context, accessToken, expectedSub string) ([]string, error) {
	uiURL := r.oidc.UserInfoURL()
	if uiURL == "" {
		return []string{}, nil
	}
	if _, err := url.Parse(uiURL); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("userinfo status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxUserInfoBytes {
		return nil, errors.New("userinfo response exceeded limit")
	}

	var ui struct {
		Subject string   `json:"sub"`
		Groups  []string `json:"groups"`
	}
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, err
	}
	if ui.Subject != "" && ui.Subject != expectedSub {
		return nil, errors.New("userinfo subject mismatch")
	}
	if ui.Groups == nil {
		return []string{}, nil
	}
	return ui.Groups, nil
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
