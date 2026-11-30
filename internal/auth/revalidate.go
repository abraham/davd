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
}

// Revalidator periodically refreshes IdP tokens and userinfo for users with active
// app passwords, disabling accounts on invalid_grant or required_group removal (§2.4).
type Revalidator struct {
	oidc          *OIDCService
	store         store.Store
	masterKey     *MasterKey
	appPasswords  *AppPasswordService
	bearer        *BearerAuthenticator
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
}

// Stats returns a point-in-time snapshot of revalidation counters and stale user count.
func (r *Revalidator) Stats() RevalidationStats {
	return RevalidationStats{
		Success:      r.statSuccess.Load(),
		InvalidGrant: r.statInvalidGrant.Load(),
		GroupRemoved: r.statGroupRemoved.Load(),
		Errors:       r.statErrors.Load(),
		StaleUsers:   r.statStaleUsers.Load(),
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

// NewRevalidator builds an identity revalidation job (§2.4).
func NewRevalidator(
	oidcSvc *OIDCService,
	st store.Store,
	mk *MasterKey,
	appPasswords *AppPasswordService,
	bearer *BearerAuthenticator,
	clientID, clientSecret, requiredGroup string,
	httpClient *http.Client,
	logger *slog.Logger,
	opts ...RevalidatorOption,
) *Revalidator {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: revalidationTimeout}
	}
	if logger == nil {
		logger = slog.Default()
	}
	r := &Revalidator{
		oidc:          oidcSvc,
		store:         st,
		masterKey:     mk,
		appPasswords:  appPasswords,
		bearer:        bearer,
		clientID:      clientID,
		clientSecret:  clientSecret,
		requiredGroup: requiredGroup,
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
	users, err := r.store.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("list users for revalidation: %w", err)
	}

	now := r.now().UTC()
	var (
		errs       []error
		staleCount int64
	)
	for _, u := range users {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if u.Disabled || u.DeletedAt != nil {
			continue
		}
		tokens, err := r.store.ListUserAppTokens(ctx, u.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		hasActive := false
		for _, tok := range tokens {
			if tok.RevokedAt == nil && now.Before(tok.ExpiresAt) {
				hasActive = true
				break
			}
		}
		if !hasActive {
			continue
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
	r.statStaleUsers.Store(staleCount)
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
		r.logger.Warn("cannot decrypt refresh token for revalidation", "audit", true, "user_id", u.ID)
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
			r.logger.Info("identity revalidation received invalid_grant; disabling user",
				"audit", true,
				"event", "revalidation_invalid_grant",
				"user_id", u.ID,
			)
			return r.disableUser(ctx, u.ID)
		}
		r.statErrors.Add(1)
		// Transient IdP outage: do not disable; 24 h staleness check fails closed if outage persists.
		r.logger.Warn("identity revalidation token refresh failed",
			"audit", true,
			"event", "revalidation_error",
			"user_id", u.ID,
			"error", err,
		)
		return err
	}

	groups, err := r.fetchGroups(reqCtx, tok.AccessToken, u.Subject)
	if err != nil {
		r.statErrors.Add(1)
		r.logger.Warn("identity revalidation userinfo failed",
			"audit", true,
			"event", "revalidation_userinfo_error",
			"user_id", u.ID,
			"error", err,
		)
		return err
	}

	if r.requiredGroup != "" && !slices.Contains(groups, r.requiredGroup) {
		r.statGroupRemoved.Add(1)
		r.logger.Info("user no longer in required_group after revalidation; disabling user",
			"audit", true,
			"event", "revalidation_group_removed",
			"user_id", u.ID,
		)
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
	r.logger.Info("identity revalidated",
		"audit", true,
		"event", "revalidation_success",
		"user_id", u.ID,
	)
	return nil
}

func (r *Revalidator) disableUser(ctx context.Context, userID string) error {
	if err := r.store.SetUserDisabled(ctx, userID, true); err != nil {
		return err
	}
	if r.appPasswords != nil {
		r.appPasswords.InvalidateUser(userID)
	}
	if r.bearer != nil {
		r.bearer.InvalidateUserStatus(userID)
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
	var rErr *oauth2.RetrieveError
	if errors.As(err, &rErr) {
		if strings.EqualFold(rErr.ErrorCode, "invalid_grant") {
			return true
		}
		if strings.Contains(strings.ToLower(string(rErr.Body)), "invalid_grant") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "invalid_grant")
}
