package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
	"github.com/gorilla/securecookie"
	"golang.org/x/oauth2"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
	"github.com/abraham/davd/internal/ui"
)

const (
	sessionCookieName = "__Host-davd-session"
	loginCookieName   = "__Host-davd-login"
	flashCookieName   = "__Host-davd-flash"

	// SessionLifetime is the fixed 8-hour portal session cookie lifetime (§4.5).
	SessionLifetime = 8 * time.Hour
	// StepUpMaxAge requires an interactive login within the last 10 minutes before minting (§2.2).
	StepUpMaxAge = 10 * time.Minute
	// loginStateLifetime caps the OIDC PKCE login state cookie.
	loginStateLifetime = 10 * time.Minute
	// flashLifetime caps the one-time minted token display cookie.
	flashLifetime = 5 * time.Minute
	// maxPortalFormBytes caps POST form bodies submitted to the browser portal.
	maxPortalFormBytes = 64 << 10 // 64 KiB
	// maxLoginReturnBytes bounds the return path stored in the login state cookie so the
	// encrypted cookie stays under the 4096-byte browser/securecookie limit.
	maxLoginReturnBytes = 1600
)

// oidcBrowserScopes are the fixed scopes of every portal login. Pocket ID (and Dex) release the
// groups claim only when the groups scope is requested; providers that do not know it ignore it.
var oidcBrowserScopes = []string{oidc.ScopeOpenID, "profile", "email", "groups", oidc.ScopeOfflineAccess}

type sessionCookie struct {
	UserID    string `json:"u"`
	AuthTime  int64  `json:"a"`
	IssuedAt  int64  `json:"i"`
	ExpiresAt int64  `json:"e"`
}

type loginStateCookie struct {
	State        string `json:"s"`
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v"`
	ReturnTo     string `json:"r"`
	StepUp       bool   `json:"su,omitempty"`
	ExpiresAt    int64  `json:"e"`
}

type flashCookie struct {
	MintedName      string `json:"mn,omitempty"`
	MintedPlaintext string `json:"mp,omitempty"`
	MintedDAVURL    string `json:"mu,omitempty"`
	MintedReadOnly  bool   `json:"mr,omitempty"`
	ErrorMessage    string `json:"err,omitempty"`
	ExpiresAt       int64  `json:"e"`
}

// PortalHandler serves /_/login, /_/callback, /_/logout, /_/account, /_/vaults/*,
// token mint/revoke, and /_/static/* with OIDC Authorization Code + PKCE (S256),
// encrypted __Host- cookies, strict CSP/no-store headers, and stdlib
// http.CrossOriginProtection CSRF defense (§2.2, §4.5).
type PortalHandler struct {
	publicURL     *url.URL
	oidc          *OIDCService
	store         store.Store
	localStore    *storage.LocalStore
	quotaMgr      *storage.QuotaManager
	shares        []config.ShareConfig
	masterKey     *MasterKey
	appPasswords  *AppPasswordService
	clientID      string
	clientSecret  string
	requiredGroup string
	defaultQuota  int64
	httpClient    *http.Client
	logger        *slog.Logger
	now           func() time.Time
	metrics       AuthMetricsRecorder

	failureLimiter *AuthFailureLimiter

	cookies *securecookie.SecureCookie // active key: encodes and decodes
	// cookieDecoders is cookies followed by a codec for the previous master key (if
	// retained), so cookies issued before a routine rotation stay readable.
	cookieDecoders []securecookie.Codec
	router         chi.Router
}

// PortalOption configures a PortalHandler (primarily for tests).
type PortalOption func(*PortalHandler)

// WithPortalClock overrides time.Now on the PortalHandler.
func WithPortalClock(fn func() time.Time) PortalOption {
	return func(p *PortalHandler) {
		p.now = fn
	}
}

// WithPortalAuthMetrics attaches an AuthMetricsRecorder for portal session login metrics.
func WithPortalAuthMetrics(m AuthMetricsRecorder) PortalOption {
	return func(p *PortalHandler) {
		p.metrics = m
	}
}

func (p *PortalHandler) recordSessionAuth(outcome string) {
	if p.metrics != nil {
		p.metrics.RecordAuth(MethodSession, outcome)
	}
}

// PortalConfig holds dependencies and settings for NewPortalHandler.
type PortalConfig struct {
	PublicURL     *url.URL
	OIDC          *OIDCService
	Store         store.Store
	LocalStore    *storage.LocalStore
	QuotaManager  *storage.QuotaManager
	Shares        []config.ShareConfig
	MasterKey     *MasterKey
	AppPasswords  *AppPasswordService
	ClientID      string
	ClientSecret  string
	RequiredGroup string
	DefaultQuota  int64
	HTTPClient    *http.Client
	Logger        *slog.Logger
	// FailureLimiter counts failed OAuth token requests toward the per-IP auth-failure limit (§6).
	FailureLimiter *AuthFailureLimiter
}

// NewPortalHandler builds the hardened /_/ browser portal handler.
func NewPortalHandler(cfg PortalConfig, opts ...PortalOption) (*PortalHandler, error) {
	if cfg.PublicURL == nil {
		return nil, errors.New("auth: portal public_url is required")
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = NewHTTPClient(10 * time.Second)
	}
	logger := server.WithRequestContext(cfg.Logger)

	var cookieCodecs []*securecookie.SecureCookie
	for _, k := range cfg.MasterKey.keys() {
		sc := securecookie.New(k.CookieHashKey, k.CookieBlockKey)
		sc.SetSerializer(securecookie.JSONEncoder{})
		sc.MaxAge(int(SessionLifetime.Seconds()))
		cookieCodecs = append(cookieCodecs, sc)
	}
	cookieDecoders := make([]securecookie.Codec, len(cookieCodecs))
	for i, sc := range cookieCodecs {
		cookieDecoders[i] = sc
	}

	var clonedShares []config.ShareConfig
	if len(cfg.Shares) > 0 {
		clonedShares = make([]config.ShareConfig, len(cfg.Shares))
		copy(clonedShares, cfg.Shares)
	}

	p := &PortalHandler{
		publicURL:      cfg.PublicURL,
		oidc:           cfg.OIDC,
		store:          cfg.Store,
		localStore:     cfg.LocalStore,
		quotaMgr:       cfg.QuotaManager,
		shares:         clonedShares,
		masterKey:      cfg.MasterKey,
		appPasswords:   cfg.AppPasswords,
		clientID:       cfg.ClientID,
		clientSecret:   cfg.ClientSecret,
		requiredGroup:  cfg.RequiredGroup,
		defaultQuota:   cfg.DefaultQuota,
		httpClient:     httpClient,
		logger:         logger,
		now:            time.Now,
		cookies:        cookieCodecs[0],
		cookieDecoders: cookieDecoders,

		failureLimiter: cfg.FailureLimiter,
	}
	for _, opt := range opts {
		opt(p)
	}

	r := chi.NewRouter()
	r.Use(p.securityHeaders)

	// CSRF protection via Go stdlib http.CrossOriginProtection (Sec-Fetch-Site + Origin).
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(strings.TrimRight(cfg.PublicURL.String(), "/")); err != nil {
		return nil, fmt.Errorf("configure portal csrf trusted origin: %w", err)
	}
	r.Use(csrf.Handler)

	r.Get("/login", p.handleLogin)
	r.Get("/callback", p.handleCallback)
	r.Post("/logout", p.handleLogout)
	r.Get("/account", p.handleAccount)
	r.Post("/vaults", p.handleCreateVault)
	r.Get("/vaults/{name}", p.handleVault)
	r.Post("/vaults/{name}/tokens", p.handleMintVaultToken)
	r.Post("/vaults/{name}/delete", p.handleDeleteVault)
	r.Post("/account/tokens", p.handleMintToken)
	r.Post("/account/tokens/{keyID}/revoke", p.handleRevokeToken)
	r.Post("/account/grants/{grantID}/revoke", p.handleRevokeGrant)

	// OAuth broker (§2.4). Native clients send no Origin/Sec-Fetch-Site headers, so the
	// CSRF middleware lets token, register, and revoke requests through.
	r.Get("/oauth/authorize", p.handleOAuthAuthorize)
	r.Post("/oauth/authorize", p.handleOAuthAuthorizeDecision)
	r.Post("/oauth/token", p.handleOAuthToken)
	r.Post("/oauth/revoke", p.handleOAuthRevoke)
	r.With(httprate.LimitBy(OAuthRegistrationsPerHour, time.Hour, func(r *http.Request) (string, error) {
		if ip := clientIPFromRequest(r); ip != "" {
			return ip, nil
		}
		return "unix", nil
	}, httprate.WithLimitHandler(server.RateLimitHandler(server.LimiterOAuthRegister)))).Post("/oauth/register", p.handleOAuthRegister)
	r.Handle("/static/*", http.StripPrefix("/_/static/", ui.StaticHandler()))

	p.router = r
	return p, nil
}

func (p *PortalHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.router.ServeHTTP(w, r)
}

// Router returns the read-only chi route tree registered on the portal.
func (p *PortalHandler) Router() chi.Routes {
	return p.router
}

func (p *PortalHandler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/_/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (p *PortalHandler) oauthConfig(provider *oidc.Provider) oauth2.Config {
	return oauth2.Config{
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		RedirectURL:  strings.TrimRight(p.publicURL.String(), "/") + "/_/callback",
		Endpoint:     provider.Endpoint(),
		Scopes:       oidcBrowserScopes,
	}
}

func (p *PortalHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	provider := p.oidc.Provider()
	if provider == nil {
		http.Error(w, "OIDC provider is not ready yet", http.StatusServiceUnavailable)
		return
	}

	state, err := randomURLToken(32)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()

	returnTo := "/_/account"
	if rt := r.URL.Query().Get("return"); len(rt) <= maxLoginReturnBytes && isSafePortalReturn(rt) {
		returnTo = rt
	}

	stepUp := r.URL.Query().Get("stepup") == "1"
	loginCookieVal := loginStateCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     returnTo,
		StepUp:       stepUp,
		ExpiresAt:    p.now().UTC().Add(loginStateLifetime).Unix(),
	}
	if err := p.setEncryptedCookie(w, loginCookieName, loginCookieVal, int(loginStateLifetime.Seconds())); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	authOpts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce),
	}
	if stepUp {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(StepUpMaxAge.Seconds()))))
	}

	cfg := p.oauthConfig(provider)
	http.Redirect(w, r, cfg.AuthCodeURL(state, authOpts...), http.StatusFound)
}

func (p *PortalHandler) handleCallback(w http.ResponseWriter, r *http.Request) {
	provider := p.oidc.Provider()
	ks := p.oidc.KeySet()
	if provider == nil || ks == nil {
		http.Error(w, "OIDC provider is not ready yet", http.StatusServiceUnavailable)
		return
	}

	// Always clear the one-time login state cookie immediately.
	p.clearCookie(w, loginCookieName)

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		p.recordSessionAuth("failure")
		audit.Warn(r.Context(), p.logger, audit.EventLoginProviderError, "oidc_error", errParam)
		http.Error(w, "OIDC login failed", http.StatusUnauthorized)
		return
	}

	var loginState loginStateCookie
	if err := p.readEncryptedCookie(r, loginCookieName, &loginState); err != nil {
		http.Error(w, "Missing or invalid login state", http.StatusBadRequest)
		return
	}
	now := p.now().UTC()
	if now.Unix() > loginState.ExpiresAt {
		http.Error(w, "Login state expired", http.StatusBadRequest)
		return
	}

	gotState := r.URL.Query().Get("state")
	if gotState == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(loginState.State)) != 1 {
		http.Error(w, "Invalid OIDC state", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "Missing authorization code", http.StatusBadRequest)
		return
	}

	oauthCfg := p.oauthConfig(provider)
	reqCtx := context.WithValue(r.Context(), oauth2.HTTPClient, p.httpClient)
	oauthTok, err := oauthCfg.Exchange(reqCtx, code, oauth2.VerifierOption(loginState.CodeVerifier))
	if err != nil {
		p.recordSessionAuth("failure")
		audit.Warn(r.Context(), p.logger, audit.EventLoginExchangeFailed, "error", err)
		http.Error(w, "Authentication failed", http.StatusUnauthorized)
		return
	}

	rawIDToken, _ := oauthTok.Extra("id_token").(string)
	if rawIDToken == "" {
		http.Error(w, "Missing id_token from provider", http.StatusUnauthorized)
		return
	}

	verifier := oidc.NewVerifier(p.oidc.issuer, ks, &oidc.Config{
		ClientID:             p.clientID,
		SupportedSigningAlgs: allowedOIDCSigningAlgs(),
		Now:                  p.now,
	})
	idToken, err := verifier.Verify(reqCtx, rawIDToken)
	if err != nil {
		audit.Warn(r.Context(), p.logger, audit.EventLoginIDTokenInvalid, "error", err)
		http.Error(w, "Invalid ID token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(loginState.Nonce)) != 1 {
		audit.Warn(r.Context(), p.logger, audit.EventLoginNonceMismatch)
		http.Error(w, "Invalid OIDC nonce", http.StatusUnauthorized)
		return
	}

	var idClaims struct {
		Subject           string   `json:"sub"`
		Name              string   `json:"name"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
		AuthTime          *int64   `json:"auth_time"`
	}
	if err := idToken.Claims(&idClaims); err != nil {
		http.Error(w, "Malformed ID token claims", http.StatusUnauthorized)
		return
	}

	// A missing auth_time is recorded as 0 (stale) so minting still demands a step-up.
	// OIDC Core §3.1.2.1 requires auth_time whenever max_age was requested, so a step-up
	// login without a fresh auth_time means the IdP did not re-authenticate the user.
	var authTime int64
	if idClaims.AuthTime != nil && *idClaims.AuthTime > 0 {
		authTime = *idClaims.AuthTime
	}
	// Raw sub may be PII (some IdPs use the email address), so pre-provisioning events log
	// the canonical user ID derived from it instead.
	userID := store.CanonicalUserID(p.oidc.issuer, idToken.Subject)
	if loginState.StepUp && !isFreshAuthTime(authTime, now) {
		p.recordSessionAuth("failure")
		audit.Warn(r.Context(), p.logger, audit.EventLoginStepUpNotFresh,
			"user_id", userID,
			"auth_time_present", idClaims.AuthTime != nil,
		)
		http.Error(w, "Identity provider did not confirm a fresh sign-in", http.StatusUnauthorized)
		return
	}

	var rawMap map[string]json.RawMessage
	if err := idToken.Claims(&rawMap); err != nil {
		p.recordSessionAuth("failure")
		http.Error(w, "Malformed ID token claims", http.StatusUnauthorized)
		return
	}
	_, hasGroups := rawMap["groups"]
	groups := idClaims.Groups
	displayName := firstNonEmpty(idClaims.Name, idClaims.PreferredUsername, idClaims.Email, idToken.Subject)
	email := idClaims.Email

	if !hasGroups && oauthTok.AccessToken != "" && p.oidc.UserInfoURL() != "" {
		uiGroups, uiName, uiEmail, uiErr := p.fetchCallbackUserInfo(reqCtx, oauthTok.AccessToken, idToken.Subject)
		if uiErr != nil {
			p.recordSessionAuth("failure")
			audit.Warn(r.Context(), p.logger, audit.EventLoginUserInfoFailed,
				"user_id", userID,
				"error", uiErr,
			)
			http.Error(w, "Failed to retrieve user profile from identity provider", http.StatusBadGateway)
			return
		}
		groups = uiGroups
		if displayName == idToken.Subject && uiName != "" {
			displayName = uiName
		}
		if email == "" && uiEmail != "" {
			email = uiEmail
		}
	}

	if p.requiredGroup != "" && !slices.Contains(groups, p.requiredGroup) {
		audit.Log(r.Context(), p.logger, audit.EventLoginGroupDenied, "user_id", userID)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	_, lookupErr := p.store.GetUser(r.Context(), userID)
	provisioned := errors.Is(lookupErr, store.ErrNotFound)
	u, err := p.store.EnsureUser(r.Context(), store.UserIdentity{
		Issuer:      p.oidc.issuer,
		Subject:     idToken.Subject,
		DisplayName: displayName,
		Email:       email,
	})
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if provisioned {
		audit.Log(r.Context(), p.logger, audit.EventUserProvisioned, "user_id", u.ID)
	}
	if u.Disabled || u.DeletedAt != nil {
		http.Error(w, "Account is disabled", http.StatusForbidden)
		return
	}

	var encRT []byte
	if oauthTok.RefreshToken != "" {
		encRT, err = p.masterKey.EncryptRefreshToken(u.ID, oauthTok.RefreshToken)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	} else {
		// Without a refresh token, background revalidation cannot run, so this user's app
		// passwords and OAuth grants go stale 24 h after this login (§3.4).
		audit.Warn(r.Context(), p.logger, audit.EventLoginNoRefreshToken, "user_id", u.ID)
	}
	if err := p.store.UpdateUserIdentity(r.Context(), u.ID, groups, now, encRT); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if p.appPasswords != nil {
		p.appPasswords.InvalidateUser(u.ID)
	}

	sess := sessionCookie{
		UserID:    u.ID,
		AuthTime:  authTime,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(SessionLifetime).Unix(),
	}
	if err := p.setEncryptedCookie(w, sessionCookieName, sess, int(SessionLifetime.Seconds())); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	p.recordSessionAuth("success")
	server.SetLogPrincipal(r.Context(), u.ID, MethodSession)
	audit.Log(r.Context(), p.logger, audit.EventPortalLogin, "user_id", u.ID)

	redirectPortal(w, r, loginState.ReturnTo)
}

func (p *PortalHandler) handleLogout(w http.ResponseWriter, r *http.Request) {
	p.clearCookie(w, sessionCookieName)
	p.clearCookie(w, flashCookieName)
	http.Redirect(w, r, "/_/account", http.StatusSeeOther)
}

func (p *PortalHandler) handleAccount(w http.ResponseWriter, r *http.Request) {
	now := p.now().UTC()
	sess, ok := p.currentSession(r)
	if !ok {
		var errMsg string
		if flash := p.consumeFlash(w, r, now); flash != nil {
			errMsg = flash.ErrorMessage
		}
		p.renderAccount(w, r, ui.AccountPageData{
			Authenticated: false,
			ErrorMessage:  errMsg,
		})
		return
	}

	u, err := p.store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			p.clearCookie(w, sessionCookieName)
			p.clearCookie(w, flashCookieName)
			p.renderAccount(w, r, ui.AccountPageData{Authenticated: false})
			return
		}
		p.logger.ErrorContext(r.Context(), "lookup portal session user failed", "user_id", sess.UserID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if u.Disabled || u.DeletedAt != nil {
		p.clearCookie(w, sessionCookieName)
		p.clearCookie(w, flashCookieName)
		p.renderAccount(w, r, ui.AccountPageData{Authenticated: false})
		return
	}

	tokens, err := p.store.ListUserAppTokens(r.Context(), u.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	vaults, err := p.listUserVaults(r.Context(), u.ID)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "list user vaults failed", "user_id", u.ID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	vaultIndex := make(map[string]int, len(vaults))
	for i, v := range vaults {
		vaultIndex[v.Name] = i
	}

	var shares []ui.ShareSummary
	shareIndex := make(map[string]int)
	if len(p.shares) > 0 {
		principal := &authz.Principal{
			UserID: u.ID,
			Groups: u.GroupsSnapshot,
		}
		for _, authShare := range authz.AuthorizedShares(principal, p.shares) {
			var sizeBytes int64
			if p.quotaMgr != nil {
				sizeBytes = p.quotaMgr.Used("share:" + authShare.Config.Name)
			} else if sa, sErr := p.store.GetShare(r.Context(), authShare.Config.Name); sErr == nil {
				sizeBytes = sa.UsedBytes
			}
			shareIndex[authShare.Config.Name] = len(shares)
			shares = append(shares, ui.ShareSummary{
				Name:      authShare.Config.Name,
				DAVURL:    strings.TrimRight(p.publicURL.String(), "/") + "/dav/shared/" + url.PathEscape(authShare.Config.Name) + "/",
				ReadOnly:  authShare.Permission != authz.ShareAccessWrite,
				SizeBytes: sizeBytes,
				SizeHuman: ui.FormatBytes(sizeBytes),
			})
		}
	}

	var otherTokens []ui.TokenRow
	appsPerVault := make(map[string]map[string]bool)
	for _, tok := range tokens {
		if tok.Kind != store.TokenKindAppPassword {
			if vName, ok := vaultNameFromPathPrefix(tok.PathPrefix); ok && isTokenActive(tok, now) {
				if appsPerVault[vName] == nil {
					appsPerVault[vName] = make(map[string]bool)
				}
				appsPerVault[vName][tok.GrantID] = true
			}
			continue
		}
		matchedVault := false
		if vName, ok := vaultNameFromPathPrefix(tok.PathPrefix); ok {
			if idx, exists := vaultIndex[vName]; exists {
				matchedVault = true
				if isTokenActive(tok, now) {
					vaults[idx].ActiveTokenCount++
				}
			}
		}
		if matchedVault {
			continue
		}
		if sName, ok := shareNameFromPathPrefix(tok.PathPrefix); ok {
			if idx, exists := shareIndex[sName]; exists && isTokenActive(tok, now) {
				shares[idx].ActiveTokenCount++
			}
		}
		row, _ := buildTokenRow(tok, now, "")
		otherTokens = append(otherTokens, row)
	}

	for i := range vaults {
		vaults[i].ActiveAppCount = len(appsPerVault[vaults[i].Name])
	}

	flash := p.consumeFlash(w, r, now)

	var mintedView *ui.MintedTokenView
	var errMsg string
	if flash != nil {
		errMsg = flash.ErrorMessage
		if flash.MintedPlaintext != "" {
			mintedView = &ui.MintedTokenView{
				Name:      flash.MintedName,
				Plaintext: flash.MintedPlaintext,
				DAVURL:    flash.MintedDAVURL,
				ReadOnly:  flash.MintedReadOnly,
			}
		}
	}

	usedBytes := u.UsedBytes
	if p.quotaMgr != nil {
		usedBytes = p.quotaMgr.Used("user:" + u.ID)
	}
	effectiveQuota := p.defaultQuota
	if u.QuotaBytes != nil {
		effectiveQuota = *u.QuotaBytes
	}
	quotaPct := 0
	if effectiveQuota > 0 {
		quotaPct = int(min(100, (usedBytes*100)/effectiveQuota))
	}

	suggestedUser := firstNonEmpty(u.Email, u.DisplayName, "davd")

	data := ui.AccountPageData{
		Authenticated:     true,
		DisplayName:       firstNonEmpty(u.DisplayName, u.Email, u.Subject),
		Email:             u.Email,
		SuggestedUsername: suggestedUser,
		UsedBytes:         usedBytes,
		QuotaBytes:        effectiveQuota,
		UsedHuman:         ui.FormatBytes(usedBytes),
		QuotaHuman:        ui.FormatBytes(effectiveQuota),
		QuotaPercent:      quotaPct,
		ErrorMessage:      errMsg,
		StalenessWarning:  stalenessWarning(u, tokens, now),
		MintedToken:       mintedView,
		Vaults:            vaults,
		Shares:            shares,
		OtherTokens:       otherTokens,
	}
	p.renderAccount(w, r, data)
}

func (p *PortalHandler) renderAccount(w http.ResponseWriter, r *http.Request, data ui.AccountPageData) {
	if err := ui.RenderAccount(w, data); err != nil {
		p.logger.ErrorContext(r.Context(), "render account template failed", "error", err)
	}
}

func (p *PortalHandler) renderVault(w http.ResponseWriter, r *http.Request, data ui.VaultPageData) {
	if err := ui.RenderVault(w, data); err != nil {
		p.logger.ErrorContext(r.Context(), "render vault template failed", "error", err)
	}
}

func (p *PortalHandler) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
	}
	if p.localStore == nil {
		http.Error(w, "Vault storage is not available", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		p.redirectToWithError(w, r, "/_/account", "Invalid form submission")
		return
	}

	name, err := validateVaultName(r.FormValue("name"))
	if err != nil {
		p.redirectToWithError(w, r, "/_/account", err.Error())
		return
	}

	homeFS, err := p.localStore.OpenUser(sess.UserID)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "open user storage for vault creation failed", "user_id", sess.UserID, "error", err)
		p.redirectToWithError(w, r, "/_/account", "Failed to create vault")
		return
	}
	defer func() { _ = homeFS.Close() }()

	if _, err := homeFS.Stat(r.Context(), name); err == nil {
		p.redirectToWithError(w, r, "/_/account", "A vault with that name already exists.")
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		p.logger.ErrorContext(r.Context(), "stat vault before creation failed", "user_id", sess.UserID, "vault", name, "error", err)
		p.redirectToWithError(w, r, "/_/account", "Failed to create vault")
		return
	}

	if err := homeFS.Mkdir(r.Context(), name); err != nil {
		if errors.Is(err, os.ErrExist) {
			p.redirectToWithError(w, r, "/_/account", "A vault with that name already exists.")
			return
		}
		p.logger.ErrorContext(r.Context(), "create vault directory failed", "user_id", sess.UserID, "vault", name, "error", err)
		p.redirectToWithError(w, r, "/_/account", "Failed to create vault")
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventVaultCreated,
		"user_id", sess.UserID,
		"vault", name,
	)

	redirectPortal(w, r, vaultHref(name))
}

func (p *PortalHandler) handleVault(w http.ResponseWriter, r *http.Request) {
	now := p.now().UTC()
	sess, ok := p.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/_/account", http.StatusSeeOther)
		return
	}

	u, err := p.store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			p.clearCookie(w, sessionCookieName)
			p.clearCookie(w, flashCookieName)
			http.Redirect(w, r, "/_/account", http.StatusSeeOther)
			return
		}
		p.logger.ErrorContext(r.Context(), "lookup portal session user failed", "user_id", sess.UserID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if u.Disabled || u.DeletedAt != nil {
		p.clearCookie(w, sessionCookieName)
		p.clearCookie(w, flashCookieName)
		http.Redirect(w, r, "/_/account", http.StatusSeeOther)
		return
	}

	if p.localStore == nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	name, err := vaultNameParam(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	homeFS, err := p.localStore.OpenUser(u.ID)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "open user storage for vault detail failed", "user_id", u.ID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	defer func() { _ = homeFS.Close() }()

	exists, err := hasVaultEntry(r.Context(), homeFS, name)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "look up vault failed", "user_id", u.ID, "vault", name, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	sizeBytes := storage.TreeBytes(r.Context(), homeFS, name)

	tokens, err := p.store.ListUserAppTokens(r.Context(), u.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	var rows []ui.TokenRow
	activeCount := 0
	for _, tok := range tokens {
		subPath, ok := tokenVaultSubPath(tok.PathPrefix, name)
		if !ok || tok.Kind != store.TokenKindAppPassword {
			continue
		}
		row, active := buildTokenRow(tok, now, subPath)
		if active {
			activeCount++
		}
		rows = append(rows, row)
	}

	flash := p.consumeFlash(w, r, now)
	var mintedView *ui.MintedTokenView
	var errMsg string
	if flash != nil {
		errMsg = flash.ErrorMessage
		if flash.MintedPlaintext != "" {
			mintedView = &ui.MintedTokenView{
				Name:      flash.MintedName,
				Plaintext: flash.MintedPlaintext,
				DAVURL:    flash.MintedDAVURL,
				ReadOnly:  flash.MintedReadOnly,
			}
		}
	}

	href := vaultHref(name)
	data := ui.VaultPageData{
		DisplayName:       firstNonEmpty(u.DisplayName, u.Email, u.Subject),
		Email:             u.Email,
		SuggestedUsername: firstNonEmpty(u.Email, u.DisplayName, "davd"),
		Name:              name,
		VaultHref:         href,
		StepUpHref:        "/_/login?stepup=1&return=" + url.QueryEscape(href),
		DAVURL:            strings.TrimRight(p.publicURL.String(), "/") + "/dav" + escapeDAVPath("/home/"+name) + "/",
		SizeBytes:         sizeBytes,
		SizeHuman:         ui.FormatBytes(sizeBytes),
		ActiveTokenCount:  activeCount,
		NeedsStepUp:       !sessionIsFresh(sess, now),
		ErrorMessage:      errMsg,
		StalenessWarning:  stalenessWarning(u, tokens, now),
		MintedToken:       mintedView,
		Tokens:            rows,
		ConnectedApps:     buildGrantRows(tokens, name, now),
	}
	p.renderVault(w, r, data)
}

func (p *PortalHandler) handleMintVaultToken(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
	}
	if p.localStore == nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	name, err := vaultNameParam(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	homeFS, err := p.localStore.OpenUser(sess.UserID)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "open user storage for vault token mint failed", "user_id", sess.UserID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	exists, err := hasVaultEntry(r.Context(), homeFS, name)
	_ = homeFS.Close()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	p.mintToken(w, r, sess, nil, "/home/"+name, vaultHref(name))
}

func (p *PortalHandler) handleDeleteVault(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
	}
	if p.localStore == nil {
		http.Error(w, "Vault storage is not available", http.StatusServiceUnavailable)
		return
	}
	name, err := vaultNameParam(r)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		p.redirectToWithError(w, r, vaultHref(name), "Invalid form submission")
		return
	}
	if r.FormValue("confirm") != "1" {
		p.redirectToWithError(w, r, vaultHref(name), "Please confirm deletion before deleting the vault.")
		return
	}

	homeFS, err := p.localStore.OpenUser(sess.UserID)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "open user storage for vault deletion failed", "user_id", sess.UserID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	defer func() { _ = homeFS.Close() }()

	exists, err := hasVaultEntry(r.Context(), homeFS, name)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if !exists {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	revokedCount, err := p.revokeVaultAccess(r.Context(), sess.UserID, name)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "revoke vault access failed", "user_id", sess.UserID, "vault", name, "error", err)
		p.redirectToWithError(w, r, vaultHref(name), "Failed to revoke vault access")
		return
	}

	var removeFS storage.UserFS = homeFS
	if p.quotaMgr != nil {
		removeFS = storage.NewQuotaFS(homeFS, p.quotaMgr, "user:"+sess.UserID)
	}
	if err := removeFS.RemoveAll(r.Context(), name); err != nil {
		p.logger.ErrorContext(r.Context(), "delete vault directory failed", "user_id", sess.UserID, "vault", name, "error", err)
		p.redirectToWithError(w, r, vaultHref(name), "Failed to delete vault")
		return
	}

	// A mint or code exchange that confirmed the vault existed before it was removed may have
	// committed after the first sweep; sweep again now that the vault can no longer be found.
	lateCount, err := p.revokeVaultAccess(r.Context(), sess.UserID, name)
	if err != nil {
		p.logger.ErrorContext(r.Context(), "revoke vault access after deletion failed", "user_id", sess.UserID, "vault", name, "error", err)
		p.redirectToWithError(w, r, "/_/account", "The vault was deleted, but revoking its access failed. Delete any remaining app passwords for it.")
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventVaultDeleted,
		"user_id", sess.UserID,
		"vault", name,
		"tokens_revoked", revokedCount+lateCount,
	)

	http.Redirect(w, r, "/_/account", http.StatusSeeOther)
}

// revokeVaultAccess discards the vault's outstanding authorization codes and revokes every
// credential of userID scoped to it (§2.5, §5.1), returning how many tokens were revoked.
func (p *PortalHandler) revokeVaultAccess(ctx context.Context, userID, vault string) (int, error) {
	keys, err := p.store.RevokeVaultAccess(ctx, userID, "/home/"+vault, p.now().UTC())
	if err != nil {
		return 0, err
	}
	p.appPasswords.InvalidateTokens(keys)
	return len(keys), nil
}

func (p *PortalHandler) handleMintToken(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		// Redirect same-origin instead of /_/login: CSP form-action 'self' blocks
		// form-initiated redirect chains that cross to the OIDC provider's origin.
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	u, ok := p.requireActiveUser(w, r, sess)
	if !ok {
		return
	}

	p.mintToken(w, r, sess, u, "", "/_/account")
}

// mintToken mints an app password. forcedPathPrefix is set by callers that already verified
// the target vault; otherwise the form's path_prefix must name an existing vault or an
// authorized share for u.
func (p *PortalHandler) mintToken(w http.ResponseWriter, r *http.Request, sess sessionCookie, u *store.User, forcedPathPrefix, redirectTarget string) {
	now := p.now().UTC()
	// Step-up authentication: minting requires an interactive login within the last 10 minutes (§2.2).
	// Redirect same-origin to redirectTarget, which renders a GET link to /_/login?stepup=1.
	if !sessionIsFresh(sess, now) {
		p.redirectToWithError(w, r, redirectTarget, "Please confirm your login before creating an app password.")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		p.redirectToWithError(w, r, redirectTarget, "Invalid form submission")
		return
	}

	name := r.FormValue("name")
	expiryDays, err := strconv.Atoi(r.FormValue("expiry_days"))
	if err != nil {
		p.redirectToWithError(w, r, redirectTarget, "Invalid expiry duration")
		return
	}
	readOnly := r.FormValue("read_only") == "1" || r.FormValue("read_only") == "on"
	pathPrefix := forcedPathPrefix
	if pathPrefix == "" {
		normPrefix, err := NormalizeTokenPathPrefix(r.FormValue("path_prefix"))
		if err == nil {
			err = ValidateCredentialScope(normPrefix)
		}
		if err == nil {
			err = p.checkScopeTarget(r.Context(), u, normPrefix)
		}
		if err != nil {
			p.redirectToWithError(w, r, redirectTarget, err.Error())
			return
		}
		pathPrefix = normPrefix
	}

	plaintext, tok, err := p.appPasswords.Mint(r.Context(), MintAppPasswordRequest{
		UserID:         sess.UserID,
		Name:           name,
		ExpiryDays:     expiryDays,
		ReadOnly:       readOnly,
		PathPrefix:     pathPrefix,
		AllowedOrigins: SplitOriginList(r.FormValue("allowed_origins")),
	})
	if err != nil {
		if errors.Is(err, ErrInvalidAppPasswordInput) {
			p.redirectToWithError(w, r, redirectTarget, err.Error())
			return
		}
		p.logger.ErrorContext(r.Context(), "mint app password failed",
			"user_id", sess.UserID,
			"error", err,
		)
		p.redirectToWithError(w, r, redirectTarget, "Failed to create app password")
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventTokenMinted,
		"user_id", sess.UserID,
		"key_id", tok.KeyID,
		"read_only", tok.ReadOnly,
		"path_prefix", tok.PathPrefix,
		"allowed_origins", tok.AllowedOrigins,
	)

	davURL := strings.TrimRight(p.publicURL.String(), "/") + "/dav/home/"
	if tok.PathPrefix != "" {
		davURL = strings.TrimRight(p.publicURL.String(), "/") + "/dav" + escapeDAVPath(tok.PathPrefix) + "/"
	}

	if err := p.setEncryptedCookie(w, flashCookieName, flashCookie{
		MintedName:      tok.Name,
		MintedPlaintext: plaintext,
		MintedDAVURL:    davURL,
		MintedReadOnly:  tok.ReadOnly,
		ExpiresAt:       now.Add(flashLifetime).Unix(),
	}, int(flashLifetime.Seconds())); err != nil {
		p.logger.ErrorContext(r.Context(), "encode minted token flash cookie failed; revoking undeliverable token",
			"user_id", sess.UserID,
			"key_id", tok.KeyID,
			"error", err,
		)
		if revErr := p.appPasswords.Revoke(r.Context(), tok.KeyID); revErr != nil {
			p.logger.ErrorContext(r.Context(), "failed to revoke undeliverable minted token",
				"user_id", sess.UserID,
				"key_id", tok.KeyID,
				"error", revErr,
			)
		}
		http.Error(w, "Failed to display new app password; token was revoked", http.StatusInternalServerError)
		return
	}

	redirectPortal(w, r, redirectTarget)
}

// checkScopeTarget verifies a validated /home/<vault> or /shared/<share> scope refers to an
// existing vault owned by u or a share u is currently authorized for.
func (p *PortalHandler) checkScopeTarget(ctx context.Context, u *store.User, prefix string) error {
	if vault, ok := strings.CutPrefix(prefix, "/home/"); ok {
		exists, err := p.vaultExists(ctx, u.ID, vault)
		if err != nil {
			return errors.New("failed to look up vault")
		}
		if !exists {
			return &appPasswordInputError{msg: "vault does not exist"}
		}
		return nil
	}
	share, _ := strings.CutPrefix(prefix, "/shared/")
	principal := &authz.Principal{UserID: u.ID, Groups: u.GroupsSnapshot}
	for _, authShare := range authz.AuthorizedShares(principal, p.shares) {
		if authShare.Config.Name == share {
			return nil
		}
	}
	return &appPasswordInputError{msg: "share does not exist or is not available to you"}
}

// vaultExists reports whether name is an existing top-level vault directory for userID.
func (p *PortalHandler) vaultExists(ctx context.Context, userID, name string) (bool, error) {
	if p.localStore == nil {
		return false, errors.New("vault storage is not available")
	}
	homeFS, err := p.localStore.OpenUser(userID)
	if err != nil {
		return false, err
	}
	defer func() { _ = homeFS.Close() }()
	return hasVaultEntry(ctx, homeFS, name)
}

// hasVaultEntry reports whether the home contains a directory entry named exactly name.
// Stat alone is not enough: on case- or normalization-insensitive filesystems it also finds
// differently spelled names, while credentials bind to the exact path_prefix string (§5.1).
func hasVaultEntry(ctx context.Context, homeFS *storage.LocalFS, name string) (bool, error) {
	dir, err := homeFS.OpenRead(ctx, ".")
	if err != nil {
		return false, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.IsDir() && e.Name() == name }), nil
}

func (p *PortalHandler) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	_ = r.ParseForm()
	redirectTarget := "/_/account"
	if rt := r.FormValue("return"); isSafePortalReturn(rt) {
		redirectTarget = rt
	}

	keyID := chi.URLParam(r, "keyID")
	tok, err := p.store.GetAppToken(r.Context(), keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
			return
		}
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if tok.UserID != sess.UserID {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	if tok.GrantID != "" {
		if err := p.revokeGrant(r.Context(), sess.UserID, tok.GrantID, "portal"); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		redirectPortal(w, r, redirectTarget)
		return
	}

	if err := p.appPasswords.Revoke(r.Context(), keyID); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventTokenRevoked,
		"user_id", sess.UserID,
		"key_id", keyID,
	)

	redirectPortal(w, r, redirectTarget)
}

func (p *PortalHandler) listUserVaults(ctx context.Context, userID string) ([]ui.VaultSummary, error) {
	if p.localStore == nil {
		return nil, nil
	}
	homeFS, err := p.localStore.OpenUser(userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = homeFS.Close() }()

	dir, err := homeFS.OpenRead(ctx, ".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return nil, err
	}

	var vaults []ui.VaultSummary
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		sizeBytes := storage.TreeBytes(ctx, homeFS, name)
		vaults = append(vaults, ui.VaultSummary{
			Name:      name,
			Href:      vaultHref(name),
			DAVPath:   "/dav/home/" + name + "/",
			SizeBytes: sizeBytes,
			SizeHuman: ui.FormatBytes(sizeBytes),
		})
	}
	slices.SortFunc(vaults, func(a, b ui.VaultSummary) int {
		return cmp.Or(
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return vaults, nil
}

func (p *PortalHandler) requireActiveUser(w http.ResponseWriter, r *http.Request, sess sessionCookie) (*store.User, bool) {
	u, err := p.store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			p.clearCookie(w, sessionCookieName)
			p.clearCookie(w, flashCookieName)
			http.Error(w, "Account is disabled", http.StatusForbidden)
			return nil, false
		}
		p.logger.ErrorContext(r.Context(), "lookup portal session user failed", "user_id", sess.UserID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return nil, false
	}
	if u.Disabled || u.DeletedAt != nil {
		p.clearCookie(w, sessionCookieName)
		p.clearCookie(w, flashCookieName)
		http.Error(w, "Account is disabled", http.StatusForbidden)
		return nil, false
	}
	return u, true
}

func (p *PortalHandler) consumeFlash(w http.ResponseWriter, r *http.Request, now time.Time) *flashCookie {
	var fc flashCookie
	if err := p.readEncryptedCookie(r, flashCookieName, &fc); err != nil {
		return nil
	}
	p.clearCookie(w, flashCookieName)
	if now.Unix() > fc.ExpiresAt {
		return nil
	}
	return &fc
}

func (p *PortalHandler) redirectToWithError(w http.ResponseWriter, r *http.Request, target, msg string) {
	if err := p.setEncryptedCookie(w, flashCookieName, flashCookie{
		ErrorMessage: msg,
		ExpiresAt:    p.now().UTC().Add(flashLifetime).Unix(),
	}, int(flashLifetime.Seconds())); err != nil {
		p.logger.WarnContext(r.Context(), "encode error flash cookie failed", "error", err)
	}
	redirectPortal(w, r, target)
}

func redirectPortal(w http.ResponseWriter, r *http.Request, target string) {
	if !isSafePortalReturn(target) {
		target = "/_/account"
	}
	//nolint:gosec // G710: target is validated by isSafePortalReturn as a relative /_/ path with no scheme or host
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func isSafePortalReturn(rt string) bool {
	if !strings.HasPrefix(rt, "/_/") || strings.HasPrefix(rt, "//") {
		return false
	}
	for _, r := range rt {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(rt)
	if err != nil {
		return false
	}
	return u.Scheme == "" && u.Host == "" && u.Opaque == "" && u.User == nil && strings.HasPrefix(u.Path, "/_/")
}

func validateVaultName(raw string) (string, error) {
	name := storage.NormalizePath(strings.TrimSpace(raw))
	if name == "" || len(name) > 100 {
		return "", errors.New("vault name must be 1–100 characters")
	}
	if strings.HasPrefix(name, ".") {
		return "", errors.New("vault name must not start with a dot")
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return "", errors.New("vault name contains invalid characters")
		}
	}
	return name, nil
}

func vaultNameParam(r *http.Request) (string, error) {
	raw := chi.URLParam(r, "name")
	if r.URL.RawPath != "" {
		unescaped, err := url.PathUnescape(raw)
		if err != nil {
			return "", errors.New("invalid vault name encoding")
		}
		raw = unescaped
	}
	return validateVaultName(raw)
}

func vaultHref(name string) string {
	return "/_/vaults/" + url.PathEscape(name)
}

func escapeDAVPath(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg != "" {
			parts[i] = url.PathEscape(seg)
		}
	}
	return strings.Join(parts, "/")
}

func vaultNameFromPathPrefix(prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(prefix, "/home/")
	if !ok || rest == "" {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "/")
	if name == "" {
		return "", false
	}
	return name, true
}

func shareNameFromPathPrefix(prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(prefix, "/shared/")
	if !ok || rest == "" {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "/")
	if name == "" {
		return "", false
	}
	return name, true
}

func tokenVaultSubPath(prefix, vaultName string) (string, bool) {
	base := "/home/" + vaultName
	if prefix == base {
		return "", true
	}
	if after, ok := strings.CutPrefix(prefix, base+"/"); ok {
		return "/" + after, true
	}
	return "", false
}

func isFreshAuthTime(authTime int64, now time.Time) bool {
	if authTime <= 0 {
		return false
	}
	t := time.Unix(authTime, 0).UTC()
	return !t.After(now.Add(ClockSkew)) && now.Sub(t) <= StepUpMaxAge
}

// sessionIsFresh reports whether the session's interactive login is recent enough for
// credential-minting actions (§4.1).
func sessionIsFresh(sess sessionCookie, now time.Time) bool {
	return isFreshAuthTime(sess.AuthTime, now)
}

func isTokenActive(tok *store.AppToken, now time.Time) bool {
	return tok.RevokedAt == nil && !now.After(tok.ExpiresAt)
}

// stalenessWarningAfter is how old identity_validated_at may get before the portal warns
// that connected apps will stop working (§3.4); revalidation normally runs hourly.
const stalenessWarningAfter = 2 * time.Hour

// stalenessWarning explains when credentials will stop working if background identity
// revalidation keeps failing, or returns "" when there is nothing to warn about.
func stalenessWarning(u *store.User, tokens []*store.AppToken, now time.Time) string {
	if !slices.ContainsFunc(tokens, func(t *store.AppToken) bool { return isTokenActive(t, now) }) {
		return ""
	}
	if u.IdentityValidatedAt == nil {
		return "davd could not confirm your account with your identity provider. Your app passwords and connected apps will not work until you sign in again."
	}
	age := now.Sub(*u.IdentityValidatedAt)
	if age <= stalenessWarningAfter {
		return ""
	}
	remaining := IdentityStaleAfter - age
	if remaining <= 0 {
		return "Your app passwords and connected apps have stopped working because davd could not confirm your account with your identity provider. Sign out and sign in again to restore them."
	}
	hours := int(remaining.Hours()) + 1
	return fmt.Sprintf("Your app passwords and connected apps will stop working within %d hours because davd could not confirm your account with your identity provider. Sign out and sign in again to keep them active.", hours)
}

// buildGrantRows groups OAuth tokens scoped to vault into one row per grant.
func buildGrantRows(tokens []*store.AppToken, vault string, now time.Time) []ui.GrantRow {
	type agg struct {
		row      ui.GrantRow
		granted  time.Time
		lastUsed *time.Time
		revoked  bool
	}
	byGrant := make(map[string]*agg)
	var order []string
	for _, tok := range tokens {
		if tok.GrantID == "" || tok.Kind == store.TokenKindAppPassword {
			continue
		}
		if _, ok := tokenVaultSubPath(tok.PathPrefix, vault); !ok {
			continue
		}
		a, ok := byGrant[tok.GrantID]
		if !ok {
			a = &agg{row: ui.GrantRow{GrantID: tok.GrantID, ClientName: tok.Name, ReadOnly: tok.ReadOnly}, granted: tok.CreatedAt}
			byGrant[tok.GrantID] = a
			order = append(order, tok.GrantID)
		}
		if tok.CreatedAt.Before(a.granted) {
			a.granted = tok.CreatedAt
		}
		// Access tokens may be narrowed to read-only on refresh; the grant itself is writable
		// if any of its tokens is.
		if !tok.ReadOnly {
			a.row.ReadOnly = false
		}
		if tok.LastUsedAt != nil && (a.lastUsed == nil || tok.LastUsedAt.After(*a.lastUsed)) {
			a.lastUsed = tok.LastUsedAt
		}
		if isTokenActive(tok, now) {
			a.row.Active = true
		}
		if tok.RevokedAt != nil {
			a.revoked = true
		}
	}
	rows := make([]ui.GrantRow, 0, len(order))
	for _, id := range order {
		a := byGrant[id]
		a.row.GrantedText = a.granted.UTC().Format("2006-01-02")
		a.row.LastUsedText = "Never"
		if a.lastUsed != nil {
			a.row.LastUsedText = a.lastUsed.UTC().Format("2006-01-02 15:04 UTC")
		}
		switch {
		case a.row.Active:
			a.row.Status = "Active"
		case a.revoked:
			a.row.Status = "Revoked"
		default:
			a.row.Status = "Expired"
		}
		rows = append(rows, a.row)
	}
	return rows
}

func buildTokenRow(tok *store.AppToken, now time.Time, subPath string) (ui.TokenRow, bool) {
	status := "Active"
	active := true
	if tok.RevokedAt != nil {
		status = "Revoked"
		active = false
	} else if now.After(tok.ExpiresAt) {
		status = "Expired"
		active = false
	}
	lastUsed := "Never"
	if tok.LastUsedAt != nil {
		lastUsed = tok.LastUsedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	created := "—"
	if !tok.CreatedAt.IsZero() {
		created = tok.CreatedAt.UTC().Format("2006-01-02")
	}
	return ui.TokenRow{
		KeyID:          tok.KeyID,
		Name:           tok.Name,
		ReadOnly:       tok.ReadOnly,
		PathPrefix:     tok.PathPrefix,
		SubPath:        subPath,
		CreatedText:    created,
		LastUsedText:   lastUsed,
		ExpiresText:    tok.ExpiresAt.UTC().Format("2006-01-02"),
		Status:         status,
		Active:         active,
		AllowedOrigins: tok.AllowedOrigins,
	}, active
}

func (p *PortalHandler) currentSession(r *http.Request) (sessionCookie, bool) {
	var sess sessionCookie
	if err := p.readEncryptedCookie(r, sessionCookieName, &sess); err != nil {
		return sessionCookie{}, false
	}
	if sess.UserID == "" || p.now().UTC().Unix() > sess.ExpiresAt {
		return sessionCookie{}, false
	}
	server.SetLogPrincipal(r.Context(), sess.UserID, MethodSession)
	return sess, true
}

func (p *PortalHandler) setEncryptedCookie(w http.ResponseWriter, name string, val any, maxAge int) error {
	encoded, err := p.cookies.Encode(name, val)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    encoded,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (p *PortalHandler) readEncryptedCookie(r *http.Request, name string, dst any) error {
	c, err := r.Cookie(name)
	if err != nil {
		return err
	}
	return securecookie.DecodeMulti(name, c.Value, dst, p.cookieDecoders...)
}

func (p *PortalHandler) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *PortalHandler) fetchCallbackUserInfo(ctx context.Context, accessToken, expectedSub string) (groups []string, displayName, email string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.oidc.UserInfoURL(), nil)
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", "", fmt.Errorf("userinfo status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoBytes+1))
	if err != nil || len(body) > maxUserInfoBytes {
		return nil, "", "", errors.New("userinfo read failed")
	}
	var uiResp struct {
		Subject           string   `json:"sub"`
		Name              string   `json:"name"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
	}
	if err := json.Unmarshal(body, &uiResp); err != nil {
		return nil, "", "", err
	}
	if uiResp.Subject != expectedSub {
		return nil, "", "", errors.New("userinfo sub missing or mismatched")
	}
	return uiResp.Groups, firstNonEmpty(uiResp.Name, uiResp.PreferredUsername, uiResp.Email), uiResp.Email, nil
}

func allowedOIDCSigningAlgs() []string {
	algs := make([]string, len(AllowedSignatureAlgorithms))
	for i, a := range AllowedSignatureAlgorithms {
		algs[i] = string(a)
	}
	return algs
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
