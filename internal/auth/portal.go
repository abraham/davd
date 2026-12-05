package auth

import (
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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/securecookie"
	"golang.org/x/oauth2"

	"github.com/abraham/davd/internal/audit"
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
)

var oidcBrowserScopes = []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess}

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

// PortalHandler serves /_/login, /_/callback, /_/logout, /_/account, token mint/revoke,
// and /_/static/* with OIDC Authorization Code + PKCE (S256), encrypted __Host- cookies,
// strict CSP/no-store headers, and stdlib http.CrossOriginProtection CSRF defense (§2.2, §4.5).
type PortalHandler struct {
	publicURL     *url.URL
	oidc          *OIDCService
	store         store.Store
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

	cookies *securecookie.SecureCookie
	router  http.Handler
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
		p.metrics.RecordAuth("session", outcome)
	}
}

// PortalConfig holds dependencies and settings for NewPortalHandler.
type PortalConfig struct {
	PublicURL     *url.URL
	OIDC          *OIDCService
	Store         store.Store
	MasterKey     *MasterKey
	AppPasswords  *AppPasswordService
	ClientID      string
	ClientSecret  string
	RequiredGroup string
	DefaultQuota  int64
	HTTPClient    *http.Client
	Logger        *slog.Logger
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
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	sc := securecookie.New(cfg.MasterKey.CookieHashKey, cfg.MasterKey.CookieBlockKey)
	sc.SetSerializer(securecookie.JSONEncoder{})
	sc.MaxAge(int(SessionLifetime.Seconds()))

	p := &PortalHandler{
		publicURL:     cfg.PublicURL,
		oidc:          cfg.OIDC,
		store:         cfg.Store,
		masterKey:     cfg.MasterKey,
		appPasswords:  cfg.AppPasswords,
		clientID:      cfg.ClientID,
		clientSecret:  cfg.ClientSecret,
		requiredGroup: cfg.RequiredGroup,
		defaultQuota:  cfg.DefaultQuota,
		httpClient:    httpClient,
		logger:        logger,
		now:           time.Now,
		cookies:       sc,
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
	r.Post("/account/tokens", p.handleMintToken)
	r.Post("/account/tokens/{keyID}/revoke", p.handleRevokeToken)
	r.Handle("/static/*", http.StripPrefix("/_/static/", ui.StaticHandler()))

	p.router = r
	return p, nil
}

func (p *PortalHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.router.ServeHTTP(w, r)
}

func (p *PortalHandler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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
	if rt := r.URL.Query().Get("return"); strings.HasPrefix(rt, "/_/") && !strings.HasPrefix(rt, "//") {
		returnTo = rt
	}

	loginCookieVal := loginStateCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     returnTo,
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
	if r.URL.Query().Get("stepup") == "1" {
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
				"sub", idToken.Subject,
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
		audit.Log(r.Context(), p.logger, audit.EventLoginGroupDenied, "sub", idToken.Subject)
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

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
	if u.Disabled || u.DeletedAt != nil {
		http.Error(w, "Account is disabled", http.StatusForbidden)
		return
	}

	var encRT []byte
	if oauthTok.RefreshToken != "" {
		encRT, err = p.masterKey.EncryptRefreshToken(oauthTok.RefreshToken)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
	if err := p.store.UpdateUserIdentity(r.Context(), u.ID, groups, now, encRT); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if p.appPasswords != nil {
		p.appPasswords.InvalidateUser(u.ID)
	}

	authTime := now.Unix()
	if idClaims.AuthTime != nil && *idClaims.AuthTime > 0 {
		authTime = *idClaims.AuthTime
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
	audit.Log(r.Context(), p.logger, audit.EventPortalLogin, "user_id", u.ID)

	returnTo := loginState.ReturnTo
	if !strings.HasPrefix(returnTo, "/_/") {
		returnTo = "/_/account"
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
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

	effectiveQuota := p.defaultQuota
	if u.QuotaBytes != nil {
		effectiveQuota = *u.QuotaBytes
	}
	quotaPct := 0
	if effectiveQuota > 0 {
		quotaPct = int(min(100, (u.UsedBytes*100)/effectiveQuota))
	}

	rows := make([]ui.TokenRow, 0, len(tokens))
	for _, tok := range tokens {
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
		rows = append(rows, ui.TokenRow{
			KeyID:        tok.KeyID,
			Name:         tok.Name,
			ReadOnly:     tok.ReadOnly,
			PathPrefix:   tok.PathPrefix,
			LastUsedText: lastUsed,
			ExpiresText:  tok.ExpiresAt.UTC().Format("2006-01-02"),
			Status:       status,
			Active:       active,
		})
	}

	suggestedUser := firstNonEmpty(u.Email, u.DisplayName, "davd")
	homeURL := strings.TrimRight(p.publicURL.String(), "/") + "/dav/home/"

	data := ui.AccountPageData{
		Authenticated:     true,
		DisplayName:       firstNonEmpty(u.DisplayName, u.Email, u.Subject),
		Email:             u.Email,
		SuggestedUsername: suggestedUser,
		HomeURL:           homeURL,
		UsedBytes:         u.UsedBytes,
		QuotaBytes:        effectiveQuota,
		UsedHuman:         ui.FormatBytes(u.UsedBytes),
		QuotaHuman:        ui.FormatBytes(effectiveQuota),
		QuotaPercent:      quotaPct,
		NeedsStepUp:       now.Sub(time.Unix(sess.AuthTime, 0).UTC()) > StepUpMaxAge,
		ErrorMessage:      errMsg,
		MintedToken:       mintedView,
		Tokens:            rows,
	}
	p.renderAccount(w, r, data)
}

func (p *PortalHandler) renderAccount(w http.ResponseWriter, r *http.Request, data ui.AccountPageData) {
	if err := ui.RenderAccount(w, data); err != nil {
		p.logger.ErrorContext(r.Context(), "render account template failed", "error", err)
	}
}

func (p *PortalHandler) handleMintToken(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		// Redirect same-origin instead of /_/login: CSP form-action 'self' blocks
		// form-initiated redirect chains that cross to the OIDC provider's origin.
		p.redirectWithError(w, r, "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
	}

	now := p.now().UTC()
	// Step-up authentication: minting requires an interactive login within the last 10 minutes (§2.2).
	// Redirect same-origin to /_/account, which renders a GET link to /_/login?stepup=1.
	if now.Sub(time.Unix(sess.AuthTime, 0).UTC()) > StepUpMaxAge {
		p.redirectWithError(w, r, "Please confirm your login before creating an app password.")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		p.redirectWithError(w, r, "Invalid form submission")
		return
	}

	name := r.FormValue("name")
	expiryDays, err := strconv.Atoi(r.FormValue("expiry_days"))
	if err != nil {
		p.redirectWithError(w, r, "Invalid expiry duration")
		return
	}
	readOnly := r.FormValue("read_only") == "1" || r.FormValue("read_only") == "on"
	pathPrefix := r.FormValue("path_prefix")

	plaintext, tok, err := p.appPasswords.Mint(r.Context(), MintAppPasswordRequest{
		UserID:     sess.UserID,
		Name:       name,
		ExpiryDays: expiryDays,
		ReadOnly:   readOnly,
		PathPrefix: pathPrefix,
	})
	if err != nil {
		if errors.Is(err, ErrInvalidAppPasswordInput) {
			p.redirectWithError(w, r, err.Error())
			return
		}
		p.logger.ErrorContext(r.Context(), "mint app password failed",
			"user_id", sess.UserID,
			"error", err,
		)
		p.redirectWithError(w, r, "Failed to create app password")
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventTokenMinted,
		"user_id", sess.UserID,
		"key_id", tok.KeyID,
		"read_only", tok.ReadOnly,
		"path_prefix", tok.PathPrefix,
	)

	davURL := strings.TrimRight(p.publicURL.String(), "/") + "/dav/home/"
	if tok.PathPrefix != "" {
		davURL = strings.TrimRight(p.publicURL.String(), "/") + "/dav" + tok.PathPrefix + "/"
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

	http.Redirect(w, r, "/_/account", http.StatusSeeOther)
}

func (p *PortalHandler) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectWithError(w, r, "Your session expired. Please sign in again.")
		return
	}
	if _, ok := p.requireActiveUser(w, r, sess); !ok {
		return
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

	if err := p.appPasswords.Revoke(r.Context(), keyID); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	audit.Log(r.Context(), p.logger, audit.EventTokenRevoked,
		"user_id", sess.UserID,
		"key_id", keyID,
	)

	http.Redirect(w, r, "/_/account", http.StatusSeeOther)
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

func (p *PortalHandler) redirectWithError(w http.ResponseWriter, r *http.Request, msg string) {
	if err := p.setEncryptedCookie(w, flashCookieName, flashCookie{
		ErrorMessage: msg,
		ExpiresAt:    p.now().UTC().Add(flashLifetime).Unix(),
	}, int(flashLifetime.Seconds())); err != nil {
		p.logger.WarnContext(r.Context(), "encode error flash cookie failed", "error", err)
	}
	http.Redirect(w, r, "/_/account", http.StatusSeeOther)
}

func (p *PortalHandler) currentSession(r *http.Request) (sessionCookie, bool) {
	var sess sessionCookie
	if err := p.readEncryptedCookie(r, sessionCookieName, &sess); err != nil {
		return sessionCookie{}, false
	}
	if sess.UserID == "" || p.now().UTC().Unix() > sess.ExpiresAt {
		return sessionCookie{}, false
	}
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
	return p.cookies.Decode(name, c.Value, dst)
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
	if uiResp.Subject != "" && uiResp.Subject != expectedSub {
		return nil, "", "", errors.New("userinfo sub mismatch")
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
