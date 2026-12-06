package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/store"
	"github.com/abraham/davd/internal/ui"
)

// OAuth broker lifetimes and limits (docs/AUTH.md §2.4–§2.5).
const (
	OAuthCodeLifetime         = 60 * time.Second
	OAuthAccessTokenLifetime  = time.Hour
	OAuthRefreshIdleLifetime  = 90 * 24 * time.Hour
	OAuthRefreshMaxLifetime   = 365 * 24 * time.Hour
	OAuthRefreshRetryGrace    = 30 * time.Second
	OAuthRegistrationsPerHour = 10

	maxOAuthQueryBytes   = 2048
	maxOAuthStateBytes   = 512
	maxOAuthJSONBytes    = 16 << 10
	maxRedirectURIs      = 5
	maxRedirectURIBytes  = 2048
	maxOAuthClientName   = 100
	oauthJanitorInterval = time.Hour
)

var (
	codeChallengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	codeVerifierRE  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// authorizeParams are the authorization request parameters, carried verbatim through
// step-up login and the consent form so every request can be re-validated from scratch.
var authorizeParams = []string{"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "resource"}

type authorizeRequest struct {
	client        *store.OAuthClient
	redirectURI   string
	state         string
	codeChallenge string
	write         bool
	offline       bool
	vault         string // "" means the user selects a vault on the consent page
	params        url.Values
}

// authorizeError is either rendered as a page (when the client or redirect_uri cannot be
// trusted, so redirecting would be an open redirect) or redirected back to the client.
type authorizeError struct {
	redirect    bool
	code        string
	description string
}

func (e *authorizeError) Error() string { return e.code + ": " + e.description }

// authorizeReturnPath is the step-up login return target that replays an authorization request.
func authorizeReturnPath(params url.Values) string {
	return "/_/oauth/authorize?" + params.Encode()
}

func pageError(desc string) *authorizeError {
	return &authorizeError{code: "invalid_request", description: desc}
}

func redirectError(code, desc string) *authorizeError {
	return &authorizeError{redirect: true, code: code, description: desc}
}

func (p *PortalHandler) parseAuthorizeRequest(ctx context.Context, vals url.Values) (*authorizeRequest, *authorizeError) {
	for _, k := range []string{"client_id", "redirect_uri"} {
		if len(vals[k]) > 1 {
			return nil, pageError("Duplicate " + k + " parameter.")
		}
	}
	clientID := vals.Get("client_id")
	if clientID == "" {
		return nil, pageError("The request is missing client_id.")
	}
	client, err := p.store.GetOAuthClient(ctx, clientID)
	if err != nil {
		return nil, pageError("This app is not registered with davd. Ask the app to connect again.")
	}
	redirectURI := vals.Get("redirect_uri")
	if redirectURI == "" || !matchRedirectURI(client.RedirectURIs, redirectURI) {
		return nil, pageError("The app's redirect address does not match its registration.")
	}

	req := &authorizeRequest{client: client, redirectURI: redirectURI, params: url.Values{}}
	for _, k := range authorizeParams {
		if v, ok := vals[k]; ok {
			req.params[k] = slices.Clone(v)
		}
	}
	if st := vals["state"]; len(st) == 1 && len(st[0]) <= maxOAuthStateBytes {
		req.state = st[0]
	}
	for _, k := range authorizeParams {
		if len(vals[k]) > 1 {
			if k == "resource" {
				return req, redirectError("invalid_target", "only one resource may be requested")
			}
			return req, redirectError("invalid_request", "duplicate "+k+" parameter")
		}
	}
	if len(authorizeReturnPath(req.params)) > maxLoginReturnBytes {
		return req, redirectError("invalid_request", "the authorization request is too large")
	}
	if req.state == "" {
		return req, redirectError("invalid_request", "state is required (at most 512 bytes)")
	}
	if vals.Get("response_type") != "code" {
		return req, redirectError("unsupported_response_type", "only response_type=code is supported")
	}
	if vals.Get("code_challenge_method") != "S256" || !codeChallengeRE.MatchString(vals.Get("code_challenge")) {
		return req, redirectError("invalid_request", "PKCE with code_challenge_method=S256 is required")
	}
	req.codeChallenge = vals.Get("code_challenge")
	write, offline, ok := parseScope(vals.Get("scope"))
	if !ok {
		return req, redirectError("invalid_scope", "scope must include exactly one of dav:read or dav:write")
	}
	req.write, req.offline = write, offline
	if raw, present := vals["resource"]; present {
		vault, err := parseResource(p.publicURL, raw[0])
		if err != nil {
			return req, redirectError("invalid_target", err.Error())
		}
		req.vault = vault
	}
	return req, nil
}

// parseScope requires exactly one of dav:read / dav:write; unknown scopes are ignored.
func parseScope(raw string) (write, offline, ok bool) {
	var read bool
	for s := range strings.FieldsSeq(raw) {
		switch s {
		case ScopeDAVRead:
			read = true
		case ScopeDAVWrite:
			write = true
		case ScopeOfflineAccess:
			offline = true
		}
	}
	return write, offline, read != write
}

func grantedScope(readOnly, offline bool) string {
	s := ScopeDAVWrite
	if readOnly {
		s = ScopeDAVRead
	}
	if offline {
		s += " " + ScopeOfflineAccess
	}
	return s
}

// validateRedirectURI enforces RFC 8252 native-app redirect URIs (§2.4) and returns the
// stored form: loopback URIs are stored without a port because any port is accepted.
func validateRedirectURI(raw string) (string, error) {
	invalid := errors.New("redirect URIs must be loopback (http://127.0.0.1/… or http://[::1]/…) or a reverse-DNS private-use scheme")
	if raw == "" || len(raw) > maxRedirectURIBytes || strings.ContainsAny(raw, "#*") {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme == "" {
		return "", invalid
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme == "http":
		host := u.Hostname()
		if host != "127.0.0.1" && host != "::1" {
			return "", invalid
		}
		u.Scheme = "http"
		u.Host = u.Hostname()
		if host == "::1" {
			u.Host = "[::1]"
		}
		return u.String(), nil
	case strings.Contains(scheme, "."):
		u.Scheme = scheme
		return u.String(), nil
	default:
		return "", invalid
	}
}

func isLoopbackRedirect(u *url.URL) bool {
	return strings.EqualFold(u.Scheme, "http") && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

// matchRedirectURI requires an exact match against a registered URI, except that loopback
// redirect URIs may use any port (RFC 8252 §7.3).
func matchRedirectURI(registered []string, got string) bool {
	gu, err := url.Parse(got)
	if err != nil || gu.Fragment != "" || gu.User != nil {
		return false
	}
	for _, reg := range registered {
		if reg == got {
			return true
		}
		ru, err := url.Parse(reg)
		if err != nil || !isLoopbackRedirect(ru) || !isLoopbackRedirect(gu) {
			continue
		}
		if ru.Hostname() == gu.Hostname() && ru.EscapedPath() == gu.EscapedPath() && ru.RawQuery == gu.RawQuery && gu.Scheme == "http" {
			return true
		}
	}
	return false
}

// redirectTargetLabel describes where the authorization code will be sent (§2.4).
func redirectTargetLabel(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err == nil && isLoopbackRedirect(u) {
		return "an app on this device"
	}
	if err == nil {
		return "the app that handles " + u.Scheme + ": links"
	}
	return "the app"
}

// consentFormAction returns the CSP form-action source for the validated redirect_uri.
// CSP host-sources cannot express IPv6 literals, so [::1] falls back to the http: scheme.
func consentFormAction(redirectURI string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return ""
	}
	if isLoopbackRedirect(u) {
		if u.Hostname() == "::1" {
			return "http:"
		}
		return "http://" + u.Host
	}
	return u.Scheme + ":"
}

func appendQuery(rawURL string, params url.Values) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (p *PortalHandler) redirectAuthorizeError(w http.ResponseWriter, r *http.Request, req *authorizeRequest, aerr *authorizeError) {
	params := url.Values{"error": {aerr.code}, "iss": {publicBase(p.publicURL)}}
	if aerr.description != "" {
		params.Set("error_description", aerr.description)
	}
	if req.state != "" {
		params.Set("state", req.state)
	}
	//nolint:gosec // G710: redirectURI exactly matches a URI registered for this client (RFC 8252 loopback port excepted)
	http.Redirect(w, r, appendQuery(req.redirectURI, params), http.StatusFound)
}

func (p *PortalHandler) renderOAuthError(w http.ResponseWriter, r *http.Request, status int, data ui.OAuthErrorData) {
	if err := ui.RenderOAuthError(w, status, data); err != nil {
		p.logger.ErrorContext(r.Context(), "render oauth error template failed", "error", err)
	}
}

func (p *PortalHandler) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > maxOAuthQueryBytes {
		p.renderOAuthError(w, r, http.StatusBadRequest, ui.OAuthErrorData{Message: "The authorization request is too large."})
		return
	}
	req, aerr := p.parseAuthorizeRequest(r.Context(), r.URL.Query())
	if aerr != nil {
		if aerr.redirect {
			p.redirectAuthorizeError(w, r, req, aerr)
			return
		}
		p.renderOAuthError(w, r, http.StatusBadRequest, ui.OAuthErrorData{Message: aerr.description})
		return
	}

	now := p.now().UTC()
	sess, ok := p.currentSession(r)
	if !ok || !sessionIsFresh(sess, now) {
		// Step-up via GET so the cross-origin IdP redirect is not a form submission (§4.3).
		http.Redirect(w, r, "/_/login?stepup=1&return="+url.QueryEscape(authorizeReturnPath(req.params)), http.StatusFound)
		return
	}
	u, ok := p.requireActiveUser(w, r, sess)
	if !ok {
		return
	}
	p.renderConsent(w, r, req, u)
}

func (p *PortalHandler) renderConsent(w http.ResponseWriter, r *http.Request, req *authorizeRequest, u *store.User) {
	data := ui.OAuthConsentData{
		ClientName:     req.client.ClientName,
		RedirectTarget: redirectTargetLabel(req.redirectURI),
		DisplayName:    firstNonEmpty(u.DisplayName, u.Email, u.Subject),
		Email:          u.Email,
		ReadOnlyLocked: !req.write,
		Offline:        req.offline,
	}
	for _, k := range authorizeParams {
		if v := req.params.Get(k); v != "" {
			data.Hidden = append(data.Hidden, ui.HiddenField{Name: k, Value: v})
		}
	}
	if req.vault != "" {
		exists, err := p.vaultExists(r.Context(), u.ID, req.vault)
		if err != nil {
			p.logger.ErrorContext(r.Context(), "lookup oauth target vault failed", "user_id", u.ID, "error", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if !exists {
			p.renderOAuthError(w, r, http.StatusNotFound, ui.OAuthErrorData{
				Message:     "The app asked for access to a vault named “" + req.vault + "”, which does not exist in your account.",
				ShowAccount: true,
			})
			return
		}
		data.PinnedVault = req.vault
	} else {
		vaults, err := p.listUserVaults(r.Context(), u.ID)
		if err != nil {
			p.logger.ErrorContext(r.Context(), "list vaults for oauth consent failed", "user_id", u.ID, "error", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if len(vaults) == 0 {
			p.renderOAuthError(w, r, http.StatusNotFound, ui.OAuthErrorData{
				Message:     "You don't have any vaults yet. Create one, then connect the app again.",
				ShowAccount: true,
			})
			return
		}
		for _, v := range vaults {
			data.Vaults = append(data.Vaults, v.Name)
		}
	}

	// The consent page's own CSP governs where its form (and the redirect after it) may go.
	formAction := "'self'"
	if target := consentFormAction(req.redirectURI); target != "" {
		formAction += " " + target
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'")
	if err := ui.RenderOAuthConsent(w, data); err != nil {
		p.logger.ErrorContext(r.Context(), "render oauth consent template failed", "error", err)
	}
}

func (p *PortalHandler) handleOAuthAuthorizeDecision(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	req, aerr := p.parseAuthorizeRequest(r.Context(), r.PostForm)
	if aerr != nil {
		if aerr.redirect {
			p.redirectAuthorizeError(w, r, req, aerr)
			return
		}
		p.renderOAuthError(w, r, http.StatusBadRequest, ui.OAuthErrorData{Message: aerr.description})
		return
	}

	now := p.now().UTC()
	sess, ok := p.currentSession(r)
	if !ok || !sessionIsFresh(sess, now) {
		p.renderOAuthError(w, r, http.StatusUnauthorized, ui.OAuthErrorData{
			Message:    "Your sign-in is no longer fresh. Confirm your login to continue.",
			ActionHref: "/_/login?stepup=1&return=" + url.QueryEscape(authorizeReturnPath(req.params)),
			ActionText: "Confirm login",
		})
		return
	}
	u, ok := p.requireActiveUser(w, r, sess)
	if !ok {
		return
	}

	if r.PostForm.Get("decision") != "approve" {
		audit.Log(r.Context(), p.logger, audit.EventOAuthGrantDenied, "user_id", u.ID, "client_id", req.client.ClientID)
		p.redirectAuthorizeError(w, r, req, &authorizeError{code: "access_denied"})
		return
	}

	vault := req.vault
	if vault == "" {
		v, err := validateVaultName(r.PostForm.Get("vault"))
		if err != nil {
			p.renderOAuthError(w, r, http.StatusBadRequest, ui.OAuthErrorData{Message: "Choose a vault to share with the app."})
			return
		}
		vault = v
	}
	exists, err := p.vaultExists(r.Context(), u.ID, vault)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if !exists {
		p.renderOAuthError(w, r, http.StatusNotFound, ui.OAuthErrorData{Message: "That vault does not exist.", ShowAccount: true})
		return
	}
	readOnly := !req.write || r.PostForm.Get("read_only") == "1"

	code, err := randomURLToken(32)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	grantID, err := randomURLToken(16)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if err := p.store.CreateOAuthCode(r.Context(), &store.OAuthCode{
		CodeHash:      p.appPasswords.hashOAuthCode(code),
		ClientID:      req.client.ClientID,
		UserID:        u.ID,
		RedirectURI:   req.redirectURI,
		CodeChallenge: req.codeChallenge,
		Resource:      VaultResource(p.publicURL, vault),
		PathPrefix:    "/home/" + vault,
		ReadOnly:      readOnly,
		Scope:         grantedScope(readOnly, req.offline),
		GrantID:       grantID,
		ExpiresAt:     now.Add(OAuthCodeLifetime),
	}); err != nil {
		p.logger.ErrorContext(r.Context(), "store oauth code failed", "user_id", u.ID, "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	audit.Log(r.Context(), p.logger, audit.EventOAuthGrantApproved,
		"user_id", u.ID,
		"client_id", req.client.ClientID,
		"grant_id", grantID,
		"path_prefix", "/home/"+vault,
		"read_only", readOnly,
	)
	//nolint:gosec // G710: redirectURI exactly matches a URI registered for this client (RFC 8252 loopback port excepted)
	http.Redirect(w, r, appendQuery(req.redirectURI, url.Values{
		"code":  {code},
		"state": {req.state},
		"iss":   {publicBase(p.publicURL)},
	}), http.StatusFound)
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
	DAVURL       string `json:"dav_url"`
}

func writeOAuthJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	body := map[string]string{"error": code}
	if desc != "" {
		body["error_description"] = desc
	}
	writeOAuthJSON(w, status, body)
}

func clientIPFromRequest(r *http.Request) string {
	if ci := server.ClientInfoFromContext(r.Context()); ci.IP.IsValid() {
		return ci.IP.String()
	}
	return ""
}

func (p *PortalHandler) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromRequest(r)
	if limiter := p.failureLimiter.Check(clientIP, ""); limiter != "" {
		server.SetRateLimited(r.Context(), limiter)
		w.Header().Set("Retry-After", "60")
		writeOAuthError(w, http.StatusTooManyRequests, "slow_down", "too many failed requests")
		return
	}
	var (
		clientID  string
		grantType string
	)
	fail := func(status int, oerr *oauthTokenError) {
		if p.failureLimiter != nil {
			p.failureLimiter.RecordFailure(clientIP, "")
		}
		p.recordOAuthAuth("failure")
		if !oerr.audited {
			audit.Warn(r.Context(), p.logger, audit.EventOAuthTokenFailed,
				"client_id", clientID,
				"grant_type", grantType,
				"error", oerr.code,
				"reason", oerr.reason,
			)
		}
		writeOAuthError(w, status, oerr.code, oerr.desc)
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, &oauthTokenError{code: "invalid_request", reason: "malformed", desc: "malformed form body"})
		return
	}
	form := r.PostForm
	grantType = boundedGrantType(form.Get("grant_type"))
	client, err := p.store.GetOAuthClient(r.Context(), form.Get("client_id"))
	if err != nil {
		// An unregistered client_id is attacker-controlled, so it is not logged.
		fail(http.StatusUnauthorized, &oauthTokenError{code: "invalid_client", reason: "unknown_client", desc: "unknown client_id"})
		return
	}
	clientID = client.ClientID

	var (
		resp  *oauthTokenResponse
		oerr  *oauthTokenError
		start = p.now().UTC()
	)
	switch form.Get("grant_type") {
	case "authorization_code":
		resp, oerr = p.exchangeAuthorizationCode(r.Context(), client, form, start)
	case "refresh_token":
		resp, oerr = p.exchangeRefreshToken(r.Context(), client, form, start)
	default:
		oerr = &oauthTokenError{code: "unsupported_grant_type", reason: "unsupported_grant_type", desc: "grant_type must be authorization_code or refresh_token"}
	}
	if oerr != nil {
		if oerr.internal != nil {
			p.logger.ErrorContext(r.Context(), "oauth token endpoint failed", "client_id", client.ClientID, "error", oerr.internal)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
		fail(http.StatusBadRequest, oerr)
		return
	}
	p.recordOAuthAuth("success")
	writeOAuthJSON(w, http.StatusOK, resp)
}

type oauthTokenError struct {
	code string
	desc string
	// reason is the bounded oauth_token_failed reason (docs/OBSERVABILITY.md §3.3).
	reason string
	// audited marks failures already reported by a dedicated event (code replay, refresh reuse).
	audited  bool
	internal error
}

func invalidGrant(reason, desc string) *oauthTokenError {
	return &oauthTokenError{code: "invalid_grant", reason: reason, desc: desc}
}

// boundedGrantType keeps the logged grant_type to the supported values.
func boundedGrantType(gt string) string {
	switch gt {
	case "authorization_code", "refresh_token":
		return gt
	case "":
		return ""
	default:
		return "other"
	}
}

func (p *PortalHandler) recordOAuthAuth(outcome string) {
	if p.metrics != nil {
		p.metrics.RecordAuth(MethodOAuthToken, outcome)
	}
}

func (p *PortalHandler) exchangeAuthorizationCode(ctx context.Context, client *store.OAuthClient, form url.Values, now time.Time) (*oauthTokenResponse, *oauthTokenError) {
	code, redirectURI, verifier := form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier")
	if code == "" || redirectURI == "" || verifier == "" {
		return nil, &oauthTokenError{code: "invalid_request", reason: "malformed", desc: "code, redirect_uri, and code_verifier are required"}
	}
	if !codeVerifierRE.MatchString(verifier) {
		return nil, &oauthTokenError{code: "invalid_request", reason: "malformed", desc: "malformed code_verifier"}
	}

	codeHash := p.appPasswords.hashOAuthCode(code)
	stored, err := p.store.GetOAuthCode(ctx, codeHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidGrant("code_unknown", "unknown authorization code")
	}
	if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	if stored.RedeemedAt != nil {
		return nil, p.revokeReplayedCode(ctx, client, stored, now)
	}

	if oerr := p.validateCodeExchange(ctx, client, stored, form, redirectURI, verifier, now); oerr != nil {
		// Burn the code so a failed exchange cannot be retried; a concurrent redemption
		// that already won is left to its own replay handling.
		if _, err := p.store.RedeemOAuthCode(ctx, codeHash, now); err != nil && !errors.Is(err, store.ErrCodeRedeemed) {
			return nil, &oauthTokenError{internal: err}
		}
		return nil, oerr
	}

	offline := slices.Contains(strings.Fields(stored.Scope), ScopeOfflineAccess)
	tmpl := store.AppToken{
		UserID:     stored.UserID,
		Name:       client.ClientName,
		ReadOnly:   stored.ReadOnly,
		PathPrefix: stored.PathPrefix,
		GrantID:    stored.GrantID,
		ClientID:   client.ClientID,
		CreatedAt:  now,
	}
	access, accessTok, refresh, refreshTok, err := p.appPasswords.newOAuthTokenPair(tmpl, offline, now.Add(OAuthRefreshIdleLifetime))
	if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	tokens := []*store.AppToken{accessTok}
	if refreshTok != nil {
		tokens = append(tokens, refreshTok)
	}
	// Burning the code and inserting its tokens is one transaction, so a concurrent replay
	// either finds the tokens to revoke or wins and has its own tokens revoked here.
	if winner, err := p.store.RedeemOAuthCode(ctx, codeHash, now, tokens...); errors.Is(err, store.ErrCodeRedeemed) {
		return nil, p.revokeReplayedCode(ctx, client, winner, now)
	} else if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	audit.Log(ctx, p.logger, audit.EventOAuthTokenIssued, "user_id", stored.UserID, "client_id", client.ClientID, "grant_id", stored.GrantID, "grant_type", "authorization_code")
	return p.tokenResponse(access, refresh, accessTok), nil
}

// revokeReplayedCode revokes everything issued from a code presented more than once (RFC 6749 §4.1.2).
func (p *PortalHandler) revokeReplayedCode(ctx context.Context, client *store.OAuthClient, code *store.OAuthCode, now time.Time) *oauthTokenError {
	keys, err := p.store.RevokeOAuthGrant(ctx, code.GrantID, now)
	if err != nil {
		return &oauthTokenError{internal: err}
	}
	p.appPasswords.InvalidateTokens(keys)
	audit.Warn(ctx, p.logger, audit.EventOAuthCodeReplay, "client_id", client.ClientID, "grant_id", code.GrantID, "tokens_revoked", len(keys))
	oerr := invalidGrant("", "authorization code already used")
	oerr.audited = true
	return oerr
}

func (p *PortalHandler) validateCodeExchange(ctx context.Context, client *store.OAuthClient, stored *store.OAuthCode, form url.Values, redirectURI, verifier string, now time.Time) *oauthTokenError {
	const mismatch = "authorization code is expired or was issued to a different client or redirect_uri"
	switch {
	case now.After(stored.ExpiresAt):
		return invalidGrant("code_expired", mismatch)
	case stored.ClientID != client.ClientID:
		return invalidGrant("client_mismatch", mismatch)
	case stored.RedirectURI != redirectURI:
		return invalidGrant("redirect_mismatch", mismatch)
	}
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(stored.CodeChallenge)) != 1 {
		return invalidGrant("pkce_mismatch", "code_verifier does not match code_challenge")
	}
	if raw, ok := form["resource"]; ok {
		vault, err := parseResource(p.publicURL, raw[0])
		if err != nil || len(raw) != 1 || VaultResource(p.publicURL, vault) != stored.Resource {
			return &oauthTokenError{code: "invalid_target", reason: "target_mismatch", desc: "resource does not match the authorization"}
		}
	}
	if oerr := p.requireGrantUserActive(ctx, stored.UserID); oerr != nil {
		return oerr
	}
	// The vault may have been deleted (and its name released) after consent (§5.1).
	vault, _ := strings.CutPrefix(stored.PathPrefix, "/home/")
	exists, err := p.vaultExists(ctx, stored.UserID, vault)
	if err != nil {
		return &oauthTokenError{internal: err}
	}
	if !exists {
		return invalidGrant("vault_missing", "the authorized vault no longer exists")
	}
	return nil
}

func (p *PortalHandler) exchangeRefreshToken(ctx context.Context, client *store.OAuthClient, form url.Values, now time.Time) (*oauthTokenResponse, *oauthTokenError) {
	parsed, err := ParseOAuthRefreshToken(form.Get("refresh_token"))
	if err != nil {
		return nil, invalidGrant("malformed", "malformed refresh_token")
	}
	old, err := p.appPasswords.lookupCredential(ctx, parsed, store.TokenKindOAuthRefresh)
	if err != nil {
		if errors.Is(err, ErrInvalidAppPassword) {
			return nil, invalidGrant("refresh_unknown", "unknown refresh_token")
		}
		return nil, &oauthTokenError{internal: err}
	}
	const unusable = "refresh_token is revoked, expired, or was issued to a different client"
	switch {
	case old.ClientID != client.ClientID:
		return nil, invalidGrant("client_mismatch", unusable)
	case old.RevokedAt != nil:
		return nil, invalidGrant("refresh_revoked", unusable)
	case now.After(old.ExpiresAt):
		return nil, invalidGrant("refresh_expired", unusable)
	}
	// dav:write implies dav:read, so a refresh may narrow a write grant to read-only access
	// tokens (RFC 6749 §6). The rotated refresh token keeps the original grant's scope.
	accessReadOnly := old.ReadOnly
	if raw := form.Get("scope"); raw != "" {
		allowed := []string{ScopeDAVRead, ScopeOfflineAccess}
		if !old.ReadOnly {
			allowed = append(allowed, ScopeDAVWrite)
		}
		write, _, ok := parseScope(raw)
		if !ok || slices.ContainsFunc(strings.Fields(raw), func(s string) bool { return !slices.Contains(allowed, s) }) {
			return nil, &oauthTokenError{code: "invalid_scope", reason: "scope_invalid", desc: "scope must name exactly one of dav:read or dav:write within the original grant"}
		}
		accessReadOnly = !write
	}
	if raw, ok := form["resource"]; ok {
		vault, err := parseResource(p.publicURL, raw[0])
		if err != nil || len(raw) != 1 || "/home/"+vault != old.PathPrefix {
			return nil, &oauthTokenError{code: "invalid_target", reason: "target_mismatch", desc: "resource does not match the grant"}
		}
	}
	if oerr := p.requireGrantUserActive(ctx, old.UserID); oerr != nil {
		return nil, oerr
	}

	started, err := p.store.OAuthGrantStartedAt(ctx, old.GrantID)
	if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	absolute := started.Add(OAuthRefreshMaxLifetime)
	if !now.Before(absolute) {
		return nil, invalidGrant("grant_expired", "grant reached its maximum lifetime; authorize the app again")
	}
	tmpl := store.AppToken{
		UserID:     old.UserID,
		Name:       old.Name,
		ReadOnly:   old.ReadOnly,
		PathPrefix: old.PathPrefix,
		GrantID:    old.GrantID,
		ClientID:   client.ClientID,
		CreatedAt:  now,
	}
	access, accessTok, refresh, refreshTok, err := p.appPasswords.newOAuthTokenPair(tmpl, true, minTime(now.Add(OAuthRefreshIdleLifetime), absolute))
	if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	accessTok.ReadOnly = accessReadOnly
	revoked, err := p.store.RotateRefreshToken(ctx, old.KeyID, now, OAuthRefreshRetryGrace, accessTok, refreshTok)
	p.appPasswords.InvalidateTokens(revoked)
	if errors.Is(err, store.ErrRefreshTokenReused) {
		audit.Warn(ctx, p.logger, audit.EventOAuthRefreshReuse, "user_id", old.UserID, "client_id", client.ClientID, "grant_id", old.GrantID, "tokens_revoked", len(revoked))
		oerr := invalidGrant("", "refresh_token was already used; the grant has been revoked")
		oerr.audited = true
		return nil, oerr
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, invalidGrant("refresh_revoked", "refresh_token is revoked")
	}
	if err != nil {
		return nil, &oauthTokenError{internal: err}
	}
	audit.Log(ctx, p.logger, audit.EventOAuthTokenIssued, "user_id", old.UserID, "client_id", client.ClientID, "grant_id", old.GrantID, "grant_type", "refresh_token")
	return p.tokenResponse(access, refresh, accessTok), nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (p *PortalHandler) requireGrantUserActive(ctx context.Context, userID string) *oauthTokenError {
	u, err := p.store.GetUser(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return invalidGrant("account_inactive", "account no longer exists")
	}
	if err != nil {
		return &oauthTokenError{internal: err}
	}
	if u.Disabled || u.DeletedAt != nil {
		return invalidGrant("account_inactive", "account is disabled")
	}
	return nil
}

func (p *PortalHandler) tokenResponse(access, refresh string, accessTok *store.AppToken) *oauthTokenResponse {
	vault, _ := strings.CutPrefix(accessTok.PathPrefix, "/home/")
	return &oauthTokenResponse{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    int64(OAuthAccessTokenLifetime.Seconds()),
		RefreshToken: refresh,
		Scope:        grantedScope(accessTok.ReadOnly, refresh != ""),
		DAVURL:       VaultDAVURL(p.publicURL, vault),
	}
}

func (p *PortalHandler) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	form := r.PostForm
	if form.Get("token") == "" || form.Get("client_id") == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token and client_id are required")
		return
	}
	client, err := p.store.GetOAuthClient(r.Context(), form.Get("client_id"))
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}

	now := p.now().UTC()
	raw := form.Get("token")
	var (
		tok  *store.AppToken
		kind string
	)
	if parsed, err := ParseOAuthAccessToken(raw); err == nil {
		kind = store.TokenKindOAuthAccess
		tok, err = p.appPasswords.lookupCredential(r.Context(), parsed, kind)
		if err != nil {
			tok = nil
		}
	} else if parsed, err := ParseOAuthRefreshToken(raw); err == nil {
		kind = store.TokenKindOAuthRefresh
		tok, err = p.appPasswords.lookupCredential(r.Context(), parsed, kind)
		if err != nil {
			tok = nil
		}
	}
	// Unknown tokens and tokens of other clients are ignored with 200 (RFC 7009 §2.2).
	if tok != nil && tok.ClientID == client.ClientID {
		if kind == store.TokenKindOAuthRefresh {
			keys, err := p.store.RevokeOAuthGrant(r.Context(), tok.GrantID, now)
			if err != nil {
				writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "")
				return
			}
			p.appPasswords.InvalidateTokens(keys)
		} else if err := p.appPasswords.Revoke(r.Context(), tok.KeyID); err != nil {
			writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "")
			return
		}
		audit.Log(r.Context(), p.logger, audit.EventOAuthGrantRevoked, "user_id", tok.UserID, "client_id", client.ClientID, "grant_id", tok.GrantID, "via", "revocation_endpoint")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

type registrationRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
}

func validClientName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > maxOAuthClientName || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (p *PortalHandler) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOAuthJSONBytes))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "request body too large or unreadable")
		return
	}
	var req registrationRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "body must be a JSON object")
		return
	}
	name := strings.TrimSpace(req.ClientName)
	if !validClientName(name) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "client_name must be 1–100 printable characters")
		return
	}
	if req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "only public clients (token_endpoint_auth_method=none) are supported")
		return
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported grant_type "+g)
			return
		}
	}
	for _, rt := range req.ResponseTypes {
		if rt != "code" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported response_type "+rt)
			return
		}
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "between 1 and 5 redirect_uris are required")
		return
	}
	uris := make([]string, 0, len(req.RedirectURIs))
	for _, raw := range req.RedirectURIs {
		norm, err := validateRedirectURI(raw)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
		if !slices.Contains(uris, norm) {
			uris = append(uris, norm)
		}
	}

	clientID, err := randomBase62(24)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	now := p.now().UTC()
	if err := p.store.CreateOAuthClient(r.Context(), &store.OAuthClient{
		ClientID: clientID, ClientName: name, RedirectURIs: uris, CreatedAt: now,
	}); err != nil {
		p.logger.ErrorContext(r.Context(), "register oauth client failed", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	audit.Log(r.Context(), p.logger, audit.EventOAuthClientRegistered,
		"client_id", clientID,
		"client_name", name,
		"client_ip", clientIPFromRequest(r),
	)
	writeOAuthJSON(w, http.StatusCreated, registrationResponse{
		ClientID:                clientID,
		ClientIDIssuedAt:        now.Unix(),
		ClientName:              name,
		RedirectURIs:            uris,
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
	})
}

func (p *PortalHandler) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.currentSession(r)
	if !ok {
		p.redirectToWithError(w, r, "/_/account", "Your session expired. Please sign in again.")
		return
	}
	u, ok := p.requireActiveUser(w, r, sess)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPortalFormBytes)
	_ = r.ParseForm()
	redirectTarget := "/_/account"
	if rt := r.FormValue("return"); isSafePortalReturn(rt) {
		redirectTarget = rt
	}

	grantID := chi.URLParam(r, "grantID")
	tokens, err := p.store.ListUserAppTokens(r.Context(), u.ID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	owned := slices.ContainsFunc(tokens, func(t *store.AppToken) bool { return t.GrantID != "" && t.GrantID == grantID })
	if !owned {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	if err := p.revokeGrant(r.Context(), u.ID, grantID, "portal"); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	redirectPortal(w, r, redirectTarget)
}

func (p *PortalHandler) revokeGrant(ctx context.Context, userID, grantID, via string) error {
	keys, err := p.store.RevokeOAuthGrant(ctx, grantID, p.now().UTC())
	if err != nil {
		return err
	}
	p.appPasswords.InvalidateTokens(keys)
	audit.Log(ctx, p.logger, audit.EventOAuthGrantRevoked, "user_id", userID, "grant_id", grantID, "via", via)
	return nil
}

// RunOAuthJanitor periodically garbage-collects stale authorization codes and DCR clients.
func RunOAuthJanitor(ctx context.Context, st store.Store, now func() time.Time, logger *slog.Logger) {
	ticker := time.NewTicker(oauthJanitorInterval)
	defer ticker.Stop()
	for {
		if err := st.DeleteStaleOAuthState(ctx, now().UTC()); err != nil && ctx.Err() == nil {
			logger.Warn("oauth state cleanup failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
