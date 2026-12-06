// Package devidp is a minimal OpenID Connect provider for local development only.
// It lets a developer sign in to the davd portal as any user with any groups, without
// an external IdP. It performs no real authentication and must never be exposed
// beyond localhost.
//
// Supported: discovery, JWKS, Authorization Code + PKCE (S256), nonce, auth_time
// (step-up), refresh_token, and userinfo. Access and refresh tokens are signed JWTs
// rather than server-side state, so they keep working across restarts as long as
// the signing key is persisted.
package devidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	codeLifetime    = time.Minute
	accessLifetime  = time.Hour
	idTokenLifetime = 10 * time.Minute
	refreshLifetime = 30 * 24 * time.Hour

	useAccess  = "access"
	useRefresh = "refresh"

	lastIdentityCookie = "devidp_last"
)

// Config configures the development provider.
type Config struct {
	// Issuer is the external https URL the provider is reachable at (behind a TLS proxy).
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURIs lists the exact redirect URIs accepted for ClientID.
	RedirectURIs []string
	Key          *rsa.PrivateKey
	// DefaultGroups pre-fills the login form's groups field.
	DefaultGroups []string
	Now           func() time.Time
}

// Identity is the user a developer chooses on the login form.
type Identity struct {
	Subject string   `json:"sub"`
	Name    string   `json:"name,omitempty"`
	Email   string   `json:"email,omitempty"`
	Groups  []string `json:"groups"`
}

type authCode struct {
	redirectURI   string
	codeChallenge string
	nonce         string
	scope         string
	authTime      int64
	identity      Identity
	expiresAt     time.Time
}

// Provider serves the OIDC endpoints.
type Provider struct {
	cfg    Config
	signer jose.Signer
	pub    jose.JSONWebKey

	mu    sync.Mutex
	codes map[string]authCode

	mux *http.ServeMux
}

// New validates cfg and returns a Provider.
func New(cfg Config) (*Provider, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		return nil, fmt.Errorf("devidp: issuer must be an absolute https URL, got %q", cfg.Issuer)
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("devidp: client ID and secret are required")
	}
	if len(cfg.RedirectURIs) == 0 {
		return nil, errors.New("devidp: at least one redirect URI is required")
	}
	if cfg.Key == nil {
		return nil, errors.New("devidp: signing key is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	pub := jose.JSONWebKey{Key: &cfg.Key.PublicKey, Algorithm: string(jose.RS256), Use: "sig"}
	thumb, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("devidp: key thumbprint: %w", err)
	}
	pub.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: cfg.Key, KeyID: pub.KeyID}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("devidp: signer: %w", err)
	}

	p := &Provider{
		cfg:    cfg,
		signer: signer,
		pub:    pub,
		codes:  make(map[string]authCode),
		mux:    http.NewServeMux(),
	}
	base := strings.TrimRight(issuer.Path, "/")
	p.mux.HandleFunc("GET "+base+"/.well-known/openid-configuration", p.handleDiscovery)
	p.mux.HandleFunc("GET "+base+"/jwks", p.handleJWKS)
	p.mux.HandleFunc("GET "+base+"/authorize", p.handleAuthorizeForm)
	p.mux.HandleFunc("POST "+base+"/authorize", p.handleAuthorizeSubmit)
	p.mux.HandleFunc("POST "+base+"/token", p.handleToken)
	p.mux.HandleFunc("GET "+base+"/userinfo", p.handleUserInfo)
	return p, nil
}

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p.mux.ServeHTTP(w, r)
}

func (p *Provider) endpoint(path string) string {
	return strings.TrimRight(p.cfg.Issuer, "/") + path
}

func (p *Provider) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.cfg.Issuer,
		"authorization_endpoint":                p.endpoint("/authorize"),
		"token_endpoint":                        p.endpoint("/token"),
		"jwks_uri":                              p.endpoint("/jwks"),
		"userinfo_endpoint":                     p.endpoint("/userinfo"),
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{string(jose.RS256)},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"scopes_supported":                      []string{"openid", "profile", "email", "groups", "offline_access"},
		"claims_supported":                      []string{"sub", "name", "preferred_username", "email", "groups", "auth_time", "nonce"},
	})
}

func (p *Provider) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{p.pub}})
}

// authorizeRequest holds the validated parameters carried from the form GET to its POST.
type authorizeRequest struct {
	RedirectURI   string
	State         string
	Nonce         string
	Scope         string
	CodeChallenge string
}

func (p *Provider) parseAuthorize(v url.Values) (authorizeRequest, error) {
	if v.Get("response_type") != "code" {
		return authorizeRequest{}, errors.New("response_type must be code")
	}
	if v.Get("client_id") != p.cfg.ClientID {
		return authorizeRequest{}, errors.New("unknown client_id")
	}
	redirectURI := v.Get("redirect_uri")
	if !slices.Contains(p.cfg.RedirectURIs, redirectURI) {
		return authorizeRequest{}, fmt.Errorf("redirect_uri %q is not registered", redirectURI)
	}
	if v.Get("code_challenge_method") != "S256" || v.Get("code_challenge") == "" {
		return authorizeRequest{}, errors.New("PKCE with code_challenge_method=S256 is required")
	}
	if !slices.Contains(strings.Fields(v.Get("scope")), "openid") {
		return authorizeRequest{}, errors.New("scope must include openid")
	}
	return authorizeRequest{
		RedirectURI:   redirectURI,
		State:         v.Get("state"),
		Nonce:         v.Get("nonce"),
		Scope:         v.Get("scope"),
		CodeChallenge: v.Get("code_challenge"),
	}, nil
}

var loginPage = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>davd dev IdP</title>
<style>
body{font-family:system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem;color:#1f2328}
.warn{background:#fff8c5;border:1px solid #d4a72c;padding:.6rem .8rem;border-radius:6px;font-size:.9rem}
label{display:block;margin:.9rem 0 .25rem;font-weight:600}
input[type=text],input[type=email]{width:100%;box-sizing:border-box;padding:.45rem;border:1px solid #d0d7de;border-radius:6px}
small{color:#59636e}
.actions{margin-top:1.2rem;display:flex;gap:.5rem}
button{padding:.5rem 1rem;border-radius:6px;border:1px solid #d0d7de;background:#f6f8fa;cursor:pointer}
button[value=approve]{background:#1f883d;border-color:#1f883d;color:#fff}
</style>
</head>
<body>
<h1>davd dev IdP</h1>
<p class="warn">Development only. Any identity entered here is accepted without a password.</p>
{{if .StepUp}}<p><small>The app asked you to sign in again (max_age={{.StepUp}}).</small></p>{{end}}
<form method="post">
{{range $k, $v := .Hidden}}<input type="hidden" name="{{$k}}" value="{{$v}}">
{{end}}
<label for="sub">Username (subject)</label>
<input type="text" id="sub" name="sub" value="{{.Identity.Subject}}" required autofocus>
<label for="name">Display name</label>
<input type="text" id="name" name="name" value="{{.Identity.Name}}">
<label for="email">Email</label>
<input type="email" id="email" name="email" value="{{.Identity.Email}}">
<label for="groups">Groups</label>
<input type="text" id="groups" name="groups" value="{{.Groups}}">
<small>Comma-separated. Leave empty for no groups.</small>
<div class="actions">
<button type="submit" name="decision" value="approve">Sign in</button>
<button type="submit" name="decision" value="deny">Deny</button>
</div>
</form>
</body>
</html>
`))

func (p *Provider) handleAuthorizeForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if _, err := p.parseAuthorize(q); err != nil {
		http.Error(w, "invalid authorization request: "+err.Error(), http.StatusBadRequest)
		return
	}
	id := Identity{Subject: "alice", Name: "Alice Developer", Email: "alice@example.com", Groups: p.cfg.DefaultGroups}
	if c, err := r.Cookie(lastIdentityCookie); err == nil {
		if raw, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			var last Identity
			if json.Unmarshal(raw, &last) == nil && last.Subject != "" {
				id = last
			}
		}
	}
	hidden := map[string]string{}
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "state", "nonce", "scope", "code_challenge", "code_challenge_method"} {
		hidden[k] = q.Get(k)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// form-action must allow the redirect_uri origin: browsers enforce it on the redirect after POST.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	_ = loginPage.Execute(w, map[string]any{
		"Hidden":   hidden,
		"Identity": id,
		"Groups":   strings.Join(id.Groups, ", "),
		"StepUp":   q.Get("max_age"),
	})
}

func (p *Provider) handleAuthorizeSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	req, err := p.parseAuthorize(r.PostForm)
	if err != nil {
		http.Error(w, "invalid authorization request: "+err.Error(), http.StatusBadRequest)
		return
	}
	params := url.Values{"iss": {p.cfg.Issuer}}
	if req.State != "" {
		params.Set("state", req.State)
	}
	if r.PostForm.Get("decision") != "approve" {
		params.Set("error", "access_denied")
		http.Redirect(w, r, withQuery(req.RedirectURI, params), http.StatusFound)
		return
	}

	id := Identity{
		Subject: strings.TrimSpace(r.PostForm.Get("sub")),
		Name:    strings.TrimSpace(r.PostForm.Get("name")),
		Email:   strings.TrimSpace(r.PostForm.Get("email")),
		Groups:  splitGroups(r.PostForm.Get("groups")),
	}
	if id.Subject == "" {
		http.Error(w, "username is required", http.StatusBadRequest)
		return
	}
	code, err := randomToken()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	now := p.cfg.Now()
	p.mu.Lock()
	for k, c := range p.codes {
		if now.After(c.expiresAt) {
			delete(p.codes, k)
		}
	}
	p.codes[code] = authCode{
		redirectURI:   req.RedirectURI,
		codeChallenge: req.CodeChallenge,
		nonce:         req.Nonce,
		scope:         req.Scope,
		authTime:      now.Unix(),
		identity:      id,
		expiresAt:     now.Add(codeLifetime),
	}
	p.mu.Unlock()

	if raw, err := json.Marshal(id); err == nil {
		http.SetCookie(w, &http.Cookie{
			Name:     lastIdentityCookie,
			Value:    base64.RawURLEncoding.EncodeToString(raw),
			Path:     "/",
			MaxAge:   int(refreshLifetime.Seconds()),
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}
	params.Set("code", code)
	http.Redirect(w, r, withQuery(req.RedirectURI, params), http.StatusFound)
}

// tokenClaims are the claims of the provider's own access and refresh JWTs.
type tokenClaims struct {
	jwt.Claims
	Use      string   `json:"token_use"`
	Scope    string   `json:"scope"`
	AuthTime int64    `json:"auth_time"`
	Identity Identity `json:"identity"`
}

func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	clientID, secret, ok := r.BasicAuth()
	if ok {
		// RFC 6749 §2.3.1: Basic credentials are form-urlencoded.
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if clientID != p.cfg.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.cfg.ClientSecret)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="devidp"`)
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		p.mu.Lock()
		code, found := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		p.mu.Unlock()
		if !found || p.cfg.Now().After(code.expiresAt) || code.redirectURI != r.PostForm.Get("redirect_uri") ||
			!pkceMatches(code.codeChallenge, r.PostForm.Get("code_verifier")) {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		p.issueTokens(w, code.identity, code.scope, code.authTime, code.nonce)
	case "refresh_token":
		claims, err := p.verifyToken(r.PostForm.Get("refresh_token"), useRefresh)
		if err != nil {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		p.issueTokens(w, claims.Identity, claims.Scope, claims.AuthTime, "")
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (p *Provider) issueTokens(w http.ResponseWriter, id Identity, scope string, authTime int64, nonce string) {
	now := p.cfg.Now()
	access, err := p.signToken(id, scope, authTime, useAccess, accessLifetime)
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	idClaims := map[string]any{
		"iss":                p.cfg.Issuer,
		"sub":                id.Subject,
		"aud":                p.cfg.ClientID,
		"iat":                now.Unix(),
		"exp":                now.Add(idTokenLifetime).Unix(),
		"auth_time":          authTime,
		"name":               id.Name,
		"preferred_username": id.Subject,
		"email":              id.Email,
		"groups":             nonNil(id.Groups),
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	idToken, err := jwt.Signed(p.signer).Claims(idClaims).Serialize()
	if err != nil {
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	resp := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(accessLifetime.Seconds()),
		"id_token":     idToken,
		"scope":        scope,
	}
	if slices.Contains(strings.Fields(scope), "offline_access") {
		refresh, err := p.signToken(id, scope, authTime, useRefresh, refreshLifetime)
		if err != nil {
			tokenError(w, http.StatusInternalServerError, "server_error")
			return
		}
		resp["refresh_token"] = refresh
	}
	writeJSON(w, http.StatusOK, resp)
}

// signToken signs an access or refresh JWT. Its audience is a provider endpoint, never the
// client ID, so the relying party can never accept it as an ID token.
func (p *Provider) signToken(id Identity, scope string, authTime int64, use string, lifetime time.Duration) (string, error) {
	now := p.cfg.Now()
	jti, err := randomToken()
	if err != nil {
		return "", err
	}
	return jwt.Signed(p.signer).Claims(tokenClaims{
		Issuer:   p.cfg.Issuer,
		Subject:  id.Subject,
		Audience: jwt.Audience{p.endpoint("/" + use)},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(lifetime)),
		ID:       jti,
		Use:      use,
		Scope:    scope,
		AuthTime: authTime,
		Identity: id,
	}).Serialize()
}

func (p *Provider) verifyToken(raw, use string) (tokenClaims, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return tokenClaims{}, err
	}
	var claims tokenClaims
	if err := tok.Claims(&p.cfg.Key.PublicKey, &claims); err != nil {
		return tokenClaims{}, err
	}
	if claims.Use != use {
		return tokenClaims{}, errors.New("wrong token type")
	}
	if err := claims.Validate(jwt.Expected{
		Issuer:      p.cfg.Issuer,
		AnyAudience: jwt.Audience{p.endpoint("/" + use)},
		Time:        p.cfg.Now(),
	}); err != nil {
		return tokenClaims{}, err
	}
	return claims, nil
}

func (p *Provider) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	claims, err := p.verifyToken(raw, useAccess)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	id := claims.Identity
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":                id.Subject,
		"name":               id.Name,
		"preferred_username": id.Subject,
		"email":              id.Email,
		"groups":             nonNil(id.Groups),
	})
}

func pkceMatches(challenge, verifier string) bool {
	if challenge == "" || verifier == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

func splitGroups(s string) []string {
	groups := []string{}
	for g := range strings.SplitSeq(s, ",") {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	return groups
}

func nonNil(groups []string) []string {
	if groups == nil {
		return []string{}
	}
	return groups
}

func withQuery(rawURL string, params url.Values) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + params.Encode()
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func tokenError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
