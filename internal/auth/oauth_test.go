package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/store"
)

type oauthTestEnv struct {
	t       *testing.T
	srv     *server.Server
	portal  *PortalHandler
	st      *store.SQLiteStore
	user    *store.User
	session *http.Cookie

	mu  sync.Mutex
	now time.Time

	logMu sync.Mutex
	logs  bytes.Buffer
}

func (e *oauthTestEnv) Write(p []byte) (int, error) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return e.logs.Write(p)
}

// auditEvents returns the decoded audit records named event logged so far.
func (e *oauthTestEnv) auditEvents(event string) []map[string]any {
	e.t.Helper()
	e.logMu.Lock()
	defer e.logMu.Unlock()
	var out []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(e.logs.String()), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			e.t.Fatalf("decode log line %q: %v", line, err)
		}
		if rec["audit"] == true && rec["event"] == event {
			out = append(out, rec)
		}
	}
	return out
}

func (e *oauthTestEnv) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *oauthTestEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func newOAuthTestEnv(t *testing.T) *oauthTestEnv {
	t.Helper()
	e := &oauthTestEnv{t: t, now: time.Now().UTC().Truncate(time.Second)}
	dir := t.TempDir()
	mk, _, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	st, err := store.OpenSQLite(t.Context(), filepath.Join(dir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	issuer := "https://auth.example.com/"
	u, err := st.EnsureUser(t.Context(), store.UserIdentity{Issuer: issuer, Subject: "alice", DisplayName: "Alice", Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(t.Context(), u.ID, nil, e.now, nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}
	localStore := newTestLocalStore(t, u.ID, "Notes", "Photos")

	logger := slog.New(slog.NewJSONHandler(e, nil))
	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse(issuer)
	appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(e.clock))
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:      pubURL,
		OIDC:           NewOIDCService(issuer, nil, logger),
		Store:          st,
		LocalStore:     localStore,
		MasterKey:      mk,
		AppPasswords:   appSvc,
		ClientID:       "davd",
		ClientSecret:   "secret",
		Logger:         logger,
		FailureLimiter: NewAuthFailureLimiter(),
	}, WithPortalClock(e.clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}
	encoded, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
		UserID: u.ID, AuthTime: e.now.Unix(), IssuedAt: e.now.Unix(), ExpiresAt: e.now.Add(SessionLifetime).Unix(),
	})
	if err != nil {
		t.Fatalf("encode session: %v", err)
	}

	davH := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, st), logger)
	e.srv = server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "secret"},
	}, logger,
		server.WithDAVHandler(Middleware(pubURL, appSvc, logger)(davH)),
		server.WithAccountHandler(portal),
		server.WithProtectedResourceMetadata(ProtectedResourceMetadataHandler(pubURL)),
		server.WithAuthorizationServerMetadata(AuthorizationServerMetadataHandler(pubURL)),
	)
	e.portal, e.st, e.user = portal, st, u
	e.session = &http.Cookie{Name: sessionCookieName, Value: encoded}
	return e
}

// do sends a request through the full server. browser adds the portal session cookie and
// same-origin fetch metadata; otherwise the request looks like a native app.
func (e *oauthTestEnv) do(method, target string, body io.Reader, headers map[string]string, browser bool) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-Proto", "https")
	if browser {
		req.AddCookie(e.session)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *oauthTestEnv) postForm(target string, form url.Values, browser bool) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPost, target, strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, browser)
}

func (e *oauthTestEnv) register(redirectURIs ...string) string {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"client_name": "Sync App", "redirect_uris": redirectURIs})
	rec := e.do(http.MethodPost, "/_/oauth/register", strings.NewReader(string(body)), map[string]string{"Content-Type": "application/json"}, false)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("register = %d: %s", rec.Code, rec.Body.String())
	}
	var resp registrationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		e.t.Fatalf("decode registration: %v", err)
	}
	return resp.ClientID
}

func pkcePair() (verifier, challenge string) {
	verifier = strings.Repeat("v", 20) + "-verifier-0123456789abcdefghij"
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeParamsFor(clientID, redirectURI, scope, resource, challenge string) url.Values {
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"xyz-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if resource != "" {
		v.Set("resource", resource)
	}
	return v
}

// approve submits the consent form and returns the authorization code from the redirect.
func (e *oauthTestEnv) approve(params url.Values, extra url.Values) string {
	e.t.Helper()
	form := url.Values{}
	maps.Copy(form, params)
	maps.Copy(form, extra)
	form.Set("decision", "approve")
	rec := e.postForm("/_/oauth/authorize", form, true)
	if rec.Code != http.StatusFound {
		e.t.Fatalf("approve = %d: %s", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		e.t.Fatalf("parse redirect: %v", err)
	}
	q := loc.Query()
	if q.Get("state") != "xyz-state" || q.Get("iss") != "https://dav.example.com" || q.Get("code") == "" {
		e.t.Fatalf("approve redirect = %s", loc)
	}
	return q.Get("code")
}

func (e *oauthTestEnv) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	rec := e.postForm("/_/oauth/token", form, false)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		e.t.Errorf("token endpoint Cache-Control = %q, want no-store", cc)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func (e *oauthTestEnv) davStatus(method, target, authz string) int {
	e.t.Helper()
	var body io.Reader
	if method == http.MethodPut {
		body = strings.NewReader("data")
	}
	return e.do(method, target, body, map[string]string{"Authorization": authz}, false).Code
}

func TestOAuthBrokerEndToEnd(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5555/cb"
	clientID := e.register("http://127.0.0.1/cb")
	verifier, challenge := pkcePair()
	params := authorizeParamsFor(clientID, redirectURI, "dav:write offline_access", "https://dav.example.com/dav/home/Notes/", challenge)

	// Without a fresh session, authorize steps up through a GET login carrying the full request.
	rec := e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, nil, false)
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc, "/_/login?stepup=1&return=") {
		t.Fatalf("authorize without session = (%d, %q)", rec.Code, loc)
	}
	if ret, _ := url.Parse(loc); !strings.HasPrefix(ret.Query().Get("return"), "/_/oauth/authorize?") {
		t.Fatalf("step-up return = %q", ret.Query().Get("return"))
	}

	// Consent page: unverified label, signed-in account, pinned vault, scoped CSP form-action.
	rec = e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, map[string]string{"Sec-Fetch-Site": ""}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("consent page = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	for _, want := range []string{"unverified app", "alice@example.com", "<strong>Notes</strong>", "an app on this device", `name="code_challenge"`} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page missing %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' http://127.0.0.1:5555;") {
		t.Errorf("consent CSP = %q, want form-action scoped to the redirect origin", csp)
	}

	code := e.approve(params, nil)
	exchange := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "resource": {"https://dav.example.com/dav/home/Notes"},
	}
	status, body := e.token(exchange)
	if status != http.StatusOK {
		t.Fatalf("code exchange = %d %v", status, body)
	}
	access, _ := body["access_token"].(string)
	refresh, _ := body["refresh_token"].(string)
	if !strings.HasPrefix(access, "davd_oa_") || !strings.HasPrefix(refresh, "davd_or_") ||
		body["scope"] != "dav:write offline_access" || body["dav_url"] != "https://dav.example.com/dav/home/Notes/" || body["expires_in"] != float64(3600) {
		t.Fatalf("token response = %v", body)
	}

	// The access token works only as Bearer and only inside the granted vault.
	if got := e.davStatus(http.MethodPut, "/dav/home/Notes/a.txt", "Bearer "+access); got != http.StatusCreated {
		t.Fatalf("PUT in granted vault = %d, want 201", got)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Photos/", "Bearer "+access); got != http.StatusForbidden {
		t.Errorf("GET other vault = %d, want 403", got)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:"+access))
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/a.txt", basic); got != http.StatusUnauthorized {
		t.Errorf("access token via Basic = %d, want 401", got)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/a.txt", "Bearer "+refresh); got != http.StatusUnauthorized {
		t.Errorf("refresh token as Bearer = %d, want 401", got)
	}

	// Replaying the code fails and revokes everything issued from it.
	if status, body := e.token(exchange); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("code replay = %d %v, want invalid_grant", status, body)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/a.txt", "Bearer "+access); got != http.StatusUnauthorized {
		t.Fatalf("access token after code replay = %d, want 401", got)
	}
}

func TestOAuthRefreshRotationAndRevocation(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "com.example.sync:/cb"
	clientID := e.register(redirectURI)
	verifier, challenge := pkcePair()
	params := authorizeParamsFor(clientID, redirectURI, "dav:write offline_access", "", challenge)

	// Without a pinned vault, the consent page must not pre-select one.
	rec := e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, map[string]string{"Sec-Fetch-Site": ""}, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("consent page = %d: %s", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	if !strings.Contains(page, `name="vault" value="Photos"`) {
		t.Fatalf("consent page does not list vaults: %s", page)
	}
	if strings.Contains(page, "checked") {
		t.Error("consent page pre-selects a vault")
	}
	noVault := url.Values{}
	maps.Copy(noVault, params)
	noVault.Set("decision", "approve")
	if rec := e.postForm("/_/oauth/authorize", noVault, true); rec.Code != http.StatusBadRequest {
		t.Errorf("approve without vault = %d, want 400", rec.Code)
	}

	// User-selected vault, downgraded to read-only on the consent page.
	code := e.approve(params, url.Values{"vault": {"Photos"}, "read_only": {"1"}})
	status, body := e.token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	if status != http.StatusOK || body["scope"] != "dav:read offline_access" || body["dav_url"] != "https://dav.example.com/dav/home/Photos/" {
		t.Fatalf("exchange = %d %v", status, body)
	}
	access0, refresh0 := body["access_token"].(string), body["refresh_token"].(string)
	if got := e.davStatus(http.MethodPut, "/dav/home/Photos/x.txt", "Bearer "+access0); got != http.StatusForbidden {
		t.Errorf("PUT with read-only grant = %d, want 403", got)
	}

	refreshForm := func(tok string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {tok}}
	}
	status, body = e.token(refreshForm(refresh0))
	if status != http.StatusOK {
		t.Fatalf("refresh = %d %v", status, body)
	}
	access1, refresh1 := body["access_token"].(string), body["refresh_token"].(string)
	if refresh1 == refresh0 || access1 == access0 {
		t.Fatal("refresh did not rotate tokens")
	}

	// Another client cannot use the refresh token.
	otherClient := e.register("http://127.0.0.1/other")
	if status, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {otherClient}, "refresh_token": {refresh1}}); status != http.StatusBadRequest {
		t.Errorf("refresh by other client = %d, want 400", status)
	}

	// Replaying refresh0 after the 30 s grace revokes the whole grant.
	e.advance(OAuthRefreshRetryGrace + time.Second)
	if status, body := e.token(refreshForm(refresh0)); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse = %d %v, want invalid_grant", status, body)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Photos/", "Bearer "+access1); got != http.StatusUnauthorized {
		t.Errorf("access token after reuse detection = %d, want 401", got)
	}
	if status, _ := e.token(refreshForm(refresh1)); status != http.StatusBadRequest {
		t.Errorf("successor refresh after reuse detection = %d, want 400", status)
	}

	// A new grant revoked through RFC 7009 using its refresh token.
	code = e.approve(params, url.Values{"vault": {"Notes"}})
	_, body = e.token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	access2, refresh2 := body["access_token"].(string), body["refresh_token"].(string)
	if rec := e.postForm("/_/oauth/revoke", url.Values{"token": {refresh2}, "client_id": {otherClient}}, false); rec.Code != http.StatusOK {
		t.Fatalf("revoke by other client = %d, want 200 (ignored)", rec.Code)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/", "Bearer "+access2); got == http.StatusUnauthorized {
		t.Fatal("revocation by another client must be ignored")
	}
	if rec := e.postForm("/_/oauth/revoke", url.Values{"token": {refresh2}, "client_id": {clientID}}, false); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200", rec.Code)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/", "Bearer "+access2); got != http.StatusUnauthorized {
		t.Errorf("access token after grant revocation = %d, want 401", got)
	}
}

func TestOAuthAuthorizeRejectsUntrustedRequests(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	clientID := e.register("http://127.0.0.1/cb")
	_, challenge := pkcePair()
	base := authorizeParamsFor(clientID, "http://127.0.0.1:7000/cb", "dav:write", "", challenge)

	with := func(k, v string) url.Values {
		p := url.Values{}
		maps.Copy(p, base)
		if v == "" {
			p.Del(k)
		} else {
			p.Set(k, v)
		}
		return p
	}

	// Untrusted client or redirect_uri: render an error page, never redirect.
	for name, params := range map[string]url.Values{
		"unknown client":       with("client_id", "nope"),
		"unregistered path":    with("redirect_uri", "http://127.0.0.1:7000/evil"),
		"non-loopback host":    with("redirect_uri", "http://evil.example.com/cb"),
		"missing redirect_uri": with("redirect_uri", ""),
	} {
		rec := e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, nil, true)
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Errorf("%s: authorize = (%d, %q), want 400 page without redirect", name, rec.Code, rec.Header().Get("Location"))
		}
	}

	// Other errors are redirected back with error, state, and iss.
	for name, tc := range map[string]struct {
		params url.Values
		want   string
	}{
		"both scopes":     {with("scope", "dav:read dav:write"), "invalid_scope"},
		"no dav scope":    {with("scope", "offline_access"), "invalid_scope"},
		"plain pkce":      {with("code_challenge_method", "plain"), "invalid_request"},
		"foreign host":    {with("resource", "https://evil.example.com/dav/home/Notes"), "invalid_target"},
		"sub-path target": {with("resource", "https://dav.example.com/dav/home/Notes/sub"), "invalid_target"},
		"token response":  {with("response_type", "token"), "unsupported_response_type"},
	} {
		rec := e.do(http.MethodGet, "/_/oauth/authorize?"+tc.params.Encode(), nil, nil, true)
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusFound || loc == nil || loc.Query().Get("error") != tc.want ||
			loc.Query().Get("state") != "xyz-state" || loc.Query().Get("iss") != "https://dav.example.com" {
			t.Errorf("%s: authorize = (%d, %q), want redirect with error=%s", name, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}

	// A pinned vault that does not exist renders an error page.
	if rec := e.do(http.MethodGet, "/_/oauth/authorize?"+with("resource", "https://dav.example.com/dav/home/Missing").Encode(), nil, nil, true); rec.Code != http.StatusNotFound {
		t.Errorf("missing vault = %d, want 404", rec.Code)
	}

	// Denying consent redirects with access_denied.
	form := with("", "")
	form.Set("decision", "deny")
	rec := e.postForm("/_/oauth/authorize", form, true)
	if loc, _ := url.Parse(rec.Header().Get("Location")); rec.Code != http.StatusFound || loc.Query().Get("error") != "access_denied" {
		t.Errorf("deny = (%d, %q), want access_denied redirect", rec.Code, rec.Header().Get("Location"))
	}
}

func TestOAuthRegistrationValidation(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	for name, body := range map[string]string{
		"https redirect":     `{"client_name":"A","redirect_uris":["https://app.example.com/cb"]}`,
		"localhost redirect": `{"client_name":"A","redirect_uris":["http://localhost:8080/cb"]}`,
		"javascript scheme":  `{"client_name":"A","redirect_uris":["javascript:alert(1)"]}`,
		"dotless scheme":     `{"client_name":"A","redirect_uris":["myapp:/cb"]}`,
		"fragment":           `{"client_name":"A","redirect_uris":["http://127.0.0.1/cb#x"]}`,
		"missing name":       `{"redirect_uris":["http://127.0.0.1/cb"]}`,
		"confidential":       `{"client_name":"A","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
	} {
		if rec := e.do(http.MethodPost, "/_/oauth/register", strings.NewReader(body), nil, false); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: register = %d, want 400", name, rec.Code)
		}
	}

	// Loopback redirect URIs are stored without a port and match any port.
	rec := e.do(http.MethodPost, "/_/oauth/register", strings.NewReader(`{"client_name":"Sync","redirect_uris":["http://127.0.0.1:9999/cb","http://[::1]/cb"]}`), nil, false)
	var resp registrationResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusCreated || strings.Join(resp.RedirectURIs, ",") != "http://127.0.0.1/cb,http://[::1]/cb" {
		t.Fatalf("register loopback = %d %+v", rec.Code, resp)
	}
}

func TestOAuthDiscoveryMetadataAndVaultChallenges(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)

	var prm ProtectedResourceMetadata
	rec := e.do(http.MethodGet, "/.well-known/oauth-protected-resource/dav/home/My%20Vault", nil, nil, false)
	_ = json.Unmarshal(rec.Body.Bytes(), &prm)
	if rec.Code != http.StatusOK || prm.Resource != "https://dav.example.com/dav/home/My%20Vault" ||
		len(prm.AuthorizationServers) != 1 || prm.AuthorizationServers[0] != "https://dav.example.com" {
		t.Fatalf("vault metadata = %d %+v", rec.Code, prm)
	}
	rec = e.do(http.MethodGet, "/.well-known/oauth-protected-resource", nil, nil, false)
	_ = json.Unmarshal(rec.Body.Bytes(), &prm)
	if prm.Resource != "https://dav.example.com" || prm.AuthorizationServers[0] != "https://dav.example.com" {
		t.Fatalf("root metadata = %+v", prm)
	}
	for _, bad := range []string{"/dav/home/a/b", "/dav/home/.hidden", "/elsewhere"} {
		if rec := e.do(http.MethodGet, "/.well-known/oauth-protected-resource"+bad, nil, nil, false); rec.Code != http.StatusNotFound {
			t.Errorf("metadata %s = %d, want 404", bad, rec.Code)
		}
	}

	var as AuthorizationServerMetadata
	rec = e.do(http.MethodGet, "/.well-known/oauth-authorization-server", nil, nil, false)
	_ = json.Unmarshal(rec.Body.Bytes(), &as)
	if as.Issuer != "https://dav.example.com" || as.TokenEndpoint != "https://dav.example.com/_/oauth/token" || !as.AuthorizationResponseISSParamSupported {
		t.Fatalf("AS metadata = %+v", as)
	}

	challenge := func(path string) string {
		rec := e.do("PROPFIND", path, nil, nil, false)
		vals := rec.Header().Values("WWW-Authenticate")
		if rec.Code != http.StatusUnauthorized || len(vals) != 2 || !strings.HasPrefix(vals[0], "Basic ") {
			t.Fatalf("PROPFIND %s = %d %v", path, rec.Code, vals)
		}
		return vals[1]
	}
	if got := challenge("/dav/home/Notes/sub/file.txt"); got != `Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource/dav/home/Notes"` {
		t.Errorf("vault challenge = %s", got)
	}
	if got := challenge("/dav/home/"); got != `Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource"` {
		t.Errorf("home challenge = %s", got)
	}
	// IdP-style JWTs are rejected as invalid_token without any IdP interaction.
	rec = e.do(http.MethodGet, "/dav/home/Notes/", nil, map[string]string{"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.e30.sig"}, false)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Values("WWW-Authenticate")[1], `error="invalid_token"`) {
		t.Errorf("JWT bearer = %d %v", rec.Code, rec.Header().Values("WWW-Authenticate"))
	}
}

// connect runs the full authorization code flow for vault and returns the access token.
func (e *oauthTestEnv) connect(clientID, redirectURI, vault string) string {
	e.t.Helper()
	verifier, challenge := pkcePair()
	params := authorizeParamsFor(clientID, redirectURI, "dav:write offline_access", "https://dav.example.com/dav/home/"+vault, challenge)
	code := e.approve(params, nil)
	status, body := e.token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	if status != http.StatusOK {
		e.t.Fatalf("exchange = %d %v", status, body)
	}
	return body["access_token"].(string)
}

func TestPortalConnectedAppsListedAndRevocable(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5000/cb"
	clientID := e.register("http://127.0.0.1/cb")
	access := e.connect(clientID, redirectURI, "Notes")

	acct := e.do(http.MethodGet, "/_/account", nil, nil, true).Body.String()
	if !strings.Contains(acct, "1 connected app") || !strings.Contains(acct, "0 app passwords") {
		t.Errorf("account page does not separate connected apps from app passwords")
	}
	vaultPage := e.do(http.MethodGet, "/_/vaults/Notes", nil, nil, true).Body.String()
	if !strings.Contains(vaultPage, "Connected Apps") || !strings.Contains(vaultPage, "<strong>Sync App</strong>") {
		t.Fatalf("vault page does not list the connected app")
	}

	tokens, err := e.st.ListUserAppTokens(t.Context(), e.user.ID)
	if err != nil || len(tokens) == 0 {
		t.Fatalf("ListUserAppTokens: %v", err)
	}
	grantID := tokens[0].GrantID
	if rec := e.postForm("/_/account/grants/not-mine/revoke", url.Values{}, true); rec.Code != http.StatusNotFound {
		t.Errorf("revoke unknown grant = %d, want 404", rec.Code)
	}
	rec := e.postForm("/_/account/grants/"+grantID+"/revoke", url.Values{"return": {"/_/vaults/Notes"}}, true)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/vaults/Notes" {
		t.Fatalf("revoke grant = (%d, %q)", rec.Code, rec.Header().Get("Location"))
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/", "Bearer "+access); got != http.StatusUnauthorized {
		t.Errorf("access token after portal revoke = %d, want 401", got)
	}

	// Deleting the vault revokes grants scoped to it.
	access = e.connect(clientID, redirectURI, "Notes")
	if rec := e.postForm("/_/vaults/Notes/delete", url.Values{"confirm": {"1"}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete vault = %d", rec.Code)
	}
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/", "Bearer "+access); got != http.StatusUnauthorized {
		t.Errorf("access token after vault deletion = %d, want 401", got)
	}
}

func TestStalenessWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	active := []*store.AppToken{{ExpiresAt: now.Add(time.Hour)}}
	at := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }

	tests := []struct {
		name      string
		validated *time.Time
		tokens    []*store.AppToken
		want      string
	}{
		{"recently validated", at(90 * time.Minute), active, ""},
		{"no active credentials", at(20 * time.Hour), nil, ""},
		{"lagging", at(20 * time.Hour), active, "within 5 hours"},
		{"already stale", at(25 * time.Hour), active, "have stopped working"},
		{"never validated", nil, active, "will not work"},
	}
	for _, tc := range tests {
		got := stalenessWarning(&store.User{IdentityValidatedAt: tc.validated}, tc.tokens, now)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: stalenessWarning = %q, want containing %q", tc.name, got, tc.want)
		}
	}
}

// racingCodeStore lets a competing redemption of the same code commit between the token
// endpoint's read of the code and its own atomic redemption.
type racingCodeStore struct {
	store.Store
	once sync.Once
	race func(codeHash []byte)
}

func (s *racingCodeStore) GetOAuthCode(ctx context.Context, codeHash []byte) (*store.OAuthCode, error) {
	c, err := s.Store.GetOAuthCode(ctx, codeHash)
	s.once.Do(func() { s.race(codeHash) })
	return c, err
}

func TestOAuthConcurrentCodeRedemptionRevokesWinner(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5000/cb"
	clientID := e.register("http://127.0.0.1/cb")
	verifier, challenge := pkcePair()
	code := e.approve(authorizeParamsFor(clientID, redirectURI, "dav:write offline_access", "https://dav.example.com/dav/home/Notes", challenge), nil)

	var winnerKey string
	e.portal.store = &racingCodeStore{Store: e.st, race: func(codeHash []byte) {
		stored, err := e.st.GetOAuthCode(t.Context(), codeHash)
		if err != nil {
			t.Errorf("GetOAuthCode: %v", err)
			return
		}
		winnerKey = "racewinner01"
		if _, err := e.st.RedeemOAuthCode(t.Context(), codeHash, e.clock(), &store.AppToken{
			KeyID: winnerKey, UserID: stored.UserID, Name: "attacker", SecretHash: []byte("x"),
			PathPrefix: stored.PathPrefix, ExpiresAt: e.clock().Add(time.Hour),
			Kind: store.TokenKindOAuthAccess, GrantID: stored.GrantID, ClientID: stored.ClientID,
		}); err != nil {
			t.Errorf("competing RedeemOAuthCode: %v", err)
		}
	}}

	status, body := e.token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("exchange losing the race = %d %v, want invalid_grant", status, body)
	}
	tok, err := e.st.GetAppToken(t.Context(), winnerKey)
	if err != nil || tok.RevokedAt == nil {
		t.Fatalf("tokens of the competing redemption were not revoked: %+v, %v", tok, err)
	}
}

func TestOAuthCodeForDeletedVaultCannotBeExchanged(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5000/cb"
	clientID := e.register("http://127.0.0.1/cb")
	verifier, challenge := pkcePair()
	params := authorizeParamsFor(clientID, redirectURI, "dav:write", "https://dav.example.com/dav/home/Notes", challenge)
	exchange := func(code string) int {
		status, _ := e.token(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
			"redirect_uri": {redirectURI}, "code_verifier": {verifier},
		})
		return status
	}

	// Codes outstanding when the vault is deleted are removed.
	code := e.approve(params, nil)
	if rec := e.postForm("/_/vaults/Notes/delete", url.Values{"confirm": {"1"}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete vault = %d", rec.Code)
	}
	if got := exchange(code); got != http.StatusBadRequest {
		t.Errorf("exchange after vault deletion = %d, want 400", got)
	}

	// A code that survives (e.g. inserted concurrently with the deletion) is rejected at exchange.
	if err := e.st.CreateOAuthCode(t.Context(), &store.OAuthCode{
		CodeHash: e.portal.appPasswords.hashOAuthCode("late-code"), ClientID: clientID, UserID: e.user.ID,
		RedirectURI: redirectURI, CodeChallenge: challenge, Resource: "https://dav.example.com/dav/home/Notes",
		PathPrefix: "/home/Notes", Scope: "dav:write", GrantID: "late-grant", ExpiresAt: e.clock().Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateOAuthCode: %v", err)
	}
	if got := exchange("late-code"); got != http.StatusBadRequest {
		t.Errorf("exchange for deleted vault = %d, want 400", got)
	}
}

// lateCredentialStore inserts credentials for a vault right after the first vault revocation
// sweep, as a concurrent app-password mint or code exchange that already confirmed the vault
// existed would.
type lateCredentialStore struct {
	store.Store
	once sync.Once
	late func()
}

func (s *lateCredentialStore) RevokeVaultAccess(ctx context.Context, userID, vaultPrefix string, revokedAt time.Time) ([]string, error) {
	keys, err := s.Store.RevokeVaultAccess(ctx, userID, vaultPrefix, revokedAt)
	s.once.Do(s.late)
	return keys, err
}

func TestDeleteVaultRevokesCredentialsCreatedConcurrently(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	add := func(keyID, kind, pathPrefix string) {
		t.Helper()
		tok := &store.AppToken{
			KeyID: keyID, UserID: e.user.ID, Name: keyID, Kind: kind, SecretHash: []byte("x"),
			PathPrefix: pathPrefix, ExpiresAt: e.clock().Add(time.Hour), CreatedAt: e.clock(),
		}
		if kind != store.TokenKindAppPassword {
			tok.GrantID, tok.ClientID = "grant-"+keyID, "client"
		}
		if err := e.st.CreateAppToken(t.Context(), tok); err != nil {
			t.Fatalf("CreateAppToken(%s): %v", keyID, err)
		}
	}
	add("existing0001", store.TokenKindAppPassword, "/home/Notes")
	add("sibling00001", store.TokenKindAppPassword, "/home/Notes2")
	e.portal.store = &lateCredentialStore{Store: e.st, late: func() {
		add("latemint0001", store.TokenKindAppPassword, "/home/Notes")
		add("latesub00001", store.TokenKindAppPassword, "/home/Notes/sub")
		add("lateoauth001", store.TokenKindOAuthAccess, "/home/Notes")
	}}

	if rec := e.postForm("/_/vaults/Notes/delete", url.Values{"confirm": {"1"}}, true); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
		t.Fatalf("delete vault = (%d, %q)", rec.Code, rec.Header().Get("Location"))
	}
	for _, keyID := range []string{"existing0001", "latemint0001", "latesub00001", "lateoauth001"} {
		if tok, err := e.st.GetAppToken(t.Context(), keyID); err != nil || tok.RevokedAt == nil {
			t.Errorf("%s survived vault deletion: %+v, %v", keyID, tok, err)
		}
	}
	if tok, err := e.st.GetAppToken(t.Context(), "sibling00001"); err != nil || tok.RevokedAt != nil {
		t.Errorf("token for sibling vault Notes2 was revoked: %+v, %v", tok, err)
	}
}

func TestVaultNamesMustMatchExactly(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	clientID := e.register("http://127.0.0.1/cb")
	_, challenge := pkcePair()

	// On case-insensitive filesystems Stat("notes") finds "Notes", but credentials bind to the
	// exact name, so differently spelled names must not resolve to the vault.
	if rec := e.postForm("/_/vaults/notes/delete", url.Values{"confirm": {"1"}}, true); rec.Code != http.StatusNotFound {
		t.Errorf("delete differently cased vault = %d, want 404", rec.Code)
	}
	if ok, err := e.portal.vaultExists(t.Context(), e.user.ID, "Notes"); err != nil || !ok {
		t.Fatalf("vault Notes after rejected delete: exists=%v err=%v", ok, err)
	}
	params := authorizeParamsFor(clientID, "http://127.0.0.1:5000/cb", "dav:write", "https://dav.example.com/dav/home/notes", challenge)
	if rec := e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, nil, true); rec.Code != http.StatusNotFound {
		t.Errorf("consent for differently cased vault = %d, want 404", rec.Code)
	}
}

func TestOAuthAuthorizeRequestFitsStepUpLoginCookie(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5000/cb"
	clientID := e.register("http://127.0.0.1/cb")
	_, challenge := pkcePair()

	// Characters that re-encode to %XX can triple a state that is within its 512-byte limit.
	params := authorizeParamsFor(clientID, redirectURI, "dav:write", "", challenge)
	params.Set("state", strings.Repeat(":", 500))
	rec := e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, nil, false)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), redirectURI) || loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("oversized authorize request = (%d, %q), want invalid_request redirect to the client", rec.Code, loc)
	}

	// The largest accepted request still fits in the login state cookie after step-up.
	params.Set("state", strings.Repeat("s", 512))
	params.Set("scope", "dav:write offline_access x")
	params.Set("scope", params.Get("scope")+strings.Repeat("x", maxLoginReturnBytes-len(authorizeReturnPath(params))))
	if n := len(authorizeReturnPath(params)); n != maxLoginReturnBytes {
		t.Fatalf("test setup: return path is %d bytes, want %d", n, maxLoginReturnBytes)
	}
	rec = e.do(http.MethodGet, "/_/oauth/authorize?"+params.Encode(), nil, nil, false)
	loc, _ = url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || loc.Path != "/_/login" {
		t.Fatalf("max-size authorize request without session = (%d, %q), want step-up redirect", rec.Code, loc)
	}
	if _, err := e.portal.cookies.Encode(loginCookieName, loginStateCookie{
		State: strings.Repeat("s", 43), Nonce: strings.Repeat("n", 43), CodeVerifier: strings.Repeat("v", 43),
		ReturnTo: loc.Query().Get("return"), StepUp: true, ExpiresAt: e.clock().Unix(),
	}); err != nil {
		t.Fatalf("login state cookie for max-size authorize request: %v", err)
	}
}

func TestOAuthRefreshCanNarrowWriteGrantToReadOnly(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5000/cb"
	clientID := e.register("http://127.0.0.1/cb")
	verifier, challenge := pkcePair()
	code := e.approve(authorizeParamsFor(clientID, redirectURI, "dav:write offline_access", "https://dav.example.com/dav/home/Notes", challenge), nil)
	_, body := e.token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier},
	})
	refresh := func(tok, scope string) (int, map[string]any) {
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {tok}}
		if scope != "" {
			form.Set("scope", scope)
		}
		return e.token(form)
	}

	status, body := refresh(body["refresh_token"].(string), "dav:read")
	if status != http.StatusOK || body["scope"] != "dav:read offline_access" {
		t.Fatalf("narrowing refresh = %d %v, want dav:read access token", status, body)
	}
	if got := e.davStatus(http.MethodPut, "/dav/home/Notes/n.txt", "Bearer "+body["access_token"].(string)); got != http.StatusForbidden {
		t.Errorf("PUT with narrowed access token = %d, want 403", got)
	}
	if status, body := refresh(body["refresh_token"].(string), "dav:read dav:write"); status != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Errorf("refresh with both dav scopes = %d %v, want invalid_scope", status, body)
	}

	// The rotated refresh token keeps the original write scope.
	status, body = refresh(body["refresh_token"].(string), "")
	if status != http.StatusOK || body["scope"] != "dav:write offline_access" {
		t.Fatalf("refresh without scope = %d %v, want the original dav:write grant", status, body)
	}
	if got := e.davStatus(http.MethodPut, "/dav/home/Notes/n.txt", "Bearer "+body["access_token"].(string)); got != http.StatusCreated {
		t.Errorf("PUT with full-scope access token = %d, want 201", got)
	}
}

func TestOAuthTokenFailuresAreAuditedWithBoundedReasons(t *testing.T) {
	t.Parallel()
	e := newOAuthTestEnv(t)
	const redirectURI = "http://127.0.0.1:5555/cb"
	clientID := e.register("http://127.0.0.1/cb")
	verifier, challenge := pkcePair()
	params := authorizeParamsFor(clientID, redirectURI, "dav:read", "https://dav.example.com/dav/home/Notes/", challenge)

	// A wrong code_verifier is a pkce_mismatch and burns the code.
	wrongVerifier := strings.Repeat("w", 43)
	code := e.approve(params, nil)
	exchange := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {wrongVerifier},
	}
	if status, _ := e.token(exchange); status != http.StatusBadRequest {
		t.Fatalf("exchange with wrong verifier = %d, want 400", status)
	}
	// An unregistered client_id is attacker-controlled and must not be logged.
	if status, _ := e.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"attacker-chosen"}}); status != http.StatusUnauthorized {
		t.Fatalf("unknown client = %d, want 401", status)
	}
	// Replaying the burned code is reported as oauth_code_replay, not oauth_token_failed.
	exchange.Set("code_verifier", verifier)
	if status, _ := e.token(exchange); status != http.StatusBadRequest {
		t.Fatalf("code replay = %d, want 400", status)
	}

	failed := e.auditEvents(audit.EventOAuthTokenFailed)
	if len(failed) != 2 {
		t.Fatalf("oauth_token_failed events = %v, want 2", failed)
	}
	if f := failed[0]; f["reason"] != "pkce_mismatch" || f["error"] != "invalid_grant" || f["client_id"] != clientID || f["grant_type"] != "authorization_code" || f["level"] != "WARN" {
		t.Errorf("pkce failure event = %v", f)
	}
	if f := failed[1]; f["reason"] != "unknown_client" || f["error"] != "invalid_client" || f["client_id"] != "" || f["grant_type"] != "refresh_token" {
		t.Errorf("unknown client event = %v", f)
	}
	if f := failed[0]; f["request_id"] == nil || f["request_id"] == "" {
		t.Errorf("token endpoint audit event lacks request_id: %v", f)
	}
	if got := len(e.auditEvents(audit.EventOAuthCodeReplay)); got != 1 {
		t.Errorf("oauth_code_replay events = %d, want 1", got)
	}
	if strings.Contains(e.logs.String(), "attacker-chosen") {
		t.Errorf("unregistered client_id leaked into logs")
	}

	// /dav failures report the normalized oauth_bearer method and carry request correlation.
	if got := e.davStatus(http.MethodGet, "/dav/home/Notes/", "Bearer davd_oa_bogus"); got != http.StatusUnauthorized {
		t.Fatalf("bogus bearer = %d, want 401", got)
	}
	authFail := e.auditEvents(audit.EventAuthFailure)
	if len(authFail) != 1 || authFail[0]["auth_method"] != MethodOAuthBearer || authFail[0]["request_id"] == nil {
		t.Errorf("auth_failure events = %v", authFail)
	}
}
