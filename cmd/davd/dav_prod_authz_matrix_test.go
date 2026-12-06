//go:build !davdtest

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/devidp"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

const (
	matrixPublicOrigin = "https://dav.example.com"
	matrixClientID     = "davd-matrix"
	matrixClientSecret = "matrix-client-secret"
	matrixRequiredGrp  = "dav-users"
)

// sharedMatrixRSAKey avoids generating a fresh 2048-bit RSA key for every subtest.
var sharedMatrixRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic("generate matrix rsa key: " + err.Error())
	}
	return k
})

type oauthClientFixture struct {
	clientID    string
	redirectURI string
}

type oauthGrantFixture struct {
	accessToken  string
	refreshToken string
	grantID      string
}

type matrixEnv struct {
	t          *testing.T
	srv        *server.Server
	metricsSrv *server.MetricsServer
	refs       prodRuntimeRefs
	db         *store.SQLiteStore
	localStore *storage.LocalStore
	idp        *devidp.Provider
	idpSrv     *httptest.Server

	clockMu sync.Mutex
	now     time.Time

	ipSeq atomic.Uint32

	aliceID    string
	bobID      string
	disabledID string

	aliceFreshSession       *http.Cookie
	aliceStaleStepUpSession *http.Cookie
	bobFreshSession         *http.Cookie
	disabledSession         *http.Cookie

	aliceNotesRWBasic string
	aliceNotesROBasic string
	aliceTeamRWBasic  string
	aliceRevokedBasic string
	aliceExpiredBasic string
	bobHomeRWBasic    string
	bobTeamRWBasic    string
	disabledBasic     string
	staleBasic        string
	groupRemovedBasic string

	clientA oauthClientFixture
	clientB oauthClientFixture

	aliceNotesRWOAuth oauthGrantFixture
	aliceNotesROOAuth oauthGrantFixture
	aliceRevokedOAuth oauthGrantFixture
	aliceExpiredOAuth oauthGrantFixture
	disabledOAuth     oauthGrantFixture
	staleOAuth        oauthGrantFixture
	groupRemovedOAuth oauthGrantFixture

	rawIdPJWT string
}

func (e *matrixEnv) clock() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.now
}

func (e *matrixEnv) setClock(t time.Time) {
	e.clockMu.Lock()
	e.now = t
	e.clockMu.Unlock()
}

// nextClientIP returns a distinct TEST-NET IP so per-IP rate limits never cross-talk
// across subtests regardless of -shuffle order.
func (e *matrixEnv) nextClientIP() string {
	n := e.ipSeq.Add(1)
	return fmt.Sprintf("198.51.%d.%d", (n/250)%250+1, n%250+1)
}

type reqOpts struct {
	https      bool // default true via doHTTPS
	forwarded  bool // include trusted proxy headers
	headers    map[string]string
	cookies    []*http.Cookie
	sameOrigin bool
	crossSite  bool
	basicPass  string
	bearer     string
}

func (e *matrixEnv) do(method, target string, body io.Reader, opts reqOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:44321"
	if opts.forwarded {
		req.Header.Set("X-Forwarded-For", e.nextClientIP())
		if opts.https {
			req.Header.Set("X-Forwarded-Proto", "https")
		} else {
			req.Header.Set("X-Forwarded-Proto", "http")
		}
	}
	if opts.sameOrigin {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", matrixPublicOrigin)
	}
	if opts.crossSite {
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
	}
	if opts.basicPass != "" {
		req.SetBasicAuth("user", opts.basicPass)
	}
	if opts.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+opts.bearer)
	}
	for _, c := range opts.cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *matrixEnv) doHTTPS(method, target string, body io.Reader, opts reqOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	opts.forwarded = true
	opts.https = true
	return e.do(method, target, body, opts)
}

func (e *matrixEnv) doForm(target string, form url.Values, opts reqOpts) *httptest.ResponseRecorder {
	e.t.Helper()
	if opts.headers == nil {
		opts.headers = map[string]string{}
	}
	opts.headers["Content-Type"] = "application/x-www-form-urlencoded"
	return e.doHTTPS(http.MethodPost, target, strings.NewReader(form.Encode()), opts)
}

func findCookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func assertSessionCleared(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	c := findCookie(rec.Result(), "__Host-davd-session")
	if c == nil || c.MaxAge >= 0 {
		t.Errorf("expected __Host-davd-session to be cleared (MaxAge < 0), got %v", rec.Result().Cookies())
	}
}

func (e *matrixEnv) loginAs(sub, name, email string, groups []string, stepUp bool) (*httptest.ResponseRecorder, *http.Cookie) {
	e.t.Helper()
	loginTarget := "/_/login"
	if stepUp {
		loginTarget = "/_/login?stepup=1"
	}
	loginRec := e.doHTTPS(http.MethodGet, loginTarget, nil, reqOpts{})
	if loginRec.Code != http.StatusFound {
		e.t.Fatalf("GET %s = %d, want 302 (body=%q)", loginTarget, loginRec.Code, loginRec.Body.String())
	}
	loginCookie := findCookie(loginRec.Result(), "__Host-davd-login")
	if loginCookie == nil {
		e.t.Fatalf("GET %s did not set __Host-davd-login", loginTarget)
	}
	authURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		e.t.Fatalf("parse IdP auth URL: %v", err)
	}
	form := url.Values{}
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "state", "nonce", "scope", "code_challenge", "code_challenge_method"} {
		if v := authURL.Query().Get(k); v != "" {
			form.Set(k, v)
		}
	}
	form.Set("sub", sub)
	form.Set("name", name)
	form.Set("email", email)
	form.Set("groups", strings.Join(groups, ", "))
	form.Set("decision", "approve")

	idpReq := httptest.NewRequest(http.MethodPost, authURL.Path, strings.NewReader(form.Encode()))
	idpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	idpRec := httptest.NewRecorder()
	e.idp.ServeHTTP(idpRec, idpReq)
	if idpRec.Code != http.StatusFound {
		e.t.Fatalf("IdP POST /authorize = %d, want 302 (body=%q)", idpRec.Code, idpRec.Body.String())
	}
	cbURL, err := url.Parse(idpRec.Header().Get("Location"))
	if err != nil {
		e.t.Fatalf("parse callback URL: %v", err)
	}
	cbRec := e.doHTTPS(http.MethodGet, cbURL.RequestURI(), nil, reqOpts{
		cookies: []*http.Cookie{loginCookie},
	})
	return cbRec, findCookie(cbRec.Result(), "__Host-davd-session")
}

func (e *matrixEnv) mustLogin(sub, name, email string, groups []string, stepUp bool) *http.Cookie {
	e.t.Helper()
	rec, sess := e.loginAs(sub, name, email, groups, stepUp)
	if rec.Code != http.StatusSeeOther || sess == nil {
		e.t.Fatalf("login %s failed: status=%d cookie=%v body=%q", sub, rec.Code, sess, rec.Body.String())
	}
	return sess
}

func (e *matrixEnv) mustCreateVault(sess *http.Cookie, name string) {
	e.t.Helper()
	rec := e.doForm("/_/vaults", url.Values{"name": {name}}, reqOpts{
		cookies:    []*http.Cookie{sess},
		sameOrigin: true,
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_/vaults/") {
		e.t.Fatalf("create vault %q = (%d, %q), want 303 to /_/vaults/...", name, rec.Code, rec.Header().Get("Location"))
	}
}

func (e *matrixEnv) registerOAuthClient(name, redirectURI string) oauthClientFixture {
	e.t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"client_name":                name,
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	rec := e.doHTTPS(http.MethodPost, "/_/oauth/register", bytes.NewReader(payload), reqOpts{
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("register client %q = %d, want 201 (body=%q)", name, rec.Code, rec.Body.String())
	}
	var resp struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.ClientID == "" {
		e.t.Fatalf("decode client registration: err=%v body=%q", err, rec.Body.String())
	}
	return oauthClientFixture{clientID: resp.ClientID, redirectURI: redirectURI}
}

func makePKCE(seed string) (verifier, challenge string) {
	verifier = seed + strings.Repeat("a", max(0, 48-len(seed)))
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func (e *matrixEnv) authorizeOAuthCode(sess *http.Cookie, client oauthClientFixture, vault, scope, challenge string) string {
	e.t.Helper()
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {client.clientID},
		"redirect_uri":          {client.redirectURI},
		"scope":                 {scope},
		"state":                 {"matrix-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {matrixPublicOrigin + "/dav/home/" + url.PathEscape(vault)},
		"decision":              {"approve"},
	}
	rec := e.doForm("/_/oauth/authorize", form, reqOpts{
		cookies:    []*http.Cookie{sess},
		sameOrigin: true,
	})
	if rec.Code != http.StatusFound {
		e.t.Fatalf("POST /_/oauth/authorize = %d, want 302 (body=%q)", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		e.t.Fatalf("parse authorize redirect: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" {
		e.t.Fatalf("authorize redirect missing code: %q", loc.String())
	}
	return code
}

func (e *matrixEnv) mintOAuthGrant(sess *http.Cookie, userID string, client oauthClientFixture, vault, scope string) oauthGrantFixture {
	e.t.Helper()
	verifier, challenge := makePKCE("matrix-pkce-" + vault + "-" + client.clientID)
	code := e.authorizeOAuthCode(sess, client, vault, scope, challenge)

	tokRec := e.doForm("/_/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {client.clientID},
		"code":          {code},
		"redirect_uri":  {client.redirectURI},
		"code_verifier": {verifier},
	}, reqOpts{})
	if tokRec.Code != http.StatusOK {
		e.t.Fatalf("POST /_/oauth/token = %d, want 200 (body=%q)", tokRec.Code, tokRec.Body.String())
	}
	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &resp); err != nil || resp.AccessToken == "" {
		e.t.Fatalf("decode oauth token: err=%v body=%q", err, tokRec.Body.String())
	}
	parsed, err := auth.ParseOAuthAccessToken(resp.AccessToken)
	if err != nil {
		e.t.Fatalf("ParseOAuthAccessToken: %v", err)
	}
	tok, err := e.db.GetAppToken(e.t.Context(), parsed.KeyID)
	if err != nil {
		e.t.Fatalf("GetAppToken(%s): %v", parsed.KeyID, err)
	}
	if tok.UserID != userID {
		e.t.Fatalf("minted grant user = %s, want %s", tok.UserID, userID)
	}
	return oauthGrantFixture{
		accessToken:  resp.AccessToken,
		refreshToken: resp.RefreshToken,
		grantID:      tok.GrantID,
	}
}

func (e *matrixEnv) mintRawIdPJWT() string {
	e.t.Helper()
	verifier, challenge := makePKCE("raw-idp-jwt")
	redirectURI := matrixPublicOrigin + "/_/callback"
	form := url.Values{
		"response_type":         {"code"},
		"client_id":             {matrixClientID},
		"redirect_uri":          {redirectURI},
		"state":                 {"s1"},
		"nonce":                 {"n1"},
		"scope":                 {"openid profile email groups"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"sub":                   {"alice"},
		"name":                  {"Alice"},
		"email":                 {"alice@example.com"},
		"groups":                {"dav-users, eng"},
		"decision":              {"approve"},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authRec := httptest.NewRecorder()
	e.idp.ServeHTTP(authRec, authReq)
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"client_id":     {matrixClientID},
		"client_secret": {matrixClientSecret},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	e.idp.ServeHTTP(tokRec, tokReq)
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &resp); err != nil || resp.AccessToken == "" {
		e.t.Fatalf("mint raw IdP JWT failed: status=%d body=%q", tokRec.Code, tokRec.Body.String())
	}
	return resp.AccessToken
}

func (e *matrixEnv) vaultExistsOnDisk(userID, vault string) bool {
	e.t.Helper()
	homeFS, err := e.localStore.OpenUser(userID)
	if err != nil {
		return false
	}
	defer homeFS.Close()
	fi, err := homeFS.Stat(e.t.Context(), vault)
	return err == nil && fi.IsDir()
}

func (e *matrixEnv) seedDAVFile(pass, davPath, content string) {
	e.t.Helper()
	rec := e.doHTTPS(http.MethodPut, davPath, strings.NewReader(content), reqOpts{basicPass: pass})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusNoContent {
		e.t.Fatalf("seed PUT %s = %d, want 201/204 (body=%q)", davPath, rec.Code, rec.Body.String())
	}
}

func newMatrixEnv(t *testing.T) *matrixEnv {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Second)
	e := &matrixEnv{t: t, now: base.Add(-2 * time.Hour)}

	var idpHandler http.Handler
	e.idpSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(e.idpSrv.Close)

	idpClient := e.idpSrv.Client()
	t.Cleanup(idpClient.CloseIdleConnections)

	provider, err := devidp.New(devidp.Config{
		Issuer:       e.idpSrv.URL,
		ClientID:     matrixClientID,
		ClientSecret: matrixClientSecret,
		RedirectURIs: []string{matrixPublicOrigin + "/_/callback"},
		Key:          sharedMatrixRSAKey(),
		Now:          e.clock,
	})
	if err != nil {
		t.Fatalf("devidp.New: %v", err)
	}
	idpHandler = provider
	e.idp = provider

	dir := t.TempDir()
	localStore := storage.NewLocalStore(dir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	mk, _, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	db, err := store.OpenSQLite(t.Context(), filepath.Join(dir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close sqlite: %v", err)
		}
	})

	pubURL, _ := url.Parse(matrixPublicOrigin)
	issURL, _ := url.Parse(e.idpSrv.URL)
	cfg := &config.Config{
		PublicURL:     pubURL,
		Listen:        "127.0.0.1:0",
		ListenNetwork: "tcp",
		ListenAddress: "127.0.0.1:0",
		DataDir:       dir,
		MetricsListen: "127.0.0.1:0",
		RequiredGroup: matrixRequiredGrp,
		TrustedProxies: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
		},
		OIDC: config.OIDCConfig{
			Issuer:       issURL,
			ClientID:     matrixClientID,
			ClientSecret: matrixClientSecret,
		},
		Shares: []config.ShareConfig{
			{
				Name: "team",
				Access: map[string]config.AccessLevel{
					"eng":     config.AccessWrite,
					"viewers": config.AccessRead,
				},
			},
			{
				Name: "secret",
				Access: map[string]config.AccessLevel{
					"admins": config.AccessWrite,
				},
			},
		},
	}

	logger := slog.New(slog.DiscardHandler)
	rt, refs, err := buildProdServerRuntime(t.Context(), cfg, localStore, db, mk, idpClient, e.clock, logger)
	if err != nil {
		t.Fatalf("buildProdServerRuntime: %v", err)
	}
	if err := refs.oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("oidcSvc.Init: %v", err)
	}

	e.srv = server.New(cfg, logger, rt.options...)
	e.metricsSrv = rt.metricsServer
	e.refs = refs
	e.db = db
	e.localStore = localStore

	// Step 1 (t = base - 2h): bootstrap Alice, vaults, OAuth clients, and an OAuth token
	// that will have naturally expired (1h lifetime) by t = base.
	alice2hSess := e.mustLogin("alice", "Alice", "alice@example.com", []string{matrixRequiredGrp, "eng"}, true)
	e.aliceID = store.CanonicalUserID(e.idpSrv.URL, "alice")
	e.mustCreateVault(alice2hSess, "Notes")
	e.mustCreateVault(alice2hSess, "Photos")
	e.clientA = e.registerOAuthClient("Client A", "http://127.0.0.1:5100/cb")
	e.clientB = e.registerOAuthClient("Client B", "http://127.0.0.1:5200/cb")
	e.aliceExpiredOAuth = e.mintOAuthGrant(alice2hSess, e.aliceID, e.clientA, "Notes", "dav:write offline_access")

	// Step 2 (t = base - 15m): issue a valid session whose auth_time is older than StepUpMaxAge (10m).
	e.setClock(base.Add(-15 * time.Minute))
	e.aliceStaleStepUpSession = e.mustLogin("alice", "Alice", "alice@example.com", []string{matrixRequiredGrp, "eng"}, false)

	// Step 3 (t = base): issue active sessions and credentials.
	e.setClock(base)
	e.aliceFreshSession = e.mustLogin("alice", "Alice", "alice@example.com", []string{matrixRequiredGrp, "eng"}, true)

	e.bobFreshSession = e.mustLogin("bob", "Bob", "bob@example.com", []string{matrixRequiredGrp, "viewers"}, true)
	e.bobID = store.CanonicalUserID(e.idpSrv.URL, "bob")
	e.mustCreateVault(e.bobFreshSession, "BobVault")

	e.disabledSession = e.mustLogin("disabled", "Disabled User", "disabled@example.com", []string{matrixRequiredGrp}, true)
	e.disabledID = store.CanonicalUserID(e.idpSrv.URL, "disabled")
	e.mustCreateVault(e.disabledSession, "DisabledVault")
	e.disabledBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.disabledID, Name: "Disabled App", ExpiryDays: 30, PathPrefix: "/home/DisabledVault",
	})
	if err != nil {
		t.Fatalf("mint disabledBasic: %v", err)
	}
	e.disabledOAuth = e.mintOAuthGrant(e.disabledSession, e.disabledID, e.clientA, "DisabledVault", "dav:write offline_access")
	if err := db.SetUserDisabled(t.Context(), e.disabledID, true); err != nil {
		t.Fatalf("SetUserDisabled: %v", err)
	}
	refs.appPasswords.InvalidateUser(e.disabledID)

	staleSess := e.mustLogin("stale", "Stale User", "stale@example.com", []string{matrixRequiredGrp}, true)
	staleID := store.CanonicalUserID(e.idpSrv.URL, "stale")
	e.mustCreateVault(staleSess, "StaleVault")
	e.staleBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: staleID, Name: "Stale App", ExpiryDays: 30, PathPrefix: "/home/StaleVault",
	})
	if err != nil {
		t.Fatalf("mint staleBasic: %v", err)
	}
	e.staleOAuth = e.mintOAuthGrant(staleSess, staleID, e.clientA, "StaleVault", "dav:write")
	if err := db.UpdateUserIdentity(t.Context(), staleID, []string{matrixRequiredGrp}, base.Add(-25*time.Hour), nil); err != nil {
		t.Fatalf("UpdateUserIdentity stale: %v", err)
	}
	refs.appPasswords.InvalidateUser(staleID)

	noGrpSess := e.mustLogin("nogroup", "Group Removed", "nogroup@example.com", []string{matrixRequiredGrp}, true)
	noGroupUserID := store.CanonicalUserID(e.idpSrv.URL, "nogroup")
	e.mustCreateVault(noGrpSess, "NoGroupVault")
	e.groupRemovedBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: noGroupUserID, Name: "NoGroup App", ExpiryDays: 30, PathPrefix: "/home/NoGroupVault",
	})
	if err != nil {
		t.Fatalf("mint groupRemovedBasic: %v", err)
	}
	e.groupRemovedOAuth = e.mintOAuthGrant(noGrpSess, noGroupUserID, e.clientA, "NoGroupVault", "dav:write")
	if err := db.UpdateUserIdentity(t.Context(), noGroupUserID, []string{"other"}, base, nil); err != nil {
		t.Fatalf("UpdateUserIdentity nogroup: %v", err)
	}
	refs.appPasswords.InvalidateUser(noGroupUserID)

	e.aliceNotesRWBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.aliceID, Name: "Alice Notes RW", ExpiryDays: 30, PathPrefix: "/home/Notes",
	})
	if err != nil {
		t.Fatalf("mint aliceNotesRWBasic: %v", err)
	}

	e.aliceNotesROBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.aliceID, Name: "Alice Notes RO", ExpiryDays: 30, ReadOnly: true, PathPrefix: "/home/Notes",
	})
	if err != nil {
		t.Fatalf("mint aliceNotesROBasic: %v", err)
	}
	e.aliceTeamRWBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.aliceID, Name: "Alice Team RW", ExpiryDays: 30, PathPrefix: "/shared/team",
	})
	if err != nil {
		t.Fatalf("mint aliceTeamRWBasic: %v", err)
	}

	var revokedTok *store.AppToken
	e.aliceRevokedBasic, revokedTok, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.aliceID, Name: "Alice Revoked", ExpiryDays: 30, PathPrefix: "/home/Notes",
	})
	if err != nil {
		t.Fatalf("mint aliceRevokedBasic: %v", err)
	}
	if err := refs.appPasswords.Revoke(t.Context(), revokedTok.KeyID); err != nil {
		t.Fatalf("revoke aliceRevokedBasic: %v", err)
	}

	// Mint a genuinely expired 30-day app password by temporarily backdating the clock.
	e.setClock(base.Add(-31 * 24 * time.Hour))
	e.aliceExpiredBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.aliceID, Name: "Alice Expired", ExpiryDays: 30, PathPrefix: "/home/Notes",
	})
	e.setClock(base)
	if err != nil {
		t.Fatalf("mint aliceExpiredBasic: %v", err)
	}

	e.aliceNotesRWOAuth = e.mintOAuthGrant(e.aliceFreshSession, e.aliceID, e.clientA, "Notes", "dav:write offline_access")
	e.aliceNotesROOAuth = e.mintOAuthGrant(e.aliceFreshSession, e.aliceID, e.clientA, "Notes", "dav:read offline_access")
	e.aliceRevokedOAuth = e.mintOAuthGrant(e.aliceFreshSession, e.aliceID, e.clientA, "Notes", "dav:write offline_access")
	revokedKeys, err := db.RevokeOAuthGrant(t.Context(), e.aliceRevokedOAuth.grantID, base)
	if err != nil {
		t.Fatalf("revoke aliceRevokedOAuth: %v", err)
	}
	refs.appPasswords.InvalidateTokens(revokedKeys)

	e.bobHomeRWBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.bobID, Name: "Bob Home RW", ExpiryDays: 30, PathPrefix: "/home/BobVault",
	})
	if err != nil {
		t.Fatalf("mint bobHomeRWBasic: %v", err)
	}
	e.bobTeamRWBasic, _, err = refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
		UserID: e.bobID, Name: "Bob Team RW", ExpiryDays: 30, PathPrefix: "/shared/team",
	})
	if err != nil {
		t.Fatalf("mint bobTeamRWBasic: %v", err)
	}

	e.rawIdPJWT = e.mintRawIdPJWT()

	// Seed baseline files across Alice's vaults, Bob's vault, and shared spaces.
	e.seedDAVFile(e.aliceNotesRWBasic, "/dav/home/Notes/hello.txt", "alice-notes")
	e.seedDAVFile(e.aliceTeamRWBasic, "/dav/shared/team/shared.txt", "team-doc")
	e.seedDAVFile(e.bobHomeRWBasic, "/dav/home/BobVault/bob.txt", "bob-file")
	// Seed a file in Alice's Photos vault and in the restricted "secret" share on disk.
	photosFS, err := localStore.OpenUser(e.aliceID)
	if err != nil {
		t.Fatalf("OpenUser alice: %v", err)
	}
	photosUp, err := photosFS.StageWrite(t.Context(), "Photos/pic.txt")
	if err != nil {
		t.Fatalf("StageWrite Photos/pic.txt: %v", err)
	}
	_, _ = photosUp.Write([]byte("alice-photo"))
	if _, _, err := photosUp.Commit(t.Context()); err != nil {
		t.Fatalf("Commit Photos/pic.txt: %v", err)
	}
	_ = photosFS.Close()

	secretFS, err := localStore.OpenShare("secret")
	if err != nil {
		t.Fatalf("OpenShare secret: %v", err)
	}
	secretUp, err := secretFS.StageWrite(t.Context(), "topsecret.txt")
	if err != nil {
		t.Fatalf("StageWrite secret/topsecret.txt: %v", err)
	}
	_, _ = secretUp.Write([]byte("admins-only"))
	if _, _, err := secretUp.Commit(t.Context()); err != nil {
		t.Fatalf("Commit secret/topsecret.txt: %v", err)
	}
	_ = secretFS.Close()

	return e
}

// TestAuthorizationMatrixCoversAllRoutes walks the live server and portal chi routers so any
// newly registered HTTP endpoint fails CI until it is explicitly added to the matrix tests.
func TestAuthorizationMatrixCoversAllRoutes(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	discovered := map[string]bool{}

	rootRoutes, ok := env.srv.Handler().(chi.Routes)
	if !ok {
		t.Fatalf("server.Handler() does not implement chi.Routes")
	}
	if err := chi.Walk(rootRoutes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		switch route {
		case "/dav/*", "/dav":
			discovered["MOUNT /dav/*"] = true
		case "/_/*", "/_":
			discovered["MOUNT /_/*"] = true
		default:
			discovered[method+" "+route] = true
		}
		return nil
	}); err != nil {
		t.Fatalf("chi.Walk root: %v", err)
	}

	if err := chi.Walk(env.refs.portal.Router(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		full := "/_" + route
		if full == "/_/static/*" {
			discovered["HANDLE /_/static/*"] = true
			return nil
		}
		discovered[method+" "+full] = true
		return nil
	}); err != nil {
		t.Fatalf("chi.Walk portal: %v", err)
	}

	expected := []string{
		// Local health probes (TestAuthorizationMatrixHealthAndMetrics)
		"GET /healthz",
		"HEAD /healthz",
		"GET /readyz",
		"HEAD /readyz",

		// Public discovery & root (TestAuthorizationMatrixPublicEndpoints)
		"GET /.well-known/oauth-protected-resource",
		"HEAD /.well-known/oauth-protected-resource",
		"GET /.well-known/oauth-protected-resource/*",
		"HEAD /.well-known/oauth-protected-resource/*",
		"GET /.well-known/oauth-authorization-server",
		"HEAD /.well-known/oauth-authorization-server",
		"OPTIONS /",
		"GET /",
		"HEAD /",
		"HANDLE /_/static/*",

		// Mounted sub-routers
		"MOUNT /_/*",
		"MOUNT /dav/*",

		// Portal routes (TestAuthorizationMatrixPortal)
		"GET /_/login",
		"GET /_/callback",
		"POST /_/logout",
		"GET /_/account",
		"POST /_/vaults",
		"GET /_/vaults/{name}",
		"POST /_/vaults/{name}/tokens",
		"POST /_/vaults/{name}/delete",
		"POST /_/account/tokens",
		"POST /_/account/tokens/{keyID}/revoke",
		"POST /_/account/grants/{grantID}/revoke",

		// OAuth broker routes (TestAuthorizationMatrixOAuth)
		"GET /_/oauth/authorize",
		"POST /_/oauth/authorize",
		"POST /_/oauth/token",
		"POST /_/oauth/revoke",
		"POST /_/oauth/register",
	}

	expectedSet := make(map[string]bool, len(expected))
	for _, r := range expected {
		expectedSet[r] = true
		if !discovered[r] {
			t.Errorf("matrix expects route %q which is no longer registered", r)
		}
	}
	for r := range discovered {
		if !expectedSet[r] {
			t.Errorf("registered HTTP route %q is missing from the authorization matrix", r)
		}
	}
}

func TestAuthorizationMatrixHealthAndMetrics(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	for _, path := range []string{"/healthz", "/readyz"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+" "+path+"/no_auth_direct_allowed", func(t *testing.T) {
				rec := env.do(method, path, nil, reqOpts{})
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
				}
			})

			for _, hdr := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "Forwarded", "X-Real-IP"} {
				t.Run(method+" "+path+"/disallowed_proxied_"+hdr, func(t *testing.T) {
					rec := env.do(method, path, nil, reqOpts{
						headers: map[string]string{hdr: "https"},
					})
					if rec.Code != http.StatusNotFound {
						t.Fatalf("status = %d, want 404 when %s present", rec.Code, hdr)
					}
				})
			}

			t.Run(method+" "+path+"/disallowed_proxied_even_with_valid_auth", func(t *testing.T) {
				rec := env.doHTTPS(method, path, nil, reqOpts{
					basicPass: env.aliceNotesRWBasic,
					cookies:   []*http.Cookie{env.aliceFreshSession},
				})
				if rec.Code != http.StatusNotFound {
					t.Fatalf("status = %d, want 404 for proxied probe even with credentials", rec.Code)
				}
			})
		}
	}

	t.Run("GET /metrics/allowed_on_metrics_listener", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		env.metricsSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "davd_build_info") {
			t.Fatalf("metrics listener GET /metrics = %d, want 200 with davd_build_info", rec.Code)
		}
	})

	for _, tc := range []struct {
		name string
		opts reqOpts
	}{
		{name: "no_auth_on_main_listener", opts: reqOpts{forwarded: true, https: true}},
		{name: "direct_no_proxy_on_main_listener", opts: reqOpts{}},
		{name: "with_session_on_main_listener", opts: reqOpts{forwarded: true, https: true, cookies: []*http.Cookie{env.aliceFreshSession}}},
		{name: "with_basic_on_main_listener", opts: reqOpts{forwarded: true, https: true, basicPass: env.aliceNotesRWBasic}},
	} {
		t.Run("GET /metrics/disallowed_"+tc.name, func(t *testing.T) {
			rec := env.do(http.MethodGet, "/metrics", nil, tc.opts)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("main listener GET /metrics = %d, want 404", rec.Code)
			}
		})
	}
}

func TestAuthorizationMatrixPublicEndpoints(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	cases := []struct {
		method     string
		path       string
		wantStatus int
	}{
		{http.MethodGet, "/.well-known/oauth-protected-resource", http.StatusOK},
		{http.MethodHead, "/.well-known/oauth-protected-resource", http.StatusOK},
		{http.MethodGet, "/.well-known/oauth-protected-resource/dav/home/Notes", http.StatusOK},
		{http.MethodHead, "/.well-known/oauth-protected-resource/dav/home/Notes", http.StatusOK},
		{http.MethodGet, "/.well-known/oauth-protected-resource/dav/home/DoesNotExist", http.StatusOK},
		{http.MethodGet, "/.well-known/oauth-authorization-server", http.StatusOK},
		{http.MethodHead, "/.well-known/oauth-authorization-server", http.StatusOK},
		{http.MethodOptions, "/", http.StatusOK},
		{http.MethodGet, "/", http.StatusFound},
		{http.MethodHead, "/", http.StatusFound},
		{http.MethodGet, "/_/static/style.css", http.StatusOK},
		{http.MethodHead, "/_/static/style.css", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			t.Run("no_auth_over_https_allowed", func(t *testing.T) {
				rec := env.doHTTPS(tc.method, tc.path, nil, reqOpts{})
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
				}
			})
			t.Run("disallowed_non_https", func(t *testing.T) {
				rec := env.do(tc.method, tc.path, nil, reqOpts{forwarded: true, https: false})
				if rec.Code != http.StatusForbidden {
					t.Fatalf("non-HTTPS status = %d, want 403", rec.Code)
				}
			})
			t.Run("allowed_with_auth", func(t *testing.T) {
				rec := env.doHTTPS(tc.method, tc.path, nil, reqOpts{
					cookies:   []*http.Cookie{env.aliceFreshSession},
					basicPass: env.aliceNotesRWBasic,
				})
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
				}
			})
		})
	}

	t.Run("GET /.well-known/oauth-protected-resource/invalid_suffix_rejected", func(t *testing.T) {
		rec := env.doHTTPS(http.MethodGet, "/.well-known/oauth-protected-resource/dav/shared/team", nil, reqOpts{})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})
}

func TestAuthorizationMatrixPortal(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	// GET /_/login
	t.Run("GET /_/login", func(t *testing.T) {
		t.Run("no_auth_redirects_to_idp", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/login", nil, reqOpts{})
			if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), env.idpSrv.URL) {
				t.Fatalf("got (%d, %q), want 302 to IdP", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodGet, "/_/login", nil, reqOpts{forwarded: true, https: false})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_with_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/login?stepup=1", nil, reqOpts{
				cookies: []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "max_age=600") {
				t.Fatalf("got (%d, %q), want 302 with max_age=600", rec.Code, rec.Header().Get("Location"))
			}
		})
	})

	// GET /_/callback
	t.Run("GET /_/callback", func(t *testing.T) {
		t.Run("no_auth_missing_login_state", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/callback?code=abc&state=xyz", nil, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodGet, "/_/callback?code=abc&state=xyz", nil, reqOpts{forwarded: true, https: false})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_missing_required_group", func(t *testing.T) {
			rec, sess := env.loginAs("outsider", "Outsider", "out@example.com", []string{"other"}, false)
			if rec.Code != http.StatusForbidden || sess != nil {
				t.Fatalf("missing group callback = (%d, cookie=%v), want (403, nil)", rec.Code, sess)
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec, sess := env.loginAs("disabled", "Disabled User", "disabled@example.com", []string{matrixRequiredGrp}, false)
			if rec.Code != http.StatusForbidden || sess != nil {
				t.Fatalf("disabled user callback = (%d, cookie=%v), want (403, nil)", rec.Code, sess)
			}
		})
		t.Run("allowed_valid_user_in_required_group", func(t *testing.T) {
			rec, sess := env.loginAs("alice", "Alice", "alice@example.com", []string{matrixRequiredGrp, "eng"}, false)
			if rec.Code != http.StatusSeeOther || sess == nil {
				t.Fatalf("valid callback = (%d, cookie=%v), want (303, session)", rec.Code, sess)
			}
		})
	})

	// POST /_/logout
	t.Run("POST /_/logout", func(t *testing.T) {
		t.Run("no_auth_same_origin_idempotent", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodPost, "/_/logout", nil, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodPost, "/_/logout", nil, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodPost, "/_/logout", nil, reqOpts{
				forwarded:  true,
				https:      false,
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("non-HTTPS status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_clears_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodPost, "/_/logout", nil, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			assertSessionCleared(t, rec)
		})
	})

	// GET /_/account
	t.Run("GET /_/account", func(t *testing.T) {
		t.Run("no_auth_renders_signed_out_page", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/account", nil, reqOpts{})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if strings.Contains(rec.Body.String(), "alice@example.com") || strings.Contains(rec.Body.String(), "Notes") {
				t.Fatalf("unauthenticated /_/account leaked user data")
			}
		})
		t.Run("disallowed_dav_credentials_do_not_authenticate_portal", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				opts reqOpts
			}{
				{"basic_app_password", reqOpts{basicPass: env.aliceNotesRWBasic}},
				{"oauth_bearer", reqOpts{bearer: env.aliceNotesRWOAuth.accessToken}},
			} {
				rec := env.doHTTPS(http.MethodGet, "/_/account", nil, tc.opts)
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "alice@example.com") {
					t.Errorf("%s authenticated portal unexpectedly: status=%d", tc.name, rec.Code)
				}
			}
		})
		t.Run("disallowed_disabled_user_session_cleared", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/account", nil, reqOpts{
				cookies: []*http.Cookie{env.disabledSession},
			})
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "disabled@example.com") {
				t.Fatalf("disabled session rendered authenticated page: status=%d", rec.Code)
			}
			assertSessionCleared(t, rec)
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodGet, "/_/account", nil, reqOpts{
				forwarded: true,
				https:     false,
				cookies:   []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_active_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/account", nil, reqOpts{
				cookies: []*http.Cookie{env.aliceStaleStepUpSession},
			})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Notes") {
				t.Fatalf("authenticated /_/account = %d, want 200 with Notes vault", rec.Code)
			}
		})
	})

	// POST /_/vaults
	t.Run("POST /_/vaults", func(t *testing.T) {
		t.Run("no_auth_does_not_create_vault", func(t *testing.T) {
			rec := env.doForm("/_/vaults", url.Values{"name": {"NoAuthVault"}}, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if env.vaultExistsOnDisk(env.aliceID, "NoAuthVault") {
				t.Fatal("vault was created without auth")
			}
		})
		t.Run("disallowed_dav_basic_does_not_create_vault", func(t *testing.T) {
			rec := env.doForm("/_/vaults", url.Values{"name": {"BasicVault"}}, reqOpts{
				basicPass:  env.aliceNotesRWBasic,
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if env.vaultExistsOnDisk(env.aliceID, "BasicVault") {
				t.Fatal("vault was created via Basic auth")
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm("/_/vaults", url.Values{"name": {"DisabledNew"}}, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			assertSessionCleared(t, rec)
			if env.vaultExistsOnDisk(env.disabledID, "DisabledNew") {
				t.Fatal("disabled user created a vault")
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm("/_/vaults", url.Values{"name": {"CSRFVault"}}, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if env.vaultExistsOnDisk(env.aliceID, "CSRFVault") {
				t.Fatal("CSRF created a vault")
			}
		})
		t.Run("allowed_active_session_creates_vault", func(t *testing.T) {
			rec := env.doForm("/_/vaults", url.Values{"name": {"CreatedByMatrix"}}, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/vaults/CreatedByMatrix" {
				t.Fatalf("got (%d, %q), want (303, /_/vaults/CreatedByMatrix)", rec.Code, rec.Header().Get("Location"))
			}
			if !env.vaultExistsOnDisk(env.aliceID, "CreatedByMatrix") {
				t.Fatal("expected vault to exist on disk")
			}
		})
	})

	// GET /_/vaults/{name}
	t.Run("GET /_/vaults/{name}", func(t *testing.T) {
		t.Run("no_auth_redirects_to_account", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/vaults/Notes", nil, reqOpts{})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/vaults/DisabledVault", nil, reqOpts{
				cookies: []*http.Cookie{env.disabledSession},
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			assertSessionCleared(t, rec)
		})
		t.Run("disallowed_other_users_vault", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/vaults/Notes", nil, reqOpts{
				cookies: []*http.Cookie{env.bobFreshSession},
			})
			if rec.Code != http.StatusNotFound {
				t.Fatalf("Bob GET /_/vaults/Notes = %d, want 404", rec.Code)
			}
		})
		t.Run("allowed_owner_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/_/vaults/Notes", nil, reqOpts{
				cookies: []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Notes") {
				t.Fatalf("Alice GET /_/vaults/Notes = %d, want 200", rec.Code)
			}
		})
	})

	// POST /_/vaults/{name}/tokens
	t.Run("POST /_/vaults/{name}/tokens", func(t *testing.T) {
		tokenCount := func(userID string) int {
			t.Helper()
			toks, err := env.db.ListUserAppTokens(t.Context(), userID)
			if err != nil {
				t.Fatalf("ListUserAppTokens: %v", err)
			}
			return len(toks)
		}
		mintForm := url.Values{"name": {"Matrix Token"}, "expiry_days": {"30"}}

		t.Run("no_auth_does_not_mint", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/vaults/Notes/tokens", mintForm, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if got := tokenCount(env.aliceID); got != before {
				t.Fatalf("token count changed from %d to %d", before, got)
			}
		})
		t.Run("disallowed_stale_stepup_session", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/vaults/Notes/tokens", mintForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceStaleStepUpSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/vaults/Notes" {
				t.Fatalf("got (%d, %q), want (303, /_/vaults/Notes)", rec.Code, rec.Header().Get("Location"))
			}
			if got := tokenCount(env.aliceID); got != before {
				t.Fatalf("stale step-up session minted a token (%d -> %d)", before, got)
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			before := tokenCount(env.disabledID)
			rec := env.doForm("/_/vaults/DisabledVault/tokens", mintForm, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if got := tokenCount(env.disabledID); got != before {
				t.Fatalf("disabled user minted token (%d -> %d)", before, got)
			}
		})
		t.Run("disallowed_other_user", func(t *testing.T) {
			beforeAlice, beforeBob := tokenCount(env.aliceID), tokenCount(env.bobID)
			rec := env.doForm("/_/vaults/Notes/tokens", mintForm, reqOpts{
				cookies:    []*http.Cookie{env.bobFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusNotFound {
				t.Fatalf("Bob mint on Alice vault = %d, want 404", rec.Code)
			}
			if tokenCount(env.aliceID) != beforeAlice || tokenCount(env.bobID) != beforeBob {
				t.Fatal("cross-user vault token mint mutated DB")
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/vaults/Notes/tokens", mintForm, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if tokenCount(env.aliceID) != before {
				t.Fatal("CSRF minted a vault token")
			}
		})
		t.Run("allowed_fresh_stepup_session", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/vaults/Notes/tokens", mintForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/vaults/Notes" {
				t.Fatalf("got (%d, %q), want (303, /_/vaults/Notes)", rec.Code, rec.Header().Get("Location"))
			}
			if got := tokenCount(env.aliceID); got != before+1 {
				t.Fatalf("token count = %d, want %d", got, before+1)
			}
		})
	})

	// POST /_/vaults/{name}/delete
	t.Run("POST /_/vaults/{name}/delete", func(t *testing.T) {
		env.mustCreateVault(env.aliceFreshSession, "ScratchDelete")
		delForm := url.Values{"confirm": {"1"}}

		t.Run("no_auth_does_not_delete", func(t *testing.T) {
			rec := env.doForm("/_/vaults/ScratchDelete/delete", delForm, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if !env.vaultExistsOnDisk(env.aliceID, "ScratchDelete") {
				t.Fatal("vault deleted without auth")
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm("/_/vaults/DisabledVault/delete", delForm, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if !env.vaultExistsOnDisk(env.disabledID, "DisabledVault") {
				t.Fatal("disabled user deleted vault")
			}
		})
		t.Run("disallowed_other_user", func(t *testing.T) {
			rec := env.doForm("/_/vaults/ScratchDelete/delete", delForm, reqOpts{
				cookies:    []*http.Cookie{env.bobFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusNotFound {
				t.Fatalf("Bob delete Alice vault = %d, want 404", rec.Code)
			}
			if !env.vaultExistsOnDisk(env.aliceID, "ScratchDelete") {
				t.Fatal("Bob deleted Alice's vault")
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm("/_/vaults/ScratchDelete/delete", delForm, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if !env.vaultExistsOnDisk(env.aliceID, "ScratchDelete") {
				t.Fatal("CSRF deleted vault")
			}
		})
		t.Run("allowed_owner_deletes_vault", func(t *testing.T) {
			rec := env.doForm("/_/vaults/ScratchDelete/delete", delForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if env.vaultExistsOnDisk(env.aliceID, "ScratchDelete") {
				t.Fatal("expected vault to be deleted")
			}
		})
	})

	// POST /_/account/tokens
	t.Run("POST /_/account/tokens", func(t *testing.T) {
		tokenCount := func(userID string) int {
			t.Helper()
			toks, err := env.db.ListUserAppTokens(t.Context(), userID)
			if err != nil {
				t.Fatalf("ListUserAppTokens: %v", err)
			}
			return len(toks)
		}
		validForm := url.Values{"name": {"Share Token"}, "expiry_days": {"30"}, "path_prefix": {"/shared/team"}}

		t.Run("no_auth_does_not_mint", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/account/tokens", validForm, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if tokenCount(env.aliceID) != before {
				t.Fatal("unauthenticated POST /_/account/tokens minted a token")
			}
		})
		t.Run("disallowed_stale_stepup_session", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/account/tokens", validForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceStaleStepUpSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if tokenCount(env.aliceID) != before {
				t.Fatal("stale step-up session minted token")
			}
		})
		t.Run("disallowed_unauthorized_share_scope", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/account/tokens", url.Values{
				"name": {"Secret Share"}, "expiry_days": {"30"}, "path_prefix": {"/shared/secret"},
			}, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if tokenCount(env.aliceID) != before {
				t.Fatal("Alice minted token for unauthorized share /shared/secret")
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm("/_/account/tokens", validForm, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/account/tokens", validForm, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if tokenCount(env.aliceID) != before {
				t.Fatal("CSRF minted token")
			}
		})
		t.Run("allowed_fresh_stepup_session_authorized_share", func(t *testing.T) {
			before := tokenCount(env.aliceID)
			rec := env.doForm("/_/account/tokens", validForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if got := tokenCount(env.aliceID); got != before+1 {
				t.Fatalf("token count = %d, want %d", got, before+1)
			}
		})
	})

	// POST /_/account/tokens/{keyID}/revoke
	t.Run("POST /_/account/tokens/{keyID}/revoke", func(t *testing.T) {
		_, scratchTok, err := env.refs.appPasswords.Mint(t.Context(), auth.MintAppPasswordRequest{
			UserID: env.aliceID, Name: "Revoke Target", ExpiryDays: 30, PathPrefix: "/home/Notes",
		})
		if err != nil {
			t.Fatalf("mint scratch token: %v", err)
		}
		targetPath := "/_/account/tokens/" + scratchTok.KeyID + "/revoke"
		isRevoked := func() bool {
			t.Helper()
			tok, err := env.db.GetAppToken(t.Context(), scratchTok.KeyID)
			if err != nil {
				t.Fatalf("GetAppToken: %v", err)
			}
			return tok.RevokedAt != nil
		}

		t.Run("no_auth_does_not_revoke", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if isRevoked() {
				t.Fatal("token revoked without auth")
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if isRevoked() {
				t.Fatal("disabled user revoked token")
			}
		})
		t.Run("disallowed_other_user", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.bobFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("Bob revoke Alice token = %d, want 403", rec.Code)
			}
			if isRevoked() {
				t.Fatal("Bob revoked Alice's token")
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if isRevoked() {
				t.Fatal("CSRF revoked token")
			}
		})
		t.Run("allowed_owner_revokes", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if !isRevoked() {
				t.Fatal("expected token to be revoked")
			}
		})
	})

	// POST /_/account/grants/{grantID}/revoke
	t.Run("POST /_/account/grants/{grantID}/revoke", func(t *testing.T) {
		scratchGrant := env.mintOAuthGrant(env.aliceFreshSession, env.aliceID, env.clientA, "Notes", "dav:read offline_access")
		targetPath := "/_/account/grants/" + scratchGrant.grantID + "/revoke"
		grantActive := func() bool {
			rec := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{bearer: scratchGrant.accessToken})
			return rec.Code == http.StatusOK
		}

		t.Run("no_auth_does_not_revoke", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if !grantActive() {
				t.Fatal("grant revoked without auth")
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if !grantActive() {
				t.Fatal("disabled user revoked grant")
			}
		})
		t.Run("disallowed_other_user", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.bobFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusNotFound {
				t.Fatalf("Bob revoke Alice grant = %d, want 404", rec.Code)
			}
			if !grantActive() {
				t.Fatal("Bob revoked Alice's grant")
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
			if !grantActive() {
				t.Fatal("CSRF revoked grant")
			}
		})
		t.Run("allowed_owner_revokes", func(t *testing.T) {
			rec := env.doForm(targetPath, url.Values{}, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
				t.Fatalf("got (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
			}
			if grantActive() {
				t.Fatal("expected grant access token to fail after revocation")
			}
		})
	})
}

func TestAuthorizationMatrixOAuth(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	_, challenge := makePKCE("oauth-matrix-authorize")
	authzParams := url.Values{
		"response_type":         {"code"},
		"client_id":             {env.clientA.clientID},
		"redirect_uri":          {env.clientA.redirectURI},
		"scope":                 {"dav:write offline_access"},
		"state":                 {"st-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {matrixPublicOrigin + "/dav/home/Notes"},
	}

	// GET /_/oauth/authorize
	t.Run("GET /_/oauth/authorize", func(t *testing.T) {
		target := "/_/oauth/authorize?" + authzParams.Encode()

		t.Run("no_auth_redirects_to_stepup_login", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, target, nil, reqOpts{})
			if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/_/login?stepup=1&return=") {
				t.Fatalf("got (%d, %q), want 302 to stepup login", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_stale_stepup_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, target, nil, reqOpts{
				cookies: []*http.Cookie{env.aliceStaleStepUpSession},
			})
			if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/_/login?stepup=1&return=") {
				t.Fatalf("got (%d, %q), want 302 to stepup login", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, target, nil, reqOpts{
				cookies: []*http.Cookie{env.disabledSession},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_unknown_client", func(t *testing.T) {
			bad := url.Values{}
			for k, v := range authzParams {
				bad[k] = slices.Clone(v)
			}
			bad.Set("client_id", "unregistered-client")
			rec := env.doHTTPS(http.MethodGet, "/_/oauth/authorize?"+bad.Encode(), nil, reqOpts{
				cookies: []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
				t.Fatalf("got (%d, %q), want 400 page error", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodGet, target, nil, reqOpts{
				forwarded: true,
				https:     false,
				cookies:   []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_fresh_stepup_session", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, target, nil, reqOpts{
				cookies: []*http.Cookie{env.aliceFreshSession},
			})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Client A") {
				t.Fatalf("got status=%d, want 200 consent page for Client A", rec.Code)
			}
		})
	})

	// POST /_/oauth/authorize
	t.Run("POST /_/oauth/authorize", func(t *testing.T) {
		approveForm := url.Values{"decision": {"approve"}}
		for k, v := range authzParams {
			approveForm[k] = slices.Clone(v)
		}

		t.Run("no_auth_returns_401", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{sameOrigin: true})
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
				t.Fatalf("got (%d, %q), want 401 without redirect", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_stale_stepup_session", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceStaleStepUpSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
				t.Fatalf("got (%d, %q), want 401 without redirect", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_disabled_user", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{
				cookies:    []*http.Cookie{env.disabledSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_other_users_vault", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{
				cookies:    []*http.Cookie{env.bobFreshSession},
				sameOrigin: true,
			})
			if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
				t.Fatalf("Bob approving Alice's vault = (%d, %q), want 404", rec.Code, rec.Header().Get("Location"))
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{
				cookies:   []*http.Cookie{env.aliceFreshSession},
				crossSite: true,
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_fresh_stepup_issues_code", func(t *testing.T) {
			rec := env.doForm("/_/oauth/authorize", approveForm, reqOpts{
				cookies:    []*http.Cookie{env.aliceFreshSession},
				sameOrigin: true,
			})
			loc, err := url.Parse(rec.Header().Get("Location"))
			if rec.Code != http.StatusFound || err != nil || loc.Query().Get("code") == "" {
				t.Fatalf("got (%d, %q), want 302 with authorization code", rec.Code, rec.Header().Get("Location"))
			}
		})
	})

	// POST /_/oauth/token
	t.Run("POST /_/oauth/token", func(t *testing.T) {
		t.Run("no_auth_missing_client_id", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{"grant_type": {"authorization_code"}}, reqOpts{})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
		t.Run("disallowed_unknown_client_id", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type": {"authorization_code"},
				"client_id":  {"unknown-client"},
			}, reqOpts{})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
		t.Run("disallowed_cross_client_code_exchange", func(t *testing.T) {
			verifier, ch := makePKCE("cross-client-code")
			code := env.authorizeOAuthCode(env.aliceFreshSession, env.clientA, "Notes", "dav:read", ch)
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {env.clientB.clientID},
				"code":          {code},
				"redirect_uri":  {env.clientA.redirectURI},
				"code_verifier": {verifier},
			}, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("cross-client code exchange = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_wrong_pkce_verifier", func(t *testing.T) {
			_, ch := makePKCE("right-verifier")
			wrongVerifier, _ := makePKCE("wrong-verifier")
			code := env.authorizeOAuthCode(env.aliceFreshSession, env.clientA, "Notes", "dav:read", ch)
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {env.clientA.clientID},
				"code":          {code},
				"redirect_uri":  {env.clientA.redirectURI},
				"code_verifier": {wrongVerifier},
			}, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("wrong PKCE verifier = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_cross_client_refresh", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {env.clientB.clientID},
				"refresh_token": {env.aliceNotesRWOAuth.refreshToken},
			}, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("cross-client refresh = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_disabled_user_refresh", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {env.clientA.clientID},
				"refresh_token": {env.disabledOAuth.refreshToken},
			}, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("disabled user refresh = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_scope_escalation_on_refresh", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {env.clientA.clientID},
				"refresh_token": {env.aliceNotesROOAuth.refreshToken},
				"scope":         {"dav:write"},
			}, reqOpts{})
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
				t.Fatalf("scope escalation refresh = (%d, %q), want 400 invalid_scope", rec.Code, rec.Body.String())
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {env.clientA.clientID},
				"refresh_token": {env.aliceNotesRWOAuth.refreshToken},
			}, reqOpts{crossSite: true})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodPost, "/_/oauth/token", strings.NewReader("grant_type=refresh_token"), reqOpts{
				forwarded: true,
				https:     false,
				headers:   map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("non-HTTPS status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_code_and_refresh_exchange", func(t *testing.T) {
			grant := env.mintOAuthGrant(env.aliceFreshSession, env.aliceID, env.clientA, "Notes", "dav:read offline_access")
			rec := env.doForm("/_/oauth/token", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {env.clientA.clientID},
				"refresh_token": {grant.refreshToken},
			}, reqOpts{})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token"`) {
				t.Fatalf("refresh = (%d, %q), want 200 with access_token", rec.Code, rec.Body.String())
			}
		})
	})

	// POST /_/oauth/revoke
	t.Run("POST /_/oauth/revoke", func(t *testing.T) {
		grant := env.mintOAuthGrant(env.aliceFreshSession, env.aliceID, env.clientA, "Notes", "dav:read offline_access")

		t.Run("no_auth_missing_params", func(t *testing.T) {
			rec := env.doForm("/_/oauth/revoke", url.Values{}, reqOpts{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		})
		t.Run("disallowed_unknown_client_id", func(t *testing.T) {
			rec := env.doForm("/_/oauth/revoke", url.Values{
				"client_id": {"unknown"},
				"token":     {grant.accessToken},
			}, reqOpts{})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})
		t.Run("disallowed_cross_client_revoke_leaves_token_active", func(t *testing.T) {
			rec := env.doForm("/_/oauth/revoke", url.Values{
				"client_id": {env.clientB.clientID},
				"token":     {grant.accessToken},
			}, reqOpts{})
			if rec.Code != http.StatusOK {
				t.Fatalf("RFC 7009 cross-client revoke = %d, want 200", rec.Code)
			}
			davRec := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{bearer: grant.accessToken})
			if davRec.Code != http.StatusOK {
				t.Fatalf("Client B revoked Client A's token! /dav GET = %d, want 200", davRec.Code)
			}
		})
		t.Run("disallowed_app_password_ignored_by_oauth_revoke", func(t *testing.T) {
			rec := env.doForm("/_/oauth/revoke", url.Values{
				"client_id": {env.clientA.clientID},
				"token":     {env.aliceNotesRWBasic},
			}, reqOpts{})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			davRec := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{basicPass: env.aliceNotesRWBasic})
			if davRec.Code != http.StatusOK {
				t.Fatalf("app password was revoked via /_/oauth/revoke! /dav GET = %d, want 200", davRec.Code)
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodPost, "/_/oauth/revoke", strings.NewReader("client_id=x&token=y"), reqOpts{
				forwarded: true,
				https:     false,
				headers:   map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("non-HTTPS status = %d, want 403", rec.Code)
			}
		})
		t.Run("allowed_owner_client_revokes_grant", func(t *testing.T) {
			rec := env.doForm("/_/oauth/revoke", url.Values{
				"client_id": {env.clientA.clientID},
				"token":     {grant.refreshToken},
			}, reqOpts{})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			davRec := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{bearer: grant.accessToken})
			if davRec.Code != http.StatusUnauthorized {
				t.Fatalf("revoked grant access token still accepted: status=%d, want 401", davRec.Code)
			}
		})
	})

	// POST /_/oauth/register
	t.Run("POST /_/oauth/register", func(t *testing.T) {
		validBody := `{"client_name":"Matrix App","redirect_uris":["http://127.0.0.1:5900/cb"],"token_endpoint_auth_method":"none"}`

		t.Run("no_auth_public_registration_allowed", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodPost, "/_/oauth/register", strings.NewReader(validBody), reqOpts{
				headers: map[string]string{"Content-Type": "application/json"},
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (body=%q)", rec.Code, rec.Body.String())
			}
		})
		t.Run("disallowed_non_https", func(t *testing.T) {
			rec := env.do(http.MethodPost, "/_/oauth/register", strings.NewReader(validBody), reqOpts{
				forwarded: true,
				https:     false,
				headers:   map[string]string{"Content-Type": "application/json"},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("non-HTTPS status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_csrf", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodPost, "/_/oauth/register", strings.NewReader(validBody), reqOpts{
				crossSite: true,
				headers:   map[string]string{"Content-Type": "application/json"},
			})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("CSRF status = %d, want 403", rec.Code)
			}
		})
		t.Run("disallowed_non_native_redirect_uri", func(t *testing.T) {
			badBody := `{"client_name":"Evil","redirect_uris":["https://evil.example/cb"]}`
			rec := env.doHTTPS(http.MethodPost, "/_/oauth/register", strings.NewReader(badBody), reqOpts{
				headers: map[string]string{"Content-Type": "application/json"},
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("non-native redirect URI = %d, want 400", rec.Code)
			}
		})
	})
}

func TestAuthorizationMatrixWebDAV(t *testing.T) {
	t.Parallel()
	env := newMatrixEnv(t)

	const (
		lockBody      = `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
		proppatchBody = `<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><Z:tag xmlns:Z="http://example.com/ns">v</Z:tag></D:prop></D:set></D:propertyupdate>`
	)

	// 1. No auth & session-cookie-only rejected across every WebDAV method (plus POST).
	t.Run("no_auth_all_methods_401", func(t *testing.T) {
		methods := []struct {
			method  string
			path    string
			body    string
			headers map[string]string
		}{
			{http.MethodOptions, "/dav/home/Notes/", "", nil},
			{http.MethodGet, "/dav/home/Notes/hello.txt", "", nil},
			{http.MethodHead, "/dav/home/Notes/hello.txt", "", nil},
			{"PROPFIND", "/dav/home/Notes/", "", map[string]string{"Depth": "1"}},
			{http.MethodPut, "/dav/home/Notes/unauth.txt", "x", nil},
			{"MKCOL", "/dav/home/Notes/unauth-dir", "", nil},
			{http.MethodDelete, "/dav/home/Notes/hello.txt", "", nil},
			{"PROPPATCH", "/dav/home/Notes/hello.txt", proppatchBody, map[string]string{"Content-Type": "application/xml"}},
			{"COPY", "/dav/home/Notes/hello.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/home/Notes/copied.txt"}},
			{"MOVE", "/dav/home/Notes/hello.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/home/Notes/moved.txt"}},
			{"LOCK", "/dav/home/Notes/hello.txt", lockBody, map[string]string{"Content-Type": "application/xml"}},
			{"UNLOCK", "/dav/home/Notes/hello.txt", "", map[string]string{"Lock-Token": "<opaquelocktoken:fake>"}},
			{http.MethodPost, "/dav/home/Notes/hello.txt", "", nil},
		}

		for _, m := range methods {
			t.Run(m.method+"/no_credentials", func(t *testing.T) {
				rec := env.doHTTPS(m.method, m.path, strings.NewReader(m.body), reqOpts{headers: m.headers})
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("%s without auth = %d, want 401", m.method, rec.Code)
				}
				www := rec.Header().Values("WWW-Authenticate")
				if len(www) < 2 || !strings.HasPrefix(www[0], "Basic ") || !strings.HasPrefix(www[1], "Bearer ") {
					t.Fatalf("WWW-Authenticate = %v, want Basic before Bearer", www)
				}
			})
			t.Run(m.method+"/portal_session_cookie_alone", func(t *testing.T) {
				rec := env.doHTTPS(m.method, m.path, strings.NewReader(m.body), reqOpts{
					headers: m.headers,
					cookies: []*http.Cookie{env.aliceFreshSession},
				})
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("%s with portal session cookie only = %d, want 401", m.method, rec.Code)
				}
			})
		}

		// Verify Alice's file survived all unauthenticated write attempts.
		check := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{basicPass: env.aliceNotesRWBasic})
		if check.Code != http.StatusOK || check.Body.String() != "alice-notes" {
			t.Fatalf("file altered by unauthenticated requests: (%d, %q)", check.Code, check.Body.String())
		}
	})

	// 2. Disallowed authentication-layer credentials.
	t.Run("disallowed_authentication_layer", func(t *testing.T) {
		authCases := []struct {
			name       string
			path       string
			opts       reqOpts
			wantStatus int
		}{
			{
				name:       "non_https_with_valid_basic",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: false, basicPass: env.aliceNotesRWBasic},
				wantStatus: http.StatusForbidden,
			},
			{
				name:       "non_https_with_valid_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: false, bearer: env.aliceNotesRWOAuth.accessToken},
				wantStatus: http.StatusForbidden,
			},
			{
				name:       "invalid_basic_secret",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, basicPass: "not-a-valid-app-password"},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "invalid_bearer_token",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: "not-a-valid-bearer"},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "raw_idp_jwt_as_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.rawIdPJWT},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "app_password_sent_via_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.aliceNotesRWBasic},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "oauth_access_token_sent_via_basic",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.aliceNotesRWOAuth.accessToken},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "oauth_refresh_token_sent_via_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.aliceNotesRWOAuth.refreshToken},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "revoked_basic",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.aliceRevokedBasic},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "revoked_oauth_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.aliceRevokedOAuth.accessToken},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "expired_basic",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.aliceExpiredBasic},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "expired_oauth_bearer",
				path:       "/dav/home/Notes/hello.txt",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.aliceExpiredOAuth.accessToken},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "stale_identity_basic",
				path:       "/dav/home/StaleVault/",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.staleBasic},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "stale_identity_oauth_bearer",
				path:       "/dav/home/StaleVault/",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.staleOAuth.accessToken},
				wantStatus: http.StatusUnauthorized,
			},
			{
				name:       "disabled_user_basic",
				path:       "/dav/home/DisabledVault/",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.disabledBasic},
				wantStatus: http.StatusForbidden,
			},
			{
				name:       "disabled_user_oauth_bearer",
				path:       "/dav/home/DisabledVault/",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.disabledOAuth.accessToken},
				wantStatus: http.StatusForbidden,
			},
			{
				name:       "removed_required_group_basic",
				path:       "/dav/home/NoGroupVault/",
				opts:       reqOpts{forwarded: true, https: true, basicPass: env.groupRemovedBasic},
				wantStatus: http.StatusForbidden,
			},
			{
				name:       "removed_required_group_oauth_bearer",
				path:       "/dav/home/NoGroupVault/",
				opts:       reqOpts{forwarded: true, https: true, bearer: env.groupRemovedOAuth.accessToken},
				wantStatus: http.StatusForbidden,
			},
		}

		for _, tc := range authCases {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.do(http.MethodGet, tc.path, nil, tc.opts)
				if rec.Code != tc.wantStatus {
					t.Fatalf("GET %s = %d, want %d", tc.path, rec.Code, tc.wantStatus)
				}
			})
		}
	})

	// 3. Disallowed authorization-layer access (valid credentials lacking scope/ACL/write rights).
	t.Run("disallowed_authorization_layer", func(t *testing.T) {
		// Acquire a real lock on Notes/locktarget.txt so UNLOCK denial can be verified.
		env.seedDAVFile(env.aliceNotesRWBasic, "/dav/home/Notes/locktarget.txt", "locked")
		lockRec := env.doHTTPS("LOCK", "/dav/home/Notes/locktarget.txt", strings.NewReader(lockBody), reqOpts{
			basicPass: env.aliceNotesRWBasic,
			headers:   map[string]string{"Content-Type": "application/xml"},
		})
		if lockRec.Code != http.StatusOK {
			t.Fatalf("setup LOCK = %d, want 200", lockRec.Code)
		}
		lockToken := lockRec.Header().Get("Lock-Token")

		roCreds := []struct {
			name string
			opts reqOpts
		}{
			{"ro_basic", reqOpts{basicPass: env.aliceNotesROBasic}},
			{"ro_oauth_bearer", reqOpts{bearer: env.aliceNotesROOAuth.accessToken}},
		}
		for _, cred := range roCreds {
			writeOps := []struct {
				method  string
				path    string
				body    string
				headers map[string]string
			}{
				{http.MethodPut, "/dav/home/Notes/ro-denied.txt", "nope", nil},
				{"MKCOL", "/dav/home/Notes/ro-denied-dir", "", nil},
				{http.MethodDelete, "/dav/home/Notes/hello.txt", "", nil},
				{"PROPPATCH", "/dav/home/Notes/hello.txt", proppatchBody, map[string]string{"Content-Type": "application/xml"}},
				{"COPY", "/dav/home/Notes/hello.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/home/Notes/ro-copy.txt"}},
				{"MOVE", "/dav/home/Notes/hello.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/home/Notes/ro-move.txt"}},
				{"LOCK", "/dav/home/Notes/hello.txt", lockBody, map[string]string{"Content-Type": "application/xml"}},
				{"LOCK", "/dav/home/Notes/locktarget.txt", "", map[string]string{"If": "(" + lockToken + ")"}},
				{"UNLOCK", "/dav/home/Notes/locktarget.txt", "", map[string]string{"Lock-Token": lockToken}},
			}
			for _, op := range writeOps {
				label := op.method
				if op.method == "LOCK" && op.body == "" {
					label = "LOCK_refresh"
				}
				t.Run(cred.name+"/write_"+label, func(t *testing.T) {
					opts := cred.opts
					opts.headers = op.headers
					rec := env.doHTTPS(op.method, op.path, strings.NewReader(op.body), opts)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("%s %s with %s = %d, want 403", label, op.path, cred.name, rec.Code)
					}
				})
			}
		}

		// Out-of-scope lock mutations must also fail without releasing the lock.
		for _, tc := range []struct {
			name    string
			method  string
			headers map[string]string
		}{
			{"team_basic_unlocks_home_notes", "UNLOCK", map[string]string{"Lock-Token": lockToken}},
			{"team_basic_refreshes_home_notes_lock", "LOCK", map[string]string{"If": "(" + lockToken + ")"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.doHTTPS(tc.method, "/dav/home/Notes/locktarget.txt", nil, reqOpts{
					basicPass: env.aliceTeamRWBasic,
					headers:   tc.headers,
				})
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s = %d, want 403", tc.name, rec.Code)
				}
			})
		}

		// Confirm the lock survived every disallowed UNLOCK/refresh attempt, then release it.
		if rec := env.doHTTPS("UNLOCK", "/dav/home/Notes/locktarget.txt", nil, reqOpts{
			basicPass: env.aliceNotesRWBasic,
			headers:   map[string]string{"Lock-Token": lockToken},
		}); rec.Code != http.StatusNoContent {
			t.Fatalf("owner UNLOCK after disallowed attempts = %d, want 204", rec.Code)
		}

		// Out-of-scope vault / share access.
		scopeCases := []struct {
			name   string
			method string
			path   string
			body   string
			opts   reqOpts
		}{
			{"notes_basic_reads_photos", http.MethodGet, "/dav/home/Photos/pic.txt", "", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{"notes_basic_writes_photos", http.MethodPut, "/dav/home/Photos/nope.txt", "x", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{"notes_oauth_reads_photos", http.MethodGet, "/dav/home/Photos/pic.txt", "", reqOpts{bearer: env.aliceNotesRWOAuth.accessToken}},
			{"notes_oauth_writes_photos", http.MethodPut, "/dav/home/Photos/nope.txt", "x", reqOpts{bearer: env.aliceNotesRWOAuth.accessToken}},
			{"notes_basic_reads_team_share", http.MethodGet, "/dav/shared/team/shared.txt", "", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{"team_basic_reads_home_notes", http.MethodGet, "/dav/home/Notes/hello.txt", "", reqOpts{basicPass: env.aliceTeamRWBasic}},
			{"team_basic_writes_home_notes", http.MethodPut, "/dav/home/Notes/nope.txt", "x", reqOpts{basicPass: env.aliceTeamRWBasic}},
			{"vault_root_delete_blocked", http.MethodDelete, "/dav/home/Notes", "", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{
				"vault_root_move_blocked",
				"MOVE",
				"/dav/home/Notes",
				"",
				reqOpts{basicPass: env.aliceNotesRWBasic, headers: map[string]string{"Destination": matrixPublicOrigin + "/dav/home/NotesRenamed"}},
			},
		}
		for _, tc := range scopeCases {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.doHTTPS(tc.method, tc.path, strings.NewReader(tc.body), tc.opts)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s %s = %d, want 403", tc.method, tc.path, rec.Code)
				}
			})
		}

		// Share ACL: read-only group (Bob in viewers) with RW token cannot write to /dav/shared/team.
		for _, op := range []struct {
			method  string
			path    string
			body    string
			headers map[string]string
		}{
			{http.MethodPut, "/dav/shared/team/bob-write.txt", "nope", nil},
			{"MKCOL", "/dav/shared/team/bob-dir", "", nil},
			{http.MethodDelete, "/dav/shared/team/shared.txt", "", nil},
			{"PROPPATCH", "/dav/shared/team/shared.txt", proppatchBody, map[string]string{"Content-Type": "application/xml"}},
			{"COPY", "/dav/shared/team/shared.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/shared/team/bob-copy.txt"}},
			{"MOVE", "/dav/shared/team/shared.txt", "", map[string]string{"Destination": matrixPublicOrigin + "/dav/shared/team/bob-move.txt"}},
			{"LOCK", "/dav/shared/team/shared.txt", lockBody, map[string]string{"Content-Type": "application/xml"}},
		} {
			t.Run("share_ro_group_denies_"+op.method, func(t *testing.T) {
				rec := env.doHTTPS(op.method, op.path, strings.NewReader(op.body), reqOpts{
					basicPass: env.bobTeamRWBasic,
					headers:   op.headers,
				})
				if rec.Code != http.StatusForbidden {
					t.Fatalf("Bob %s %s = %d, want 403", op.method, op.path, rec.Code)
				}
			})
		}

		// Unauthorized share ("secret", admins only) and cross-tenant paths.
		t.Run("unauthorized_share_read_and_write", func(t *testing.T) {
			rec := env.doHTTPS(http.MethodGet, "/dav/shared/secret/topsecret.txt", nil, reqOpts{basicPass: env.aliceTeamRWBasic})
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
				t.Fatalf("GET /dav/shared/secret = %d, want 403 or 404", rec.Code)
			}
			rec = env.doHTTPS(http.MethodPut, "/dav/shared/secret/pwn.txt", strings.NewReader("x"), reqOpts{basicPass: env.aliceTeamRWBasic})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("PUT /dav/shared/secret = %d, want 403", rec.Code)
			}
		})
		t.Run("cross_tenant_home_isolation", func(t *testing.T) {
			for _, p := range []string{
				"/dav/home/Notes/hello.txt",
				"/dav/users/" + env.aliceID + "/Notes/hello.txt",
				"/dav/home/BobVault/../../users/" + env.aliceID + "/Notes/hello.txt",
			} {
				rec := env.doHTTPS(http.MethodGet, p, nil, reqOpts{basicPass: env.bobHomeRWBasic})
				if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
					t.Fatalf("Bob GET %s = %d, want 403 or 404", p, rec.Code)
				}
			}
		})

		// Verify no disallowed write modified seeded files.
		if rec := env.doHTTPS(http.MethodGet, "/dav/home/Notes/hello.txt", nil, reqOpts{basicPass: env.aliceNotesRWBasic}); rec.Code != http.StatusOK || rec.Body.String() != "alice-notes" {
			t.Fatalf("Alice's file mutated after disallowed writes: (%d, %q)", rec.Code, rec.Body.String())
		}
		if rec := env.doHTTPS(http.MethodGet, "/dav/shared/team/shared.txt", nil, reqOpts{basicPass: env.aliceTeamRWBasic}); rec.Code != http.StatusOK || rec.Body.String() != "team-doc" {
			t.Fatalf("Team share file mutated after disallowed writes: (%d, %q)", rec.Code, rec.Body.String())
		}
	})

	// 4. Allowed authentication & authorization across Basic, OAuth Bearer, RO, RW, and shares.
	t.Run("allowed_reads_and_writes", func(t *testing.T) {
		readCreds := []struct {
			name string
			path string
			opts reqOpts
		}{
			{"alice_notes_rw_basic", "/dav/home/Notes/hello.txt", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{"alice_notes_ro_basic", "/dav/home/Notes/hello.txt", reqOpts{basicPass: env.aliceNotesROBasic}},
			{"alice_notes_rw_oauth", "/dav/home/Notes/hello.txt", reqOpts{bearer: env.aliceNotesRWOAuth.accessToken}},
			{"alice_notes_ro_oauth", "/dav/home/Notes/hello.txt", reqOpts{bearer: env.aliceNotesROOAuth.accessToken}},
			{"alice_team_rw_basic", "/dav/shared/team/shared.txt", reqOpts{basicPass: env.aliceTeamRWBasic}},
			{"bob_team_ro_group_basic", "/dav/shared/team/shared.txt", reqOpts{basicPass: env.bobTeamRWBasic}},
		}
		for _, tc := range readCreds {
			t.Run("reads_"+tc.name, func(t *testing.T) {
				if rec := env.doHTTPS(http.MethodOptions, tc.path, nil, tc.opts); rec.Code != http.StatusOK {
					t.Errorf("OPTIONS %s = %d, want 200", tc.path, rec.Code)
				}
				if rec := env.doHTTPS(http.MethodGet, tc.path, nil, tc.opts); rec.Code != http.StatusOK {
					t.Errorf("GET %s = %d, want 200", tc.path, rec.Code)
				}
				if rec := env.doHTTPS(http.MethodHead, tc.path, nil, tc.opts); rec.Code != http.StatusOK {
					t.Errorf("HEAD %s = %d, want 200", tc.path, rec.Code)
				}
				pfOpts := tc.opts
				pfOpts.headers = map[string]string{"Depth": "0"}
				if rec := env.doHTTPS("PROPFIND", tc.path, nil, pfOpts); rec.Code != http.StatusMultiStatus {
					t.Errorf("PROPFIND %s = %d, want 207", tc.path, rec.Code)
				}
				if rec := env.doHTTPS(http.MethodPost, tc.path, nil, tc.opts); rec.Code != http.StatusMethodNotAllowed {
					t.Errorf("POST %s = %d, want 405 (authenticated, method not allowed)", tc.path, rec.Code)
				}
			})
		}

		writeCreds := []struct {
			name   string
			prefix string
			opts   reqOpts
		}{
			{"alice_notes_rw_basic", "/dav/home/Notes/rw-basic", reqOpts{basicPass: env.aliceNotesRWBasic}},
			{"alice_notes_rw_oauth", "/dav/home/Notes/rw-oauth", reqOpts{bearer: env.aliceNotesRWOAuth.accessToken}},
			{"alice_team_rw_basic", "/dav/shared/team/rw-team", reqOpts{basicPass: env.aliceTeamRWBasic}},
		}
		for _, tc := range writeCreds {
			t.Run("full_write_lifecycle_"+tc.name, func(t *testing.T) {
				dirPath := tc.prefix
				filePath := dirPath + "/item.txt"
				copyPath := dirPath + "/copy.txt"
				movePath := dirPath + "/moved.txt"

				if rec := env.doHTTPS("MKCOL", dirPath, nil, tc.opts); rec.Code != http.StatusCreated {
					t.Fatalf("MKCOL %s = %d, want 201", dirPath, rec.Code)
				}
				if rec := env.doHTTPS(http.MethodPut, filePath, strings.NewReader("payload"), tc.opts); rec.Code != http.StatusCreated {
					t.Fatalf("PUT %s = %d, want 201", filePath, rec.Code)
				}
				ppOpts := tc.opts
				ppOpts.headers = map[string]string{"Content-Type": "application/xml"}
				if rec := env.doHTTPS("PROPPATCH", filePath, strings.NewReader(proppatchBody), ppOpts); rec.Code != http.StatusMultiStatus {
					t.Fatalf("PROPPATCH %s = %d, want 207", filePath, rec.Code)
				}
				copyOpts := tc.opts
				copyOpts.headers = map[string]string{"Destination": matrixPublicOrigin + copyPath}
				if rec := env.doHTTPS("COPY", filePath, nil, copyOpts); rec.Code != http.StatusCreated {
					t.Fatalf("COPY %s = %d, want 201", filePath, rec.Code)
				}
				moveOpts := tc.opts
				moveOpts.headers = map[string]string{"Destination": matrixPublicOrigin + movePath}
				if rec := env.doHTTPS("MOVE", copyPath, nil, moveOpts); rec.Code != http.StatusCreated {
					t.Fatalf("MOVE %s = %d, want 201", copyPath, rec.Code)
				}
				lkOpts := tc.opts
				lkOpts.headers = map[string]string{"Content-Type": "application/xml"}
				lkRec := env.doHTTPS("LOCK", movePath, strings.NewReader(lockBody), lkOpts)
				if lkRec.Code != http.StatusOK || lkRec.Header().Get("Lock-Token") == "" {
					t.Fatalf("LOCK %s = %d, want 200 with Lock-Token", movePath, lkRec.Code)
				}
				unlkOpts := tc.opts
				unlkOpts.headers = map[string]string{"Lock-Token": lkRec.Header().Get("Lock-Token")}
				if rec := env.doHTTPS("UNLOCK", movePath, nil, unlkOpts); rec.Code != http.StatusNoContent {
					t.Fatalf("UNLOCK %s = %d, want 204", movePath, rec.Code)
				}
				if rec := env.doHTTPS(http.MethodDelete, dirPath, nil, tc.opts); rec.Code != http.StatusNoContent {
					t.Fatalf("DELETE %s = %d, want 204", dirPath, rec.Code)
				}
			})
		}
	})
}
