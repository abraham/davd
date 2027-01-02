package auth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestIdentityRevalidationAndPortalOIDCPKCEEndToEnd(t *testing.T) {
	t.Parallel()
	// Full mock HTTPS OIDC IdP with /authorize, /token (PKCE + refresh_token), /jwks, /userinfo.
	rsaPriv, rsaPub := genRSAKey(t, "portal-k1")

	var mu sync.Mutex
	expectedCode := "auth-code-123"
	var storedChallenge, storedNonce string
	activeRefreshToken := "rt-initial-1"
	refreshInvalidGrant := false
	currentGroups := []string{"dav-users", "engineering"}

	var idpSrv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idpSrv.URL,
			"authorization_endpoint": idpSrv.URL + "/authorize",
			"token_endpoint":         idpSrv.URL + "/token",
			"jwks_uri":               idpSrv.URL + "/jwks",
			"userinfo_endpoint":      idpSrv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{rsaPub}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		defer mu.Unlock()
		switch r.FormValue("grant_type") {
		case "authorization_code":
			if r.FormValue("code") != expectedCode {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			// Verify PKCE S256 code_verifier matches code_challenge!
			verifier := r.FormValue("code_verifier")
			h := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(h[:])
			if gotChallenge != storedChallenge {
				http.Error(w, `{"error":"invalid_grant","error_description":"pkce mismatch"}`, http.StatusBadRequest)
				return
			}
			idTok := signJWT(t, jose.RS256, rsaPriv, "portal-k1", "JWT", map[string]any{
				"iss":       idpSrv.URL,
				"sub":       "authentik-alice",
				"aud":       "davd",
				"exp":       time.Now().Add(10 * time.Minute).Unix(),
				"iat":       time.Now().Unix(),
				"auth_time": time.Now().Unix(),
				"nonce":     storedNonce,
				"name":      "Alice",
				"email":     "alice@example.com",
				"groups":    currentGroups,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-1",
				"token_type":    "Bearer",
				"expires_in":    300,
				"refresh_token": activeRefreshToken,
				"id_token":      idTok,
			})
		case "refresh_token":
			if refreshInvalidGrant || r.FormValue("refresh_token") != activeRefreshToken {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
				return
			}
			activeRefreshToken = "rt-rotated-2"
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "at-refreshed",
				"token_type":    "Bearer",
				"expires_in":    300,
				"refresh_token": activeRefreshToken,
			})
		default:
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		groups := slices.Clone(currentGroups)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":    "authentik-alice",
			"name":   "Alice",
			"email":  "alice@example.com",
			"groups": groups,
		})
	})

	idpSrv = httptest.NewTLSServer(mux)
	defer idpSrv.Close()

	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	_, _ = localStore.Init()
	st := openTestStore(t)
	mk, _, _ := auth.LoadOrCreateMasterKey(dataDir)
	logger := slog.New(slog.DiscardHandler)

	var clockMu sync.Mutex
	curTime := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	oidcSvc := auth.NewOIDCService(idpSrv.URL, idpSrv.Client(), logger, auth.WithClock(clock))
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse(idpSrv.URL)

	appSvc := auth.NewAppPasswordService(st, mk, "dav-users", auth.WithAppPasswordClock(clock))
	revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
		OIDC:          oidcSvc,
		Store:         st,
		MasterKey:     mk,
		AppPasswords:  appSvc,
		ClientID:      "davd",
		ClientSecret:  "client-sec",
		RequiredGroup: "dav-users",
		HTTPClient:    idpSrv.Client(),
		Logger:        logger,
	}, auth.WithRevalidatorClock(clock))
	portal, err := auth.NewPortalHandler(auth.PortalConfig{
		PublicURL:     pubURL,
		OIDC:          oidcSvc,
		Store:         st,
		LocalStore:    localStore,
		MasterKey:     mk,
		AppPasswords:  appSvc,
		ClientID:      "davd",
		ClientSecret:  "client-sec",
		RequiredGroup: "dav-users",
		DefaultQuota:  50 << 30,
		HTTPClient:    idpSrv.Client(),
		Logger:        logger,
	}, auth.WithPortalClock(clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	davH := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, st), logger)
	protectedDAV := auth.Middleware(pubURL, appSvc, logger)(davH)

	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "client-sec"},
	}, logger,
		server.WithAccountHandler(portal),
		server.WithDAVHandler(protectedDAV),
	)

	// Helper sending HTTPS-proxied requests carrying a cookie jar.
	cookies := map[string]*http.Cookie{}
	doPortal := func(method, target string, body io.Reader, hdrs map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, body)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Host = "dav.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(cookies, c.Name)
			} else {
				cookies[c.Name] = c
			}
		}
		return rec
	}

	// 1. Start OIDC PKCE login at /_/login.
	loginRec := doPortal(http.MethodGet, "/_/login", nil, nil)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("GET /_/login = %d, want 302", loginRec.Code)
	}
	authURL, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize URL: %v", err)
	}
	q := authURL.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://dav.example.com/_/callback" {
		t.Fatalf("unexpected authorize params: %v", q)
	}
	// Pocket ID releases the groups claim only for the groups scope.
	if scopes := strings.Fields(q.Get("scope")); !slices.Contains(scopes, "offline_access") || !slices.Contains(scopes, "groups") {
		t.Fatalf("authorize scope = %q, want offline_access and groups", q.Get("scope"))
	}
	mu.Lock()
	storedChallenge = q.Get("code_challenge")
	storedNonce = q.Get("nonce")
	mu.Unlock()

	// Verify login cookie uses __Host- prefix, Secure, HttpOnly, SameSite=Lax.
	lc := cookies["__Host-davd-login"]
	if lc == nil || !lc.Secure || !lc.HttpOnly || lc.SameSite != http.SameSiteLaxMode || lc.Path != "/" {
		t.Fatalf("invalid login cookie attributes: %+v", lc)
	}

	// 2. Complete OIDC callback.
	cbURL := "/_/callback?code=" + expectedCode + "&state=" + url.QueryEscape(q.Get("state"))
	cbRec := doPortal(http.MethodGet, cbURL, nil, nil)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/_/account" {
		t.Fatalf("callback = (%d, %q), want (303, /_/account): %s", cbRec.Code, cbRec.Header().Get("Location"), cbRec.Body.String())
	}
	sc := cookies["__Host-davd-session"]
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.MaxAge != int(auth.SessionLifetime.Seconds()) {
		t.Fatalf("invalid session cookie: %+v", sc)
	}

	// 3. Cross-site POST to /_/account/tokens must be blocked by http.CrossOriginProtection (403)!
	csrfRec := doPortal(http.MethodPost, "/_/account/tokens", strings.NewReader("name=Evil&expiry_days=30"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "cross-site",
		"Origin":         "https://evil.example.com",
	})
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status = %d, want 403", csrfRec.Code)
	}

	// 4. Same-origin POST mints an app password scoped to an existing vault.
	vaultRec := doPortal(http.MethodPost, "/_/vaults", strings.NewReader("name=Finder"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "https://dav.example.com",
	})
	if vaultRec.Code != http.StatusSeeOther {
		t.Fatalf("create vault POST status = %d, want 303", vaultRec.Code)
	}
	mintRec := doPortal(http.MethodPost, "/_/account/tokens", strings.NewReader("name=Finder&expiry_days=90&path_prefix=%2Fhome%2FFinder&allowed_origins=https%3A%2F%2Fnotes.example.com"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
		"Origin":         "https://dav.example.com",
	})
	if mintRec.Code != http.StatusSeeOther {
		t.Fatalf("mint POST status = %d, want 303", mintRec.Code)
	}

	// 5. Render /_/account: token displayed ONCE with connection snippets and strict CSP/no-store.
	acctRec := doPortal(http.MethodGet, "/_/account", nil, nil)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /_/account = %d, want 200", acctRec.Code)
	}
	if !strings.Contains(acctRec.Header().Get("Cache-Control"), "no-store") {
		t.Errorf("missing Cache-Control: no-store on /_/account")
	}
	if !strings.Contains(acctRec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("missing strict CSP on /_/account")
	}
	re := regexp.MustCompile(`davd_[0-9A-Za-z]{12}_[0-9A-Za-z]{49}`)
	mintedPlaintext := re.FindString(acctRec.Body.String())
	if mintedPlaintext == "" {
		t.Fatalf("minted app password not found in /_/account HTML")
	}
	if !strings.Contains(acctRec.Body.String(), "rclone config create") {
		t.Errorf("missing rclone connection snippet in /_/account")
	}
	// Reloading /_/account must NOT display plaintext again!
	acctRec2 := doPortal(http.MethodGet, "/_/account", nil, nil)
	if strings.Contains(acctRec2.Body.String(), mintedPlaintext) {
		t.Errorf("plaintext app password was displayed more than once on reload!")
	}

	// 6. Use minted App Password to PUT and GET via WebDAV Basic Auth.
	putReq := httptest.NewRequest(http.MethodPut, "/dav/home/Finder/from-finder.txt", strings.NewReader("synced!"))
	putReq.RemoteAddr = "127.0.0.1:12345"
	putReq.Header.Set("X-Forwarded-Proto", "https")
	putReq.SetBasicAuth("alice@example.com", mintedPlaintext)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("WebDAV PUT with minted app password = %d, want 201", putRec.Code)
	}

	// 6b. The web origin entered at mint time is listed on the vault page and lets a
	//     browser app on that origin use the app password cross-origin.
	if vaultPage := doPortal(http.MethodGet, "/_/vaults/Finder", nil, nil); !strings.Contains(vaultPage.Body.String(), "<code>https://notes.example.com</code>") {
		t.Errorf("vault page does not list the app password's web origin")
	}
	corsReq := httptest.NewRequest(http.MethodGet, "/dav/home/Finder/from-finder.txt", nil)
	corsReq.RemoteAddr = "127.0.0.1:12345"
	corsReq.Header.Set("X-Forwarded-Proto", "https")
	corsReq.Header.Set("Origin", "https://notes.example.com")
	corsReq.SetBasicAuth("alice@example.com", mintedPlaintext)
	corsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(corsRec, corsReq)
	if corsRec.Code != http.StatusOK || corsRec.Header().Get("Access-Control-Allow-Origin") != "https://notes.example.com" {
		t.Errorf("cross-origin GET from allowed origin = %d (ACAO %q), want 200 with ACAO", corsRec.Code, corsRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 7. Step-up enforcement on vault token creation: create a vault, advance 11m,
	//    and verify minting redirects same-origin to /_/vaults/Notes (never through
	//    /_/login to the cross-origin IdP, which would violate CSP form-action 'self'),
	//    while GET /_/vaults/Notes renders a GET link to /_/login?stepup=1&return=...
	//    that initiates OIDC re-authentication with max_age=600.
	createVaultRec := doPortal(http.MethodPost, "/_/vaults", strings.NewReader("name=Notes"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
	})
	if createVaultRec.Code != http.StatusSeeOther || createVaultRec.Header().Get("Location") != "/_/vaults/Notes" {
		t.Fatalf("POST /_/vaults = (%d, %q), want (303, /_/vaults/Notes)", createVaultRec.Code, createVaultRec.Header().Get("Location"))
	}

	clockMu.Lock()
	curTime = curTime.Add(11 * time.Minute)
	clockMu.Unlock()
	stepUpRec := doPortal(http.MethodPost, "/_/vaults/Notes/tokens", strings.NewReader("name=Second&expiry_days=30"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
	})
	if stepUpRec.Code != http.StatusSeeOther || stepUpRec.Header().Get("Location") != "/_/vaults/Notes" {
		t.Fatalf("expected same-origin redirect to /_/vaults/Notes after 11m, got (%d, %q)", stepUpRec.Code, stepUpRec.Header().Get("Location"))
	}
	stepUpVaultRec := doPortal(http.MethodGet, "/_/vaults/Notes", nil, nil)
	if stepUpVaultRec.Code != http.StatusOK {
		t.Fatalf("GET /_/vaults/Notes after step-up redirect = %d, want 200", stepUpVaultRec.Code)
	}
	stepUpBody := stepUpVaultRec.Body.String()
	if !strings.Contains(stepUpBody, `href="/_/login?stepup=1&amp;return=%2F_%2Fvaults%2FNotes"`) {
		t.Errorf("expected step-up GET link in /_/vaults/Notes HTML")
	}
	if strings.Contains(stepUpBody, `action="/_/vaults/Notes/tokens"`) {
		t.Errorf("mint form should not be rendered when NeedsStepUp is true")
	}
	stepUpLoginRec := doPortal(http.MethodGet, "/_/login?stepup=1&return=%2F_%2Fvaults%2FNotes", nil, nil)
	if stepUpLoginRec.Code != http.StatusFound || !strings.Contains(stepUpLoginRec.Header().Get("Location"), "max_age=600") {
		t.Fatalf("GET /_/login?stepup=1 = (%d, %q), want 302 with max_age=600", stepUpLoginRec.Code, stepUpLoginRec.Header().Get("Location"))
	}

	// 8. Hourly identity revalidation updates groups snapshot and rotated refresh token.
	mu.Lock()
	currentGroups = []string{"dav-users", "design"}
	mu.Unlock()
	if err := revalidator.RevalidateAll(t.Context()); err != nil {
		t.Fatalf("RevalidateAll success case: %v", err)
	}
	aliceID := store.CanonicalUserID(idpSrv.URL, "authentik-alice")
	uAfter, _ := st.GetUser(t.Context(), aliceID)
	if !slices.Equal(uAfter.GroupsSnapshot, []string{"dav-users", "design"}) {
		t.Errorf("revalidated groups = %v, want [dav-users design]", uAfter.GroupsSnapshot)
	}

	// 9. When IdP returns invalid_grant (user disabled/offboarded in the IdP),
	//    RevalidateAll immediately disables user and rejects app password!
	mu.Lock()
	refreshInvalidGrant = true
	mu.Unlock()
	if err := revalidator.RevalidateAll(t.Context()); err != nil {
		t.Fatalf("RevalidateAll invalid_grant should disable cleanly, got err: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/dav/home/Finder/from-finder.txt", nil)
	getReq.RemoteAddr = "127.0.0.1:12345"
	getReq.Header.Set("X-Forwarded-Proto", "https")
	getReq.SetBasicAuth("alice@example.com", mintedPlaintext)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusForbidden {
		t.Fatalf("after invalid_grant offboarding, WebDAV GET = %d, want 403", getRec.Code)
	}
}

func TestRevalidationDuringIdPOutageFailsClosedAfter24Hours(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	idp := newMockOIDCProvider(t)

	var clockMu sync.Mutex
	now := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), logger, auth.WithClock(clock))
	if err := oidcSvc.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	st := openTestStore(t)
	mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: idp.srv.URL, Subject: "carol"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	encRT, err := mk.EncryptRefreshToken(u.ID, "rt-carol")
	if err != nil {
		t.Fatalf("EncryptRefreshToken: %v", err)
	}
	if err := st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, clock(), encRT); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}

	appPasswords := auth.NewAppPasswordService(st, mk, "dav-users", auth.WithAppPasswordClock(clock))
	plain, _, err := appPasswords.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "Laptop", ExpiryDays: 30, PathPrefix: "/home/docs"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
		OIDC:          oidcSvc,
		Store:         st,
		MasterKey:     mk,
		AppPasswords:  appPasswords,
		ClientID:      "davd",
		ClientSecret:  "secret",
		RequiredGroup: "dav-users",
		HTTPClient:    idp.srv.Client(),
		Logger:        logger,
	}, auth.WithRevalidatorClock(clock))

	idp.srv.Close() // The IdP becomes unreachable after startup discovery.

	assertNotDisabled := func(when string) {
		t.Helper()
		got, err := st.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		if got.Disabled {
			t.Fatalf("%s: user disabled by a transient IdP outage", when)
		}
	}

	advance(23 * time.Hour)
	if err := revalidator.RevalidateAll(ctx); err == nil {
		t.Fatal("RevalidateAll with unreachable IdP returned nil, want error")
	}
	assertNotDisabled("after 23h")
	if stats := revalidator.Stats(); stats.LaggingUsers != 1 || stats.StaleUsers != 0 {
		t.Errorf("revalidation stats 23h into outage = %+v, want LaggingUsers=1 and StaleUsers=0", stats)
	}
	if _, err := appPasswords.AuthenticateBasic(ctx, "carol", plain); err != nil {
		t.Fatalf("app password 23h into outage = %v, want success", err)
	}

	advance(time.Hour + time.Second)
	if err := revalidator.RevalidateAll(ctx); err == nil {
		t.Fatal("RevalidateAll with unreachable IdP returned nil, want error")
	}
	assertNotDisabled("after 24h")
	if _, err := appPasswords.AuthenticateBasic(ctx, "carol", plain); !errors.Is(err, auth.ErrIdentityStale) {
		t.Errorf("app password >24h into outage = %v, want ErrIdentityStale", err)
	}
	if stats := revalidator.Stats(); stats.StaleUsers != 1 || stats.InvalidGrant != 0 {
		t.Errorf("revalidation stats = %+v, want StaleUsers=1 and InvalidGrant=0", stats)
	}
}

func TestRevalidationGroupSources(t *testing.T) {
	t.Parallel()
	priv, pub := genRSAKey(t, "reval-k1")
	tests := []struct {
		name         string
		idTokenClaim any // groups claim in the refreshed ID token; nil means no ID token
		userInfo     map[string]any
		wantErr      bool
		wantDisabled bool
		wantGroups   []string
	}{
		{
			name:         "groups only in refreshed ID token",
			idTokenClaim: []string{"dav-users", "design"},
			userInfo:     map[string]any{"sub": "carol"},
			wantGroups:   []string{"dav-users", "design"},
		},
		{
			name:       "no groups claim anywhere is not offboarding",
			userInfo:   map[string]any{"sub": "carol"},
			wantErr:    true,
			wantGroups: []string{"dav-users"},
		},
		{
			name:       "userinfo without sub is rejected",
			userInfo:   map[string]any{"groups": []string{"dav-users"}},
			wantErr:    true,
			wantGroups: []string{"dav-users"},
		},
		{
			name:         "required group removed in userinfo disables the user",
			userInfo:     map[string]any{"sub": "carol", "groups": []string{"other"}},
			wantDisabled: true,
			wantGroups:   []string{"dav-users"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			idp := newMockOIDCProvider(t)
			idp.setKeys(pub)
			tokenResp := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "refresh_token": "rt-carol-rotated"}
			if tc.idTokenClaim != nil {
				tokenResp["id_token"] = signJWT(t, jose.RS256, priv, "reval-k1", "JWT", map[string]any{
					"iss": idp.srv.URL, "sub": "carol", "aud": "davd",
					"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
					"groups": tc.idTokenClaim,
				})
			}
			idp.mu.Lock()
			idp.tokenResp, idp.userInfoResp = tokenResp, tc.userInfo
			idp.mu.Unlock()

			logger := slog.New(slog.DiscardHandler)
			oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), logger)
			if err := oidcSvc.Init(ctx); err != nil {
				t.Fatalf("Init: %v", err)
			}
			st := openTestStore(t)
			mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
			if err != nil {
				t.Fatalf("LoadOrCreateMasterKey: %v", err)
			}
			u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: idp.srv.URL, Subject: "carol"})
			if err != nil {
				t.Fatalf("EnsureUser: %v", err)
			}
			encRT, err := mk.EncryptRefreshToken(u.ID, "rt-carol")
			if err != nil {
				t.Fatalf("EncryptRefreshToken: %v", err)
			}
			if err := st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, time.Now(), encRT); err != nil {
				t.Fatalf("UpdateUserIdentity: %v", err)
			}
			u, _ = st.GetUser(ctx, u.ID)

			revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
				OIDC: oidcSvc, Store: st, MasterKey: mk, ClientID: "davd", ClientSecret: "secret",
				RequiredGroup: "dav-users", HTTPClient: idp.srv.Client(), Logger: logger,
			})
			err = revalidator.RevalidateUser(ctx, u)
			if (err != nil) != tc.wantErr {
				t.Fatalf("RevalidateUser err = %v, wantErr %v", err, tc.wantErr)
			}
			got, _ := st.GetUser(ctx, u.ID)
			if got.Disabled != tc.wantDisabled {
				t.Errorf("disabled = %v, want %v", got.Disabled, tc.wantDisabled)
			}
			if !slices.Equal(got.GroupsSnapshot, tc.wantGroups) {
				t.Errorf("groups snapshot = %v, want %v", got.GroupsSnapshot, tc.wantGroups)
			}
			// The IdP consumed the old refresh token, so the rotated one must be kept even
			// when the rest of revalidation fails; reusing the old one would revoke the grant.
			if rt, _, err := mk.DecryptRefreshToken(u.ID, got.RefreshTokenEnc); err != nil || rt != "rt-carol-rotated" {
				t.Errorf("stored refresh token = %q (err %v), want the rotated token", rt, err)
			}
		})
	}
}

func TestRevalidationRefreshErrorClassification(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		status       int
		errorCode    string
		wantDisabled bool
	}{
		// Pocket ID refuses refresh with access_denied once the user leaves the client's allowed groups.
		{name: "access_denied offboards", status: http.StatusBadRequest, errorCode: "access_denied", wantDisabled: true},
		{name: "invalid_grant offboards", status: http.StatusBadRequest, errorCode: "invalid_grant", wantDisabled: true},
		{name: "transient error keeps user", status: http.StatusServiceUnavailable, errorCode: "temporarily_unavailable", wantDisabled: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			idp := newMockOIDCProvider(t)
			idp.tokenStatus = tc.status
			idp.tokenResp = map[string]any{"error": tc.errorCode}
			logger := slog.New(slog.DiscardHandler)
			oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), logger)
			if err := oidcSvc.Init(ctx); err != nil {
				t.Fatalf("Init: %v", err)
			}
			st := openTestStore(t)
			mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
			if err != nil {
				t.Fatalf("LoadOrCreateMasterKey: %v", err)
			}
			u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: idp.srv.URL, Subject: "dave"})
			if err != nil {
				t.Fatalf("EnsureUser: %v", err)
			}
			encRT, err := mk.EncryptRefreshToken(u.ID, "rt-dave")
			if err != nil {
				t.Fatalf("EncryptRefreshToken: %v", err)
			}
			if err := st.UpdateUserIdentity(ctx, u.ID, nil, time.Now(), encRT); err != nil {
				t.Fatalf("UpdateUserIdentity: %v", err)
			}
			revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
				OIDC: oidcSvc, Store: st, MasterKey: mk, ClientID: "davd", ClientSecret: "secret",
				HTTPClient: idp.srv.Client(), Logger: logger,
			})

			u, _ = st.GetUser(ctx, u.ID)
			err = revalidator.RevalidateUser(ctx, u)
			if tc.wantDisabled != (err == nil) {
				t.Fatalf("RevalidateUser err = %v, want error only for transient failures", err)
			}
			got, err := st.GetUser(ctx, u.ID)
			if err != nil {
				t.Fatalf("GetUser: %v", err)
			}
			if got.Disabled != tc.wantDisabled {
				t.Errorf("disabled = %v, want %v", got.Disabled, tc.wantDisabled)
			}
		})
	}
}
