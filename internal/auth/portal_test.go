package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestPortalTokenMutationsRejectDisabledOrDeletedUser(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	pubURL, err := url.Parse("https://dav.example.com")
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	issuer := "https://auth.example.com/application/o/davd/"

	newEnv := func(t *testing.T) (*PortalHandler, *store.SQLiteStore, *AppPasswordService, *store.User, *http.Cookie) {
		t.Helper()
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

		u, err := st.EnsureUser(t.Context(), store.UserIdentity{
			Issuer:      issuer,
			Subject:     "alice",
			DisplayName: "Alice",
			Email:       "alice@example.com",
		})
		if err != nil {
			t.Fatalf("EnsureUser: %v", err)
		}

		logger := slog.New(slog.DiscardHandler)
		oidcSvc := NewOIDCService(issuer, nil, logger)
		appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(clock))
		portal, err := NewPortalHandler(PortalConfig{
			PublicURL:    pubURL,
			OIDC:         oidcSvc,
			Store:        st,
			MasterKey:    mk,
			AppPasswords: appSvc,
			ClientID:     "davd",
			ClientSecret: "secret",
			Logger:       logger,
		}, WithPortalClock(clock))
		if err != nil {
			t.Fatalf("NewPortalHandler: %v", err)
		}

		encoded, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
			UserID:    u.ID,
			AuthTime:  now.Unix(),
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(SessionLifetime).Unix(),
		})
		if err != nil {
			t.Fatalf("encode session cookie: %v", err)
		}
		cookie := &http.Cookie{Name: sessionCookieName, Value: encoded}
		return portal, st, appSvc, u, cookie
	}

	assertSessionCleared := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName && c.MaxAge < 0 {
				return
			}
		}
		t.Errorf("expected %s cookie to be cleared, got %v", sessionCookieName, rec.Result().Cookies())
	}

	t.Run("disabled user cannot mint token", func(t *testing.T) {
		t.Parallel()
		portal, st, _, u, sessCookie := newEnv(t)

		if err := st.SetUserDisabled(t.Context(), u.ID, true); err != nil {
			t.Fatalf("SetUserDisabled: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("mint status = %d, want 403 (body=%q)", rec.Code, rec.Body.String())
		}
		assertSessionCleared(t, rec)

		tokens, err := st.ListUserAppTokens(t.Context(), u.ID)
		if err != nil {
			t.Fatalf("ListUserAppTokens: %v", err)
		}
		if len(tokens) != 0 {
			t.Fatalf("expected 0 tokens minted for disabled user, got %d", len(tokens))
		}
	})

	t.Run("soft-deleted user cannot mint token", func(t *testing.T) {
		t.Parallel()
		portal, st, _, u, sessCookie := newEnv(t)

		if err := st.MarkUserDeleted(t.Context(), u.ID, now); err != nil {
			t.Fatalf("MarkUserDeleted: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("mint status = %d, want 403", rec.Code)
		}
		assertSessionCleared(t, rec)
	})

	t.Run("disabled user cannot revoke token", func(t *testing.T) {
		t.Parallel()
		portal, st, appSvc, u, sessCookie := newEnv(t)

		_, tok, err := appSvc.Mint(t.Context(), MintAppPasswordRequest{
			UserID:     u.ID,
			Name:       "Finder",
			ExpiryDays: 30,
			PathPrefix: "/home/Docs",
		})
		if err != nil {
			t.Fatalf("Mint: %v", err)
		}
		if err := st.SetUserDisabled(t.Context(), u.ID, true); err != nil {
			t.Fatalf("SetUserDisabled: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/account/tokens/"+tok.KeyID+"/revoke", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("revoke status = %d, want 403", rec.Code)
		}
		assertSessionCleared(t, rec)

		got, err := st.GetAppToken(t.Context(), tok.KeyID)
		if err != nil {
			t.Fatalf("GetAppToken: %v", err)
		}
		if got.RevokedAt != nil {
			t.Fatalf("expected token to remain unrevoked after forbidden request")
		}
	})

	t.Run("purged user cannot mint or revoke token", func(t *testing.T) {
		t.Parallel()
		portal, st, _, u, sessCookie := newEnv(t)

		if err := st.PurgeUser(t.Context(), u.ID); err != nil {
			t.Fatalf("PurgeUser: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("mint status for purged user = %d, want 403", rec.Code)
		}
		assertSessionCleared(t, rec)
	})
}

func TestPortalCallbackFailsClosedWhenUserInfoFails(t *testing.T) {
	t.Parallel()

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	pubJWK := jose.JSONWebKey{
		Key:       &rsaPriv.PublicKey,
		KeyID:     "k1",
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}

	var (
		idpSrv       *httptest.Server
		failUserInfo atomic.Bool
		storedNonce  atomic.Value
	)
	failUserInfo.Store(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idpSrv.URL,
			"authorization_endpoint":                idpSrv.URL + "/authorize",
			"token_endpoint":                        idpSrv.URL + "/token",
			"userinfo_endpoint":                     idpSrv.URL + "/userinfo",
			"jwks_uri":                              idpSrv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: rsaPriv, KeyID: "k1"}},
			(&jose.SignerOptions{}).WithType("JWT"),
		)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"iss":   idpSrv.URL,
			"sub":   "alice",
			"aud":   "davd",
			"exp":   time.Now().Add(10 * time.Minute).Unix(),
			"iat":   time.Now().Unix(),
			"nonce": storedNonce.Load().(string),
			"name":  "Alice",
			"email": "alice@example.com",
			// Intentionally omit "groups" so callback must query /userinfo.
		})
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		rawIDToken, err := obj.CompactSerialize()
		if err != nil {
			t.Fatalf("CompactSerialize: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     rawIDToken,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		if failUserInfo.Load() {
			http.Error(w, "upstream failure", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":    "alice",
			"name":   "Alice",
			"email":  "alice@example.com",
			"groups": []string{"engineering"},
		})
	})

	idpSrv = httptest.NewTLSServer(mux)
	defer idpSrv.Close()

	dir := t.TempDir()
	mk, _, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	st, err := store.OpenSQLite(t.Context(), filepath.Join(dir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	// Pre-existing user with a populated groups snapshot that must not be clobbered.
	u, err := st.EnsureUser(t.Context(), store.UserIdentity{
		Issuer:      idpSrv.URL,
		Subject:     "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(t.Context(), u.ID, []string{"engineering"}, time.Now().UTC(), nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(idpSrv.URL, idpSrv.Client(), logger)
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}
	pubURL, _ := url.Parse("https://dav.example.com")
	appSvc := NewAppPasswordService(st, mk, "")
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        st,
		MasterKey:    mk,
		AppPasswords: appSvc,
		ClientID:     "davd",
		ClientSecret: "secret",
		HTTPClient:   idpSrv.Client(),
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	runLoginAndCallback := func(t *testing.T) *httptest.ResponseRecorder {
		t.Helper()
		loginRec := httptest.NewRecorder()
		portal.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/login", nil))
		if loginRec.Code != http.StatusFound {
			t.Fatalf("GET /login = %d, want 302", loginRec.Code)
		}
		loc, err := url.Parse(loginRec.Header().Get("Location"))
		if err != nil {
			t.Fatalf("parse login redirect: %v", err)
		}
		storedNonce.Store(loc.Query().Get("nonce"))

		cbReq := httptest.NewRequest(http.MethodGet, "/callback?code=code-1&state="+url.QueryEscape(loc.Query().Get("state")), nil)
		for _, c := range loginRec.Result().Cookies() {
			cbReq.AddCookie(c)
		}
		cbRec := httptest.NewRecorder()
		portal.ServeHTTP(cbRec, cbReq)
		return cbRec
	}

	// 1. When /userinfo fails, callback must fail closed (502), issue no session cookie,
	//    and leave existing GroupsSnapshot intact.
	failRec := runLoginAndCallback(t)
	if failRec.Code != http.StatusBadGateway {
		t.Fatalf("callback with failing userinfo = %d, want 502 (body=%q)", failRec.Code, failRec.Body.String())
	}
	for _, c := range failRec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			t.Fatalf("expected no session cookie on userinfo failure, got %+v", c)
		}
	}
	gotUser, err := st.GetUser(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !slices.Equal(gotUser.GroupsSnapshot, []string{"engineering"}) {
		t.Fatalf("GroupsSnapshot clobbered on userinfo failure: got %v, want [engineering]", gotUser.GroupsSnapshot)
	}

	// 2. Once /userinfo recovers, login succeeds and issues a session cookie.
	failUserInfo.Store(false)
	okRec := runLoginAndCallback(t)
	if okRec.Code != http.StatusSeeOther || okRec.Header().Get("Location") != "/_/account" {
		t.Fatalf("callback after userinfo recovery = (%d, %q), want (303, /_/account)", okRec.Code, okRec.Header().Get("Location"))
	}

	// 3. Callback ?error= must not reflect untrusted query text in response body.
	const untrustedPayload = "access_denied_unique_marker_12345"
	errRec := httptest.NewRecorder()
	portal.ServeHTTP(errRec, httptest.NewRequest(http.MethodGet, "/callback?error="+untrustedPayload, nil))
	if errRec.Code != http.StatusUnauthorized {
		t.Fatalf("callback with error param = %d, want 401", errRec.Code)
	}
	if strings.Contains(errRec.Body.String(), untrustedPayload) {
		t.Fatalf("callback reflected untrusted error query param in body: %q", errRec.Body.String())
	}
}

type failingCreateTokenStore struct {
	store.Store
	createErr error
}

func (f *failingCreateTokenStore) CreateAppToken(context.Context, *store.AppToken) error {
	return f.createErr
}

func TestPortalMintBodyLimitAndErrorRedaction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	pubURL, _ := url.Parse("https://dav.example.com")
	issuer := "https://auth.example.com/application/o/davd/"

	dir := t.TempDir()
	mk, _, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	baseStore, err := store.OpenSQLite(t.Context(), filepath.Join(dir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = baseStore.Close() })

	u, err := baseStore.EnsureUser(t.Context(), store.UserIdentity{
		Issuer:      issuer,
		Subject:     "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}

	internalErrText := "sqlite internal constraint detail /data/davd.db"
	wrappedStore := &failingCreateTokenStore{
		Store:     baseStore,
		createErr: errors.New(internalErrText),
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(issuer, nil, logger)
	appSvc := NewAppPasswordService(wrappedStore, mk, "", WithAppPasswordClock(clock))
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        wrappedStore,
		LocalStore:   newTestLocalStore(t, u.ID, "Docs"),
		MasterKey:    mk,
		AppPasswords: appSvc,
		ClientID:     "davd",
		ClientSecret: "secret",
		Logger:       logger,
	}, WithPortalClock(clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	encoded, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
		UserID:    u.ID,
		AuthTime:  now.Unix(),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(SessionLifetime).Unix(),
	})
	if err != nil {
		t.Fatalf("encode session cookie: %v", err)
	}
	sessCookie := &http.Cookie{Name: sessionCookieName, Value: encoded}

	t.Run("oversized POST body returns 413", func(t *testing.T) {
		body := "name=" + strings.Repeat("a", maxPortalFormBytes+1024) + "&expiry_days=30"
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized mint POST = %d, want 413", rec.Code)
		}
	})

	t.Run("validation error is shown to user", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30&path_prefix=../escape"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("validation error POST = %d, want 303", rec.Code)
		}

		var fc flashCookie
		found := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == flashCookieName {
				if err := portal.cookies.Decode(flashCookieName, c.Value, &fc); err != nil {
					t.Fatalf("decode flash cookie: %v", err)
				}
				found = true
			}
		}
		if !found || !strings.Contains(fc.ErrorMessage, "traversal") {
			t.Fatalf("expected validation message in flash cookie, got found=%v msg=%q", found, fc.ErrorMessage)
		}
	})

	t.Run("unscoped app password is rejected", func(t *testing.T) {
		for _, prefix := range []string{"", "/home/Docs/sub", "/home/Missing", "/shared/team"} {
			form := url.Values{"name": {"Mac"}, "expiry_days": {"30"}, "path_prefix": {prefix}}
			req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", "https://dav.example.com")
			req.AddCookie(sessCookie)

			rec := httptest.NewRecorder()
			portal.ServeHTTP(rec, req)
			var fc flashCookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == flashCookieName {
					_ = portal.cookies.Decode(flashCookieName, c.Value, &fc)
				}
			}
			if rec.Code != http.StatusSeeOther || fc.ErrorMessage == "" || fc.ErrorMessage == "Failed to create app password" {
				t.Errorf("mint with path_prefix %q = (%d, %q), want 303 with a validation message", prefix, rec.Code, fc.ErrorMessage)
			}
		}
	})

	t.Run("invalid web origin is shown to user", func(t *testing.T) {
		form := url.Values{"name": {"Mac"}, "expiry_days": {"30"}, "path_prefix": {"/home/Docs"}, "allowed_origins": {"https://ok.example https://bad.example/path"}}
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		var fc flashCookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == flashCookieName {
				_ = portal.cookies.Decode(flashCookieName, c.Value, &fc)
			}
		}
		if rec.Code != http.StatusSeeOther || !strings.Contains(fc.ErrorMessage, "bad.example/path") {
			t.Errorf("mint with invalid origin = (%d, %q), want 303 naming the bad origin", rec.Code, fc.ErrorMessage)
		}
	})

	t.Run("internal store error is redacted in flash cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30&path_prefix=%2Fhome%2FDocs"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("internal error POST = %d, want 303", rec.Code)
		}

		var fc flashCookie
		found := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == flashCookieName {
				if err := portal.cookies.Decode(flashCookieName, c.Value, &fc); err != nil {
					t.Fatalf("decode flash cookie: %v", err)
				}
				found = true
			}
		}
		if !found {
			t.Fatalf("expected flash cookie on internal error")
		}
		if strings.Contains(fc.ErrorMessage, internalErrText) {
			t.Fatalf("internal error leaked into flash cookie: %q", fc.ErrorMessage)
		}
		if fc.ErrorMessage != "Failed to create app password" {
			t.Fatalf("flash message = %q, want generic error", fc.ErrorMessage)
		}
	})
}

func TestNewPortalHandlerRejectsInvalidCSRFOrigin(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mk, _, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	logger := slog.New(slog.DiscardHandler)

	if _, err := NewPortalHandler(PortalConfig{
		MasterKey:    mk,
		ClientID:     "davd",
		ClientSecret: "sec",
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error for nil publicURL")
	}

	badOrigin, _ := url.Parse("https://dav.example.com/subpath")
	if _, err := NewPortalHandler(PortalConfig{
		PublicURL:    badOrigin,
		MasterKey:    mk,
		ClientID:     "davd",
		ClientSecret: "sec",
		Logger:       logger,
	}); err == nil {
		t.Fatal("expected error for publicURL with path rejected by CrossOriginProtection")
	}
}

func TestPortalMintRevokesTokenWhenFlashCookieEncodingFails(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	pubURL, _ := url.Parse("https://dav.example.com")
	issuer := "https://auth.example.com/application/o/davd/"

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

	u, err := st.EnsureUser(t.Context(), store.UserIdentity{
		Issuer:      issuer,
		Subject:     "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(issuer, nil, logger)
	appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(clock))
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        st,
		LocalStore:   newTestLocalStore(t, u.ID, "Docs"),
		MasterKey:    mk,
		AppPasswords: appSvc,
		ClientID:     "davd",
		ClientSecret: "secret",
		Logger:       logger,
	}, WithPortalClock(clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	encoded, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
		UserID:    u.ID,
		AuthTime:  now.Unix(),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(SessionLifetime).Unix(),
	})
	if err != nil {
		t.Fatalf("encode session cookie: %v", err)
	}
	sessCookie := &http.Cookie{Name: sessionCookieName, Value: encoded}

	// Cap encoded cookies just above the session cookie so the larger flash cookie
	// (carrying a 100-character device name and the plaintext token) cannot be encoded.
	portal.cookies.MaxLength(len(encoded) + 16)
	form := url.Values{
		"name":        {strings.Repeat("a", 100)},
		"expiry_days": {"30"},
		"path_prefix": {"/home/Docs"},
	}
	req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "https://dav.example.com")
	req.AddCookie(sessCookie)

	rec := httptest.NewRecorder()
	portal.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("mint with unencodable flash cookie = %d, want 500", rec.Code)
	}

	tokens, err := st.ListUserAppTokens(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("ListUserAppTokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].RevokedAt == nil {
		t.Fatalf("expected undeliverable token to be revoked immediately, got %+v", tokens)
	}
}

func TestPortalFormPostsStaySameOriginOnExpiredSessionAndStepUp(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	pubURL, _ := url.Parse("https://dav.example.com")
	issuer := "https://auth.example.com/application/o/davd/"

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

	u, err := st.EnsureUser(t.Context(), store.UserIdentity{
		Issuer:      issuer,
		Subject:     "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(issuer, nil, logger)
	appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(clock))
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        st,
		MasterKey:    mk,
		AppPasswords: appSvc,
		ClientID:     "davd",
		ClientSecret: "secret",
		Logger:       logger,
	}, WithPortalClock(clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	t.Run("expired session on mint redirects to /_/account and shows error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
			t.Fatalf("mint without session = (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
		}

		acctReq := httptest.NewRequest(http.MethodGet, "/account", nil)
		for _, c := range rec.Result().Cookies() {
			acctReq.AddCookie(c)
		}
		acctRec := httptest.NewRecorder()
		portal.ServeHTTP(acctRec, acctReq)
		if acctRec.Code != http.StatusOK {
			t.Fatalf("GET /account = %d, want 200", acctRec.Code)
		}
		body := acctRec.Body.String()
		if !strings.Contains(body, "Your session expired") {
			t.Errorf("expected expired-session message on /account, got body without it")
		}
		if !strings.Contains(body, `href="/_/login"`) {
			t.Errorf("expected sign-in GET link on unauthenticated /account")
		}
	})

	t.Run("expired session on revoke redirects to /_/account", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/tokens/abc123/revoke", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
			t.Fatalf("revoke without session = (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("stale auth_time on mint redirects to /_/account without minting", func(t *testing.T) {
		staleSess, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
			UserID:    u.ID,
			AuthTime:  now.Add(-StepUpMaxAge - time.Minute).Unix(),
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(SessionLifetime).Unix(),
		})
		if err != nil {
			t.Fatalf("encode session cookie: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: staleSess})

		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
			t.Fatalf("mint with stale auth_time = (%d, %q), want (303, /_/account)", rec.Code, rec.Header().Get("Location"))
		}

		tokens, err := st.ListUserAppTokens(t.Context(), u.ID)
		if err != nil {
			t.Fatalf("ListUserAppTokens: %v", err)
		}
		if len(tokens) != 0 {
			t.Fatalf("expected 0 tokens minted when step-up required, got %d", len(tokens))
		}
	})
}

func TestPortalVaultLifecycleAndValidation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	pubURL, _ := url.Parse("https://dav.example.com")
	issuer := "https://auth.example.com/application/o/davd/"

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

	localStore := storage.NewLocalStore(dir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	quotaMgr := storage.NewQuotaManager(dir, st)

	u, err := st.EnsureUser(t.Context(), store.UserIdentity{
		Issuer:      issuer,
		Subject:     "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(t.Context(), u.ID, []string{"engineering"}, now, nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(issuer, nil, logger)
	appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(clock))
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        st,
		LocalStore:   localStore,
		QuotaManager: quotaMgr,
		Shares: []config.ShareConfig{
			{Name: "team", Access: map[string]config.AccessLevel{"engineering": config.AccessWrite}},
		},
		MasterKey:    mk,
		AppPasswords: appSvc,
		ClientID:     "davd",
		ClientSecret: "secret",
		Logger:       logger,
	}, WithPortalClock(clock))
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}

	encoded, err := portal.cookies.Encode(sessionCookieName, sessionCookie{
		UserID:    u.ID,
		AuthTime:  now.Unix(),
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(SessionLifetime).Unix(),
	})
	if err != nil {
		t.Fatalf("encode session cookie: %v", err)
	}
	sessCookie := &http.Cookie{Name: sessionCookieName, Value: encoded}

	doPost := func(target string, body url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "https://dav.example.com")
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		return rec
	}

	// 1. Invalid vault names are rejected cleanly without creating directories.
	for _, bad := range []string{"", "   ", ".", "..", ".hidden", ".davd-tmp", "a/b", `a\b`} {
		rec := doPost("/vaults", url.Values{"name": {bad}})
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_/account" {
			t.Fatalf("POST /vaults name=%q = (%d, %q), want (303, /_/account)", bad, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 2. Create vaults with spaces and percent characters.
	for _, tc := range []struct {
		name     string
		wantLoc  string
		getPath  string
		wantText string
	}{
		{name: "My Vault", wantLoc: "/_/vaults/My%20Vault", getPath: "/vaults/My%20Vault", wantText: "My Vault"},
		{name: "100% Notes", wantLoc: "/_/vaults/100%25%20Notes", getPath: "/vaults/100%25%20Notes", wantText: "100% Notes"},
	} {
		rec := doPost("/vaults", url.Values{"name": {tc.name}})
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != tc.wantLoc {
			t.Fatalf("POST /vaults %q = (%d, %q), want (303, %q)", tc.name, rec.Code, rec.Header().Get("Location"), tc.wantLoc)
		}
		getReq := httptest.NewRequest(http.MethodGet, tc.getPath, nil)
		getReq.AddCookie(sessCookie)
		getRec := httptest.NewRecorder()
		portal.ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), tc.wantText) {
			t.Fatalf("GET %s = %d, want 200 containing %q", tc.getPath, getRec.Code, tc.wantText)
		}
	}

	// Duplicate vault name is rejected.
	dupRec := doPost("/vaults", url.Values{"name": {"My Vault"}})
	if dupRec.Code != http.StatusSeeOther || dupRec.Header().Get("Location") != "/_/account" {
		t.Fatalf("duplicate vault = (%d, %q), want (303, /_/account)", dupRec.Code, dupRec.Header().Get("Location"))
	}

	// Encoded traversal or unknown vault returns 404.
	for _, p := range []string{"/vaults/foo%2Fbar", "/vaults/does-not-exist"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		portal.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}

	// 3. Write a 2048-byte file inside "My Vault" via QuotaFS so size & quota are tracked.
	homeFS, err := localStore.OpenUser(u.ID)
	if err != nil {
		t.Fatalf("OpenUser: %v", err)
	}
	qfs := storage.NewQuotaFS(homeFS, quotaMgr, "user:"+u.ID)
	up, err := qfs.StageWrite(t.Context(), "My Vault/note.md")
	if err != nil {
		t.Fatalf("StageWrite: %v", err)
	}
	if _, err := up.Write([]byte(strings.Repeat("x", 2048))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, _, err := up.Commit(t.Context()); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	_ = up.Close()
	_ = homeFS.Close()

	// 4. Mint a vault-scoped token and also a deeper sub-scoped token + an unscoped token.
	mintRec := doPost("/vaults/My%20Vault/tokens", url.Values{
		"name":        {"MacBook Finder"},
		"expiry_days": {"90"},
	})
	if mintRec.Code != http.StatusSeeOther || mintRec.Header().Get("Location") != "/_/vaults/My%20Vault" {
		t.Fatalf("POST /vaults/My%%20Vault/tokens = (%d, %q), want (303, /_/vaults/My%%20Vault)", mintRec.Code, mintRec.Header().Get("Location"))
	}

	// Render vault detail with flash cookie: displays minted plaintext, encoded DAV URL, and token row with dates.
	vaultReq := httptest.NewRequest(http.MethodGet, "/vaults/My%20Vault", nil)
	vaultReq.AddCookie(sessCookie)
	for _, c := range mintRec.Result().Cookies() {
		vaultReq.AddCookie(c)
	}
	vaultRec := httptest.NewRecorder()
	portal.ServeHTTP(vaultRec, vaultReq)
	if vaultRec.Code != http.StatusOK {
		t.Fatalf("GET /vaults/My%%20Vault = %d, want 200", vaultRec.Code)
	}
	vaultBody := vaultRec.Body.String()
	for _, want := range []string{
		"New App Password Created (MacBook Finder)",
		"https://dav.example.com/dav/home/My%20Vault/",
		"2.0 KiB",
		"2026-06-01",
		"Never",
	} {
		if !strings.Contains(vaultBody, want) {
			t.Errorf("vault detail missing %q", want)
		}
	}

	// Legacy tokens minted before scopes were required: one sub-scoped under My Vault and one unscoped.
	subTok := createLegacyAppToken(t, st, u.ID, "Subfolder Client", "/home/My Vault/sub", now)
	unscopedTok := createLegacyAppToken(t, st, u.ID, "Global Backup", "", now)

	// 5. Main page lists vaults with size + active token count (2 for My Vault), shared spaces, and other tokens.
	acctReq := httptest.NewRequest(http.MethodGet, "/account", nil)
	acctReq.AddCookie(sessCookie)
	acctRec := httptest.NewRecorder()
	portal.ServeHTTP(acctRec, acctReq)
	if acctRec.Code != http.StatusOK {
		t.Fatalf("GET /account = %d, want 200", acctRec.Code)
	}
	acctBody := acctRec.Body.String()
	for _, want := range []string{
		`href="/_/vaults/My%20Vault"`,
		"2.0 KiB",
		"2 app passwords",
		"Shared Spaces",
		"team",
		"Other App Passwords",
		"Global Backup",
	} {
		if !strings.Contains(acctBody, want) {
			t.Errorf("GET /account missing %q", want)
		}
	}

	// 6. Revoking a token from the vault detail page redirects back to that vault.
	tokens, err := st.ListUserAppTokens(t.Context(), u.ID)
	if err != nil {
		t.Fatalf("ListUserAppTokens: %v", err)
	}
	var finderKeyID string
	for _, tok := range tokens {
		if tok.Name == "MacBook Finder" {
			finderKeyID = tok.KeyID
			if tok.PathPrefix != "/home/My Vault" {
				t.Fatalf("vault token PathPrefix = %q, want /home/My Vault", tok.PathPrefix)
			}
		}
	}
	if finderKeyID == "" {
		t.Fatal("MacBook Finder token not found")
	}
	revRec := doPost("/account/tokens/"+finderKeyID+"/revoke", url.Values{"return": {"/_/vaults/My%20Vault"}})
	if revRec.Code != http.StatusSeeOther || revRec.Header().Get("Location") != "/_/vaults/My%20Vault" {
		t.Fatalf("revoke with return = (%d, %q), want (303, /_/vaults/My%%20Vault)", revRec.Code, revRec.Header().Get("Location"))
	}

	// 7. Delete vault requires confirm=1.
	noConfirmRec := doPost("/vaults/My%20Vault/delete", url.Values{})
	if noConfirmRec.Code != http.StatusSeeOther || noConfirmRec.Header().Get("Location") != "/_/vaults/My%20Vault" {
		t.Fatalf("delete without confirm = (%d, %q), want (303, /_/vaults/My%%20Vault)", noConfirmRec.Code, noConfirmRec.Header().Get("Location"))
	}

	// Delete vault with confirm=1 removes directory, frees quota, and revokes vault/sub-scoped tokens (not unscoped tokens).
	delRec := doPost("/vaults/My%20Vault/delete", url.Values{"confirm": {"1"}})
	if delRec.Code != http.StatusSeeOther || delRec.Header().Get("Location") != "/_/account" {
		t.Fatalf("delete with confirm = (%d, %q), want (303, /_/account)", delRec.Code, delRec.Header().Get("Location"))
	}

	if gotUsed := quotaMgr.Used("user:" + u.ID); gotUsed != 0 {
		t.Errorf("user quota used after vault delete = %d, want 0", gotUsed)
	}
	gotSub, err := st.GetAppToken(t.Context(), subTok.KeyID)
	if err != nil || gotSub.RevokedAt == nil {
		t.Errorf("expected sub-scoped vault token to be revoked on vault delete, got err=%v revokedAt=%v", err, gotSub.RevokedAt)
	}
	gotUnscoped, err := st.GetAppToken(t.Context(), unscopedTok.KeyID)
	if err != nil || gotUnscoped.RevokedAt != nil {
		t.Errorf("expected unscoped token to remain active after vault delete, got err=%v revokedAt=%v", err, gotUnscoped.RevokedAt)
	}

	// Deleted vault now returns 404.
	goneReq := httptest.NewRequest(http.MethodGet, "/vaults/My%20Vault", nil)
	goneReq.AddCookie(sessCookie)
	goneRec := httptest.NewRecorder()
	portal.ServeHTTP(goneRec, goneReq)
	if goneRec.Code != http.StatusNotFound {
		t.Errorf("GET deleted vault = %d, want 404", goneRec.Code)
	}
}

func TestIsSafePortalReturn(t *testing.T) {
	t.Parallel()

	valid := []string{
		"/_/account",
		"/_/vaults/Notes",
		"/_/vaults/My%20Vault",
		"/_/vaults/100%25%20Notes",
	}
	for _, tc := range valid {
		if !isSafePortalReturn(tc) {
			t.Errorf("isSafePortalReturn(%q) = false, want true", tc)
		}
	}

	invalid := []string{
		"",
		"/",
		"//evil.example.com",
		"https://evil.example.com/_/account",
		"/_/@evil.example.com\\x",
		"/_/vaults/foo\r\nX-Injected: 1",
		"/_/vaults/foo\x00bar",
		"/dav/home/",
	}
	for _, tc := range invalid {
		if isSafePortalReturn(tc) {
			t.Errorf("isSafePortalReturn(%q) = true, want false", tc)
		}
	}
}

func TestNewHTTPClientEnforcesTLS12AndTimeout(t *testing.T) {
	t.Parallel()

	c := NewHTTPClient(5 * time.Second)
	if c.Timeout != 5*time.Second {
		t.Fatalf("Timeout = %v, want 5s", c.Timeout)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("expected cloned transport, not http.DefaultTransport")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected MinVersion >= TLS 1.2, got %+v", tr.TLSClientConfig)
	}
}

// newTestIdPPortal starts a TLS OIDC provider whose ID tokens carry the claims returned by
// extraClaims (merged over iss/sub/aud/exp/iat/nonce/groups), and a portal wired to it.
func newTestIdPPortal(t *testing.T, extraClaims func() map[string]any) (*PortalHandler, store.Store) {
	t.Helper()
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	pubJWK := jose.JSONWebKey{Key: &rsaPriv.PublicKey, KeyID: "k1", Algorithm: string(jose.RS256), Use: "sig"}

	var (
		idpSrv      *httptest.Server
		storedNonce atomic.Value
	)
	storedNonce.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idpSrv.URL,
			"authorization_endpoint":                idpSrv.URL + "/authorize",
			"token_endpoint":                        idpSrv.URL + "/token",
			"jwks_uri":                              idpSrv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		storedNonce.Store(r.URL.Query().Get("nonce"))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: rsaPriv, KeyID: "k1"}},
			(&jose.SignerOptions{}).WithType("JWT"),
		)
		if err != nil {
			t.Errorf("NewSigner: %v", err)
			return
		}
		claims := map[string]any{
			"iss":    idpSrv.URL,
			"sub":    "alice",
			"aud":    "davd",
			"exp":    time.Now().Add(10 * time.Minute).Unix(),
			"iat":    time.Now().Unix(),
			"nonce":  storedNonce.Load().(string),
			"groups": []string{"engineering"},
		}
		maps.Copy(claims, extraClaims())
		payload, _ := json.Marshal(claims)
		obj, err := signer.Sign(payload)
		if err != nil {
			t.Errorf("Sign: %v", err)
			return
		}
		raw, _ := obj.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1", "token_type": "Bearer", "expires_in": 300, "id_token": raw,
		})
	})
	idpSrv = httptest.NewTLSServer(mux)
	t.Cleanup(idpSrv.Close)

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

	logger := slog.New(slog.DiscardHandler)
	oidcSvc := NewOIDCService(idpSrv.URL, idpSrv.Client(), logger)
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}
	pubURL, _ := url.Parse("https://dav.example.com")
	portal, err := NewPortalHandler(PortalConfig{
		PublicURL:    pubURL,
		OIDC:         oidcSvc,
		Store:        st,
		MasterKey:    mk,
		AppPasswords: NewAppPasswordService(st, mk, ""),
		ClientID:     "davd",
		ClientSecret: "secret",
		HTTPClient:   idpSrv.Client(),
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("NewPortalHandler: %v", err)
	}
	return portal, st
}

// runPortalLogin drives GET /login(?stepup=1) → IdP authorize → GET /callback and returns the callback response.
func runPortalLogin(t *testing.T, portal *PortalHandler, loginPath string) *httptest.ResponseRecorder {
	t.Helper()
	loginRec := httptest.NewRecorder()
	portal.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, loginPath, nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("GET %s = %d, want 302", loginPath, loginRec.Code)
	}
	// Visit the IdP authorize URL (as a browser would) so the test IdP records the nonce.
	authURL := loginRec.Header().Get("Location")
	resp, err := portal.httpClient.Get(authURL)
	if err != nil {
		t.Fatalf("visit IdP authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc, _ := url.Parse(authURL)

	cbReq := httptest.NewRequest(http.MethodGet, "/callback?code=c&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	portal.ServeHTTP(cbRec, cbReq)
	return cbRec
}

func sessionFromRecorder(t *testing.T, portal *PortalHandler, rec *httptest.ResponseRecorder) (sessionCookie, bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			req.AddCookie(c)
			found = true
		}
	}
	if !found {
		return sessionCookie{}, false
	}
	return portal.currentSession(req)
}

func TestPortalCallbackStepUpRequiresFreshAuthTime(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		loginPath    string
		authTime     func() any
		wantCode     int
		wantSession  bool
		wantAuthTime func(int64) bool
	}{
		{
			name:         "step-up with fresh auth_time",
			loginPath:    "/login?stepup=1",
			authTime:     func() any { return time.Now().Add(-time.Minute).Unix() },
			wantCode:     http.StatusSeeOther,
			wantSession:  true,
			wantAuthTime: func(at int64) bool { return time.Since(time.Unix(at, 0)) < 2*time.Minute },
		},
		{
			name:      "step-up without auth_time",
			loginPath: "/login?stepup=1",
			authTime:  func() any { return nil },
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:      "step-up with stale auth_time",
			loginPath: "/login?stepup=1",
			authTime:  func() any { return time.Now().Add(-StepUpMaxAge - time.Minute).Unix() },
			wantCode:  http.StatusUnauthorized,
		},
		{
			name:         "normal login without auth_time is stale",
			loginPath:    "/login",
			authTime:     func() any { return nil },
			wantCode:     http.StatusSeeOther,
			wantSession:  true,
			wantAuthTime: func(at int64) bool { return at == 0 },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			portal, _ := newTestIdPPortal(t, func() map[string]any {
				if v := tc.authTime(); v != nil {
					return map[string]any{"auth_time": v}
				}
				return nil
			})
			rec := runPortalLogin(t, portal, tc.loginPath)
			if rec.Code != tc.wantCode {
				t.Fatalf("callback = %d, want %d (body=%q)", rec.Code, tc.wantCode, rec.Body.String())
			}
			sess, ok := sessionFromRecorder(t, portal, rec)
			if ok != tc.wantSession {
				t.Fatalf("session issued = %v, want %v", ok, tc.wantSession)
			}
			if ok && !tc.wantAuthTime(sess.AuthTime) {
				t.Fatalf("session auth_time = %d, unexpected", sess.AuthTime)
			}
		})
	}
}

// newTestLocalStore creates a LocalStore under a temp dir with the given vault directories for userID.
func newTestLocalStore(t *testing.T, userID string, vaults ...string) *storage.LocalStore {
	t.Helper()
	ls := storage.NewLocalStore(t.TempDir())
	if _, err := ls.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	homeFS, err := ls.OpenUser(userID)
	if err != nil {
		t.Fatalf("OpenUser: %v", err)
	}
	defer func() { _ = homeFS.Close() }()
	for _, v := range vaults {
		if err := homeFS.Mkdir(t.Context(), v); err != nil {
			t.Fatalf("Mkdir %q: %v", v, err)
		}
	}
	return ls
}

// createLegacyAppToken inserts an app token row directly, bypassing Mint's scope rules, to
// model credentials created before every app password had to name a vault or share.
func createLegacyAppToken(t *testing.T, st store.Store, userID, name, pathPrefix string, now time.Time) *store.AppToken {
	t.Helper()
	keyID, err := randomBase62(appPasswordKeyIDLen)
	if err != nil {
		t.Fatalf("randomBase62: %v", err)
	}
	tok := &store.AppToken{
		KeyID:      keyID,
		UserID:     userID,
		Name:       name,
		SecretHash: []byte("legacy-test-hash"),
		PathPrefix: pathPrefix,
		ExpiresAt:  now.Add(30 * 24 * time.Hour),
		CreatedAt:  now,
	}
	if err := st.CreateAppToken(t.Context(), tok); err != nil {
		t.Fatalf("CreateAppToken: %v", err)
	}
	return tok
}

func TestPortalLoginAuditEventsUseCanonicalUserID(t *testing.T) {
	t.Parallel()
	portal, st := newTestIdPPortal(t, func() map[string]any { return nil })
	var logs bytes.Buffer
	portal.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	wantUserID := store.CanonicalUserID(portal.oidc.issuer, "alice")

	events := func() map[string][]map[string]any {
		out := map[string][]map[string]any{}
		for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
			var rec map[string]any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("decode %q: %v", line, err)
			}
			if rec["audit"] == true {
				out[rec["event"].(string)] = append(out[rec["event"].(string)], rec)
			}
			if _, ok := rec["sub"]; ok {
				t.Errorf("raw sub logged: %v", rec)
			}
		}
		return out
	}

	for range 2 {
		if rec := runPortalLogin(t, portal, "/login"); rec.Code != http.StatusSeeOther {
			t.Fatalf("login = %d: %s", rec.Code, rec.Body.String())
		}
	}
	got := events()
	if p := got[audit.EventUserProvisioned]; len(p) != 1 || p[0]["user_id"] != wantUserID {
		t.Errorf("user_provisioned = %v, want exactly one for %s", p, wantUserID)
	}
	if l := got[audit.EventPortalLogin]; len(l) != 2 {
		t.Errorf("portal_login events = %d, want 2", len(l))
	}
	// This IdP issues no refresh token, so each login warns that revalidation cannot run.
	if n := got[audit.EventLoginNoRefreshToken]; len(n) != 2 || n[0]["user_id"] != wantUserID || n[0]["level"] != "WARN" {
		t.Errorf("login_no_refresh_token = %v, want two WARN events for %s", n, wantUserID)
	}
	if _, err := st.GetUser(t.Context(), wantUserID); err != nil {
		t.Fatalf("provisioned user not found: %v", err)
	}

	logs.Reset()
	portal.requiredGroup = "admins"
	if rec := runPortalLogin(t, portal, "/login"); rec.Code != http.StatusForbidden {
		t.Fatalf("login without required group = %d, want 403", rec.Code)
	}
	if d := events()[audit.EventLoginGroupDenied]; len(d) != 1 || d[0]["user_id"] != wantUserID {
		t.Errorf("login_group_denied = %v, want user_id %s", d, wantUserID)
	}
}

func TestPortalCookiesSurviveRoutineKeyRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pubURL, _ := url.Parse("https://dav.example.com")
	st, err := store.OpenSQLite(t.Context(), filepath.Join(dir, "davd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	newPortal := func() *PortalHandler {
		t.Helper()
		mk, _, err := LoadOrCreateMasterKey(dir)
		if err != nil {
			t.Fatal(err)
		}
		logger := slog.New(slog.DiscardHandler)
		p, err := NewPortalHandler(PortalConfig{
			PublicURL: pubURL, OIDC: NewOIDCService("https://auth.example.com/", nil, logger), Store: st,
			MasterKey: mk, ClientID: "davd", ClientSecret: "secret", Logger: logger,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	readSession := func(p *PortalHandler, value string) error {
		req := httptest.NewRequest(http.MethodGet, "/_/account", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
		var sess sessionCookie
		return p.readEncryptedCookie(req, sessionCookieName, &sess)
	}

	now := time.Now()
	issued, err := newPortal().cookies.Encode(sessionCookieName, sessionCookie{UserID: "u1", ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotateMasterKey(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := readSession(newPortal(), issued); err != nil {
		t.Fatalf("session cookie issued before routine rotation: %v", err)
	}
	if _, err := DropPreviousMasterKey(dir); err != nil {
		t.Fatal(err)
	}
	if err := readSession(newPortal(), issued); err == nil {
		t.Fatal("session cookie under dropped key still decodes")
	}
}
