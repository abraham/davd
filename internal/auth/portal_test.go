package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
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

	t.Run("internal store error is redacted in flash cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/tokens", strings.NewReader("name=Mac&expiry_days=30"))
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

	// Exceed securecookie's default 4096-byte cookie limit with a very long path_prefix
	// while staying within maxPortalFormBytes (64 KiB).
	longPrefix := "/home/" + strings.Repeat("a", 5000)
	form := url.Values{
		"name":        {"Finder"},
		"expiry_days": {"30"},
		"path_prefix": {longPrefix},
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
