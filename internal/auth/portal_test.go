package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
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

		logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
		oidcSvc := NewOIDCService(issuer, nil, logger)
		appSvc := NewAppPasswordService(st, mk, "", WithAppPasswordClock(clock))
		portal := NewPortalHandler(pubURL, oidcSvc, st, mk, appSvc, "davd", "secret", "", 0, nil, logger, WithPortalClock(clock))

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

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	oidcSvc := NewOIDCService(idpSrv.URL, idpSrv.Client(), logger)
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}
	pubURL, _ := url.Parse("https://dav.example.com")
	appSvc := NewAppPasswordService(st, mk, "")
	portal := NewPortalHandler(pubURL, oidcSvc, st, mk, appSvc, "davd", "secret", "", 0, idpSrv.Client(), logger)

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
}
