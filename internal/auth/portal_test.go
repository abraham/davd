package auth

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
