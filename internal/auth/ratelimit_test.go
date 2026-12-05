package auth_test

import (
	"hash/crc32"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/store"
)

func TestAuthFailureRateLimitingDoesNotCountProbesOrLockOtherTokens(t *testing.T) {
	t.Parallel()
	st := openTestStore(t)
	mk, _, _ := auth.LoadOrCreateMasterKey(t.TempDir())
	now := time.Now().UTC()
	ctx := t.Context()

	u, _ := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "alice"})
	_ = st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, now, nil)

	appSvc := auth.NewAppPasswordService(st, mk, "dav-users")
	tokA, parsedA, _ := appSvc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "A", ExpiryDays: 30, PathPrefix: "/home/x"})
	tokB, _, _ := appSvc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "B", ExpiryDays: 30, PathPrefix: "/home/x"})
	// Construct a valid-checksum token for key_id A with WRONG secret!
	wrongSecretA := forgeWrongSecretSameKeyID(t, parsedA.KeyID)

	limiter := auth.NewAuthFailureLimiterWithLimits(5, 3, time.Minute, func() time.Time { return now })
	pubURL, _ := url.Parse("https://dav.example.com")
	mw := auth.Middleware(pubURL, appSvc, slog.New(slog.DiscardHandler), auth.WithAuthFailureLimiter(limiter))
	handler := server.TrustedProxy([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	send := func(ip, pass string) int {
		req := httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", ip)
		if pass != "" {
			req.SetBasicAuth("alice", pass)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. 20 credential-less 401 probes are NEVER counted and NEVER rate-limited.
	for range 20 {
		if code := send("203.0.113.1", ""); code != http.StatusUnauthorized {
			t.Fatalf("probe status = %d, want 401", code)
		}
	}

	// 2. 3 failures for key_id A from different IPs hit key_id A's limit (429),
	//    but key_id B on the SAME account continues working!
	for i := range 3 {
		if code := send("203.0.113."+string(rune('2'+i)), wrongSecretA); code != http.StatusUnauthorized {
			t.Fatalf("failure #%d for key_id A = %d, want 401", i, code)
		}
	}
	if code := send("203.0.113.99", tokA); code != http.StatusTooManyRequests {
		t.Fatalf("key_id A after 3 failures = %d, want 429", code)
	}
	if code := send("203.0.113.99", tokB); code != http.StatusOK {
		t.Fatalf("key_id B on same account = %d, want 200 (must not be locked out!)", code)
	}

	// 3. 5 failures from one IP hit the per-IP limit (429), while another IP works.
	for range 5 {
		_ = send("198.51.100.7", "bad-pass")
	}
	if code := send("198.51.100.7", tokB); code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited IP = %d, want 429", code)
	}
	if code := send("198.51.100.8", tokB); code != http.StatusOK {
		t.Fatalf("different IP = %d, want 200", code)
	}
}

func forgeWrongSecretSameKeyID(t *testing.T, keyID string) string {
	t.Helper()
	secret := strings.Repeat("A", 43)
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	sum := uint64(crc32.ChecksumIEEE([]byte("davd_" + keyID + "_" + secret)))
	chk := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		chk[i] = alphabet[sum%62]
		sum /= 62
	}
	cand := "davd_" + keyID + "_" + secret + string(chk)
	if _, err := auth.ParseAppPassword(cand); err != nil {
		t.Fatalf("forged candidate failed checksum: %v", err)
	}
	return cand
}
