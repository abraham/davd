package auth_test

import (
	"context"
	"hash/crc32"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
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
	handler := server.TrustedProxy([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil)(mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	// 2. 3 failures for key_id A from different IPs hit key_id A's limit: further wrong
	//    secrets for A get 429, but the valid secret for A and key_id B keep working.
	for i := range 3 {
		if code := send("203.0.113."+string(rune('2'+i)), wrongSecretA); code != http.StatusUnauthorized {
			t.Fatalf("failure #%d for key_id A = %d, want 401", i, code)
		}
	}
	if code := send("203.0.113.98", wrongSecretA); code != http.StatusTooManyRequests {
		t.Fatalf("wrong secret for key_id A after 3 failures = %d, want 429", code)
	}
	if code := send("203.0.113.99", tokA); code != http.StatusOK {
		t.Fatalf("valid secret for key_id A after 3 failures = %d, want 200 (must not be locked out by a non-secret key_id)", code)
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

func TestPrincipalConcurrencyLimit(t *testing.T) {
	t.Parallel()
	// synctest gives a virtual clock for the bounded wait and lets the test
	// confirm a waiter is parked before freeing a slot, without sleeps.
	synctest.Test(t, func(t *testing.T) {
		const wait = 150 * time.Millisecond
		entered := make(chan struct{}, 4)
		release := make(chan struct{})
		h := auth.PrincipalConcurrencyLimit(2, wait)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				entered <- struct{}{}
				<-release
			}
			w.WriteHeader(http.StatusOK)
		}))
		serve := func(ctx context.Context, user, path string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(authz.WithPrincipal(ctx, &authz.Principal{UserID: user}), http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		slowDone := make(chan int, 2)
		for range 2 {
			go func() { slowDone <- serve(t.Context(), "alice", "/slow").Code }()
		}
		<-entered
		<-entered

		start := time.Now()
		rec := serve(t.Context(), "alice", "/fast")
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("over-cap request = (%d, Retry-After %q), want (429, 1)", rec.Code, rec.Header().Get("Retry-After"))
		}
		if elapsed := time.Since(start); elapsed < wait {
			t.Errorf("over-cap request rejected after %v, want bounded wait of at least %v", elapsed, wait)
		}

		if code := serve(t.Context(), "bob", "/fast").Code; code != http.StatusOK {
			t.Errorf("other principal = %d, want 200 (caps are per principal)", code)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if rec := serve(ctx, "alice", "/fast"); rec.Code == http.StatusTooManyRequests || rec.Body.Len() != 0 {
			t.Errorf("cancelled waiter = (%d, %q), want no response written", rec.Code, rec.Body.String())
		}

		waiterDone := make(chan int, 1)
		go func() { waiterDone <- serve(t.Context(), "alice", "/fast").Code }()
		synctest.Wait()
		select {
		case code := <-waiterDone:
			t.Fatalf("over-cap waiter finished with %d before a slot was freed, want it to wait", code)
		default:
		}
		release <- struct{}{}
		if code := <-waiterDone; code != http.StatusOK {
			t.Errorf("waiter that obtained a freed slot = %d, want 200", code)
		}
		release <- struct{}{}
		for range 2 {
			if code := <-slowDone; code != http.StatusOK {
				t.Errorf("slow request = %d, want 200", code)
			}
		}
	})
}
