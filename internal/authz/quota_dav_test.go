package authz_test

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

type panicOnReadBody struct {
	t *testing.T
}

func (p *panicOnReadBody) Read([]byte) (int, error) {
	p.t.Errorf("body Read() was called despite expected early 507 rejection (Expect: 100-continue violation)")
	return 0, io.EOF
}

func (p *panicOnReadBody) Close() error { return nil }

func TestWebDAVQuotaEarly507FinderHeaderShareChargingAndTransfer(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	db, err := store.OpenSQLite(t.Context(), filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	shares := []config.ShareConfig{{
		Name:   "team",
		Quota:  150, // 150-byte share quota
		Access: map[string]config.AccessLevel{"engineering": config.AccessWrite},
	}}
	_, _ = db.EnsureShare(t.Context(), "team")

	qm := storage.NewQuotaManager(dataDir, db)
	qm.ConfigureAccount("share:team", 150, nil)

	pubURL, _ := url.Parse("https://dav.example.com")
	h := dav.NewHandler(
		pubURL,
		dav.NewLockManager(),
		authz.NewMountResolverWithQuota(localStore, db, shares, qm, 100), // 100-byte user default quota
		slog.New(slog.DiscardHandler),
	)

	alice := makePrincipal(t, db, "alice", []string{"engineering"}, false, "")

	// 1. PUT with Content-Length > user quota (100) fails early with 507 WITHOUT reading body!
	req := httptest.NewRequest(http.MethodPut, "/dav/home/too-big.bin", &panicOnReadBody{t: t})
	req.ContentLength = 200
	req = req.WithContext(authz.WithPrincipal(req.Context(), alice))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 507 {
		t.Fatalf("early Content-Length PUT status = %d, want 507", rec.Code)
	}

	// 2. macOS Finder chunked PUT with X-Expected-Entity-Length > quota fails early with 507 WITHOUT reading body!
	finderReq := httptest.NewRequest(http.MethodPut, "/dav/home/finder.bin", &panicOnReadBody{t: t})
	finderReq.ContentLength = -1 // chunked transfer encoding
	finderReq.Header.Set("X-Expected-Entity-Length", "250")
	finderReq = finderReq.WithContext(authz.WithPrincipal(finderReq.Context(), alice))
	finderRec := httptest.NewRecorder()
	h.ServeHTTP(finderRec, finderReq)
	if finderRec.Code != 507 {
		t.Fatalf("Finder X-Expected-Entity-Length PUT status = %d, want 507", finderRec.Code)
	}

	// 3. Upload 80 bytes into Alice's home -> succeeds (user used = 80).
	if r := doAs(h, alice, http.MethodPut, "/dav/home/data.bin", bytes.NewReader(bytes.Repeat([]byte("A"), 80)), nil); r.Code != http.StatusCreated {
		t.Fatalf("PUT 80B home = %d, want 201", r.Code)
	}
	if got := qm.Used("user:" + alice.UserID); got != 80 {
		t.Fatalf("user used = %d, want 80", got)
	}
	// Roots open lazily: requests confined to /dav/home/ never open (or create) share roots.
	if _, err := os.Lstat(filepath.Join(dataDir, "shares", "team")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("home-only requests opened the team share root: %v", err)
	}

	// 4. Write 120 bytes into /dav/shared/team/ -> charged to share:team (quota 150), NOT Alice (who only has 20B free)!
	if r := doAs(h, alice, http.MethodPut, "/dav/shared/team/big.bin", bytes.NewReader(bytes.Repeat([]byte("S"), 120)), nil); r.Code != http.StatusCreated {
		t.Fatalf("PUT 120B share = %d, want 201", r.Code)
	}
	if got := qm.Used("user:" + alice.UserID); got != 80 {
		t.Errorf("user used changed on share write: got %d, want 80", got)
	}
	if got := qm.Used("share:team"); got != 120 {
		t.Errorf("share:team used = %d, want 120", got)
	}

	// 5. Cross-mount MOVE of 80B from home -> share:team exceeds share:team's 150B quota (120 + 80 > 150 -> 507)!
	if r := doAs(h, alice, "MOVE", "/dav/home/data.bin", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/moved.bin",
	}); r.Code != 507 {
		t.Fatalf("cross-mount MOVE over share quota = %d, want 507", r.Code)
	}
	// Delete 120B share file (share used -> 0), then cross-mount MOVE 80B succeeds and transfers usage!
	if r := doAs(h, alice, http.MethodDelete, "/dav/shared/team/big.bin", nil, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE share file = %d, want 204", r.Code)
	}
	if r := doAs(h, alice, "MOVE", "/dav/home/data.bin", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/moved.bin",
	}); r.Code != http.StatusCreated {
		t.Fatalf("cross-mount MOVE 80B = %d, want 201", r.Code)
	}
	if got := qm.Used("user:" + alice.UserID); got != 0 {
		t.Errorf("user used after MOVE out = %d, want 0", got)
	}
	if got := qm.Used("share:team"); got != 80 {
		t.Errorf("share:team used after MOVE in = %d, want 80", got)
	}
}

func TestHTTPRatePerIPAndPerPrincipalRateLimiting(t *testing.T) {
	t.Parallel()
	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	logger := slog.New(slog.DiscardHandler)

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	principalLimited := auth.PrincipalRateLimit(2, time.Minute)(okHandler)
	withFakePrincipal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := r.Header.Get("X-Fake-User")
		principalLimited.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), &authz.Principal{UserID: uid})))
	})

	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        t.TempDir(),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}, logger,
		server.WithIPRateLimit(3, time.Minute),
		server.WithDAVHandler(withFakePrincipal),
	)

	send := func(clientIP, userID string) int {
		req := httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", clientIP)
		req.Header.Set("X-Fake-User", userID)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	// Per-principal limit (2/min) blocks userA on 3rd request even from different IPs, while userB succeeds.
	if c := send("203.0.113.1", "userA"); c != 200 {
		t.Fatalf("req 1 = %d, want 200", c)
	}
	if c := send("203.0.113.2", "userA"); c != 200 {
		t.Fatalf("req 2 = %d, want 200", c)
	}
	if c := send("203.0.113.3", "userA"); c != http.StatusTooManyRequests {
		t.Fatalf("req 3 for userA = %d, want 429", c)
	}
	if c := send("203.0.113.3", "userB"); c != 200 {
		t.Fatalf("userB on fresh principal = %d, want 200", c)
	}

	// Per-IP limit (3/min) blocks IP 198.51.100.5 on 4th request across distinct principals!
	for i := range 3 {
		if c := send("198.51.100.5", "u"+string(rune('0'+i))); c != 200 {
			t.Fatalf("ip req %d = %d, want 200", i, c)
		}
	}
	if c := send("198.51.100.5", "u9"); c != http.StatusTooManyRequests {
		t.Fatalf("4th request from same IP = %d, want 429", c)
	}
	// /healthz is NOT rate limited.
	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hReq.RemoteAddr = "127.0.0.1:12345"
	hReq.Header.Set("X-Forwarded-For", "198.51.100.5")
	hRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hRec, hReq)
	if hRec.Code != 200 {
		t.Errorf("/healthz should not be rate limited, got %d", hRec.Code)
	}
	_ = strings.TrimSpace("")
}
