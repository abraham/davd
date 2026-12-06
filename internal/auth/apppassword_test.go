package auth_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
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

type countingTokenStore struct {
	store.Store
	getTokenCalls atomic.Int64
}

func (c *countingTokenStore) GetAppToken(ctx context.Context, keyID string) (*store.AppToken, error) {
	c.getTokenCalls.Add(1)
	return c.Store.GetAppToken(ctx, keyID)
}

func TestAppPasswordFormatChecksumZeroDBHitAndScoping(t *testing.T) {
	t.Parallel()
	st := openTestStore(t)
	counting := &countingTokenStore{Store: st}
	mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}

	now := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	ctx := t.Context()
	u, err := st.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/",
		Subject:     "sub-alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, now, nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}

	svc := auth.NewAppPasswordService(counting, mk, "dav-users", auth.WithAppPasswordClock(clock))

	// Invalid expiry days rejected.
	if _, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "bad", ExpiryDays: 14, PathPrefix: "/home/docs"}); err == nil {
		t.Errorf("expected error for non-menu expiry 14 days")
	}
	// Every new app password must name exactly one vault or share.
	for _, prefix := range []string{"", "/", "/dav", "/home", "/home/docs/sub", "/home/.hidden", "/shared", "/shared/team/sub"} {
		if _, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "bad", ExpiryDays: 30, PathPrefix: prefix}); !errors.Is(err, auth.ErrInvalidAppPasswordInput) {
			t.Errorf("Mint with path_prefix %q = %v, want ErrInvalidAppPasswordInput", prefix, err)
		}
	}

	plain, tok, err := svc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "MacBook",
		ExpiryDays: 90,
		ReadOnly:   true,
		PathPrefix: "/docs",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if !strings.HasPrefix(plain, "davd_"+tok.KeyID+"_") {
		t.Fatalf("unexpected token format: %q", plain)
	}
	if tok.PathPrefix != "/home/docs" {
		t.Errorf("PathPrefix = %q, want /home/docs", tok.PathPrefix)
	}

	// Malformed or bad-checksum tokens must be rejected WITHOUT any DB lookup!
	corrupted := plain[:len(plain)-1] + string(nextBase62Char(plain[len(plain)-1]))
	for _, bad := range []string{"not-a-token", "davd_short_abc", corrupted} {
		if _, err := svc.AuthenticateBasic(ctx, "any", bad); !errors.Is(err, auth.ErrInvalidAppPassword) {
			t.Errorf("AuthenticateBasic(%q) = %v, want ErrInvalidAppPassword", bad, err)
		}
	}
	if got := counting.getTokenCalls.Load(); got != 0 {
		t.Fatalf("malformed/bad-checksum tokens triggered %d DB lookups, want 0", got)
	}

	// Valid token works regardless of username (username ignored for lookup).
	p, err := svc.AuthenticateBasic(ctx, "completely-different-username", plain)
	if err != nil {
		t.Fatalf("AuthenticateBasic valid: %v", err)
	}
	if p.UserID != u.ID || !p.ReadOnly || p.PathPrefix != "/home/docs" {
		t.Errorf("unexpected principal: %+v", p)
	}
	// Second lookup hits 60s cache (DB count stays 1).
	if _, err := svc.AuthenticateBasic(ctx, "", plain); err != nil {
		t.Fatalf("AuthenticateBasic cached: %v", err)
	}
	if got := counting.getTokenCalls.Load(); got != 1 {
		t.Errorf("expected 1 DB lookup (cached), got %d", got)
	}

	// Revoke immediately invalidates cache and rejects token!
	if err := svc.Revoke(ctx, tok.KeyID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.AuthenticateBasic(ctx, "alice", plain); !errors.Is(err, auth.ErrInvalidAppPassword) {
		t.Errorf("revoked token AuthenticateBasic = %v, want ErrInvalidAppPassword", err)
	}

	// Expiry and 24h staleness fail closed.
	plain2, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "iPad",
		ExpiryDays: 30,
		PathPrefix: "/home/docs",
	})
	if err != nil {
		t.Fatalf("Mint 2: %v", err)
	}
	// Advance 25 hours without revalidation -> ErrIdentityStale!
	now = now.Add(25 * time.Hour)
	if _, err := svc.AuthenticateBasic(ctx, "alice", plain2); !errors.Is(err, auth.ErrIdentityStale) {
		t.Errorf("stale identity AuthenticateBasic = %v, want ErrIdentityStale", err)
	}
	// Revalidate identity -> works again.
	if err := st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, now, nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}
	svc.InvalidateUser(u.ID)
	if _, err := svc.AuthenticateBasic(ctx, "alice", plain2); err != nil {
		t.Fatalf("after revalidation AuthenticateBasic: %v", err)
	}
	// Advance past 30-day expiry -> ErrInvalidAppPassword!
	now = now.Add(31 * 24 * time.Hour)
	if _, err := svc.AuthenticateBasic(ctx, "alice", plain2); !errors.Is(err, auth.ErrInvalidAppPassword) {
		t.Errorf("expired token AuthenticateBasic = %v, want ErrInvalidAppPassword", err)
	}
}

func nextBase62Char(c byte) byte {
	if c == '0' {
		return '1'
	}
	return '0'
}

func TestScopedAppPasswordSegmentBoundaryAndFilteredAncestors(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	st := openTestStore(t)
	mk, _, _ := auth.LoadOrCreateMasterKey(dataDir)
	now := time.Now().UTC()

	ctx := t.Context()
	u, _ := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "alice"})
	_ = st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, now, nil)

	// Seed files in /docs and /docs-private.
	homeFS, _ := localStore.OpenUser(u.ID)
	_ = homeFS.Mkdir(ctx, "/docs")
	_ = homeFS.Mkdir(ctx, "/docs-private")
	for _, f := range []struct{ p, c string }{
		{"/docs/public.txt", "ok"},
		{"/docs-private/secret.txt", "nope"},
	} {
		up, _ := homeFS.StageWrite(ctx, f.p)
		_, _ = up.Write([]byte(f.c))
		_, _, _ = up.Commit(ctx)
	}
	_ = homeFS.Close()

	appSvc := auth.NewAppPasswordService(st, mk, "dav-users")
	rwScoped, _, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "DocsRW",
		ExpiryDays: 30,
		PathPrefix: "/docs",
	})
	if err != nil {
		t.Fatalf("Mint rwScoped: %v", err)
	}
	roScoped, _, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "DocsRO",
		ExpiryDays: 30,
		ReadOnly:   true,
		PathPrefix: "/docs",
	})
	if err != nil {
		t.Fatalf("Mint roScoped: %v", err)
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	logger := slog.New(slog.DiscardHandler)
	davH := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, st), logger)
	protected := auth.Middleware(pubURL, appSvc, logger)(davH)

	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}, logger, server.WithDAVHandler(protected))

	doBasic := func(method, target, pass string, body io.Reader, hdrs map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, body)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.SetBasicAuth("ignored", pass)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Segment-boundary: /docs/public.txt allowed; /docs-private/secret.txt forbidden (403)!
	if rec := doBasic(http.MethodGet, "/dav/home/docs/public.txt", rwScoped, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("GET /docs/public.txt = %d, want 200", rec.Code)
	}
	if rec := doBasic(http.MethodGet, "/dav/home/docs-private/secret.txt", rwScoped, nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("GET /docs-private/secret.txt = %d, want 403", rec.Code)
	}

	// Ancestor PROPFIND Depth: 1 on /dav/home/ lists ONLY docs/, NOT docs-private/!
	pf := doBasic("PROPFIND", "/dav/home/", rwScoped, nil, map[string]string{"Depth": "1"})
	if pf.Code != 207 {
		t.Fatalf("ancestor PROPFIND status = %d, want 207", pf.Code)
	}
	if !strings.Contains(pf.Body.String(), "/dav/home/docs/") || strings.Contains(pf.Body.String(), "docs-private") {
		t.Errorf("ancestor PROPFIND did not filter properly: %s", pf.Body.String())
	}

	// Write inside /docs succeeds for RW token, rejected (403) for RO token.
	if rec := doBasic(http.MethodPut, "/dav/home/docs/new.txt", rwScoped, strings.NewReader("ok"), nil); rec.Code != http.StatusCreated {
		t.Errorf("RW PUT /docs/new.txt = %d, want 201", rec.Code)
	}
	if rec := doBasic(http.MethodPut, "/dav/home/docs/ro.txt", roScoped, strings.NewReader("no"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("RO PUT /docs/ro.txt = %d, want 403", rec.Code)
	}
}

func BenchmarkAppPasswordAuthenticateCached(b *testing.B) {
	st := openTestStore(b)
	mk, _, err := auth.LoadOrCreateMasterKey(b.TempDir())
	if err != nil {
		b.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	ctx := b.Context()
	u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "bench"})
	if err != nil {
		b.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, time.Now().UTC(), nil); err != nil {
		b.Fatalf("UpdateUserIdentity: %v", err)
	}
	svc := auth.NewAppPasswordService(st, mk, "dav-users")
	plain, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "bench", ExpiryDays: 30})
	if err != nil {
		b.Fatalf("Mint: %v", err)
	}
	if _, err := svc.AuthenticateBasic(ctx, "bench", plain); err != nil {
		b.Fatalf("warm AuthenticateBasic: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := svc.AuthenticateBasic(ctx, "bench", plain); err != nil {
			b.Fatalf("AuthenticateBasic: %v", err)
		}
	}
}

func TestAuthEpochWatcherAppliesOutOfProcessRevocations(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "davd.db")
	daemonStore, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite daemon: %v", err)
	}
	t.Cleanup(func() { _ = daemonStore.Close() })
	// A second store on the same file stands in for a separate `davd admin` process.
	adminStore, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite admin: %v", err)
	}
	t.Cleanup(func() { _ = adminStore.Close() })

	mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	now := time.Now().UTC()
	u, err := daemonStore.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "sub-epoch"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := daemonStore.UpdateUserIdentity(ctx, u.ID, nil, now, nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}

	svc := auth.NewAppPasswordService(daemonStore, mk, "")
	watcher := auth.NewAuthEpochWatcher(daemonStore, svc, slog.New(slog.DiscardHandler))
	watcher.Poll(ctx)

	plainA, tokA, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "A", ExpiryDays: 30, PathPrefix: "/home/x"})
	if err != nil {
		t.Fatalf("Mint A: %v", err)
	}
	plainB, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "B", ExpiryDays: 30, PathPrefix: "/home/x"})
	if err != nil {
		t.Fatalf("Mint B: %v", err)
	}
	for _, p := range []string{plainA, plainB} {
		if _, err := svc.AuthenticateBasic(ctx, "u", p); err != nil {
			t.Fatalf("initial AuthenticateBasic: %v", err)
		}
	}

	if err := adminStore.RevokeAppToken(ctx, tokA.KeyID, now); err != nil {
		t.Fatalf("admin RevokeAppToken: %v", err)
	}
	watcher.Poll(ctx)
	if _, err := svc.AuthenticateBasic(ctx, "u", plainA); !errors.Is(err, auth.ErrInvalidAppPassword) {
		t.Errorf("revoked token after poll = %v, want ErrInvalidAppPassword", err)
	}
	if _, err := svc.AuthenticateBasic(ctx, "u", plainB); err != nil {
		t.Errorf("unrevoked token after poll = %v, want success", err)
	}

	if err := adminStore.SetUserDisabled(ctx, u.ID, true); err != nil {
		t.Fatalf("admin SetUserDisabled: %v", err)
	}
	watcher.Poll(ctx)
	if _, err := svc.AuthenticateBasic(ctx, "u", plainB); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("disabled user's token after poll = %v, want ErrForbidden", err)
	}
}

func TestCredentialsAreRekeyedAcrossRoutineKeyRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	st := openTestStore(t)
	oldKey, _, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "sub-rekey"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateUserIdentity(ctx, u.ID, nil, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	mint := func(svc *auth.AppPasswordService, name string) (string, *store.AppToken) {
		t.Helper()
		plain, tok, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: name, ExpiryDays: 30, PathPrefix: "/home/docs"})
		if err != nil {
			t.Fatalf("Mint %s: %v", name, err)
		}
		return plain, tok
	}
	storedKeyID := func(keyID string) []byte {
		t.Helper()
		tok, err := st.GetAppToken(ctx, keyID)
		if err != nil {
			t.Fatal(err)
		}
		return auth.SecretHashKeyID(tok.SecretHash)
	}

	oldSvc := auth.NewAppPasswordService(st, oldKey, "")
	tagged, taggedTok := mint(oldSvc, "tagged")
	unused, unusedTok := mint(oldSvc, "unused")
	legacy, legacyTok := mint(oldSvc, "legacy")
	if !bytes.Equal(storedKeyID(taggedTok.KeyID), oldKey.ID()) {
		t.Fatal("new credential digest is not tagged with the active key ID")
	}
	// Downgrade one digest to the pre-key-ID format: a bare 32-byte HMAC-SHA256.
	parsed, err := auth.ParseAppPassword(legacy)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, oldKey.AppPasswordPepper)
	mac.Write([]byte(parsed.KeyID + ":" + parsed.Secret))
	if err := st.UpdateAppTokenSecretHash(ctx, legacyTok.KeyID, legacyTok.SecretHash, mac.Sum(nil)); err != nil {
		t.Fatal(err)
	}

	if _, err := auth.RotateMasterKey(dir, true); err != nil {
		t.Fatal(err)
	}
	ring, _, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc := auth.NewAppPasswordService(st, ring, "")
	for _, c := range []struct{ name, plain, keyID string }{{"tagged", tagged, taggedTok.KeyID}, {"legacy", legacy, legacyTok.KeyID}} {
		if _, err := svc.AuthenticateBasic(ctx, "", c.plain); err != nil {
			t.Fatalf("%s credential after routine rotation: %v", c.name, err)
		}
		if !bytes.Equal(storedKeyID(c.keyID), ring.ID()) {
			t.Fatalf("%s credential was not re-keyed to the active key on use", c.name)
		}
	}
	if !bytes.Equal(storedKeyID(unusedTok.KeyID), oldKey.ID()) {
		t.Fatal("unused credential changed without being presented")
	}

	if _, err := auth.DropPreviousMasterKey(dir); err != nil {
		t.Fatal(err)
	}
	ring, _, err = auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc = auth.NewAppPasswordService(st, ring, "")
	if _, err := svc.AuthenticateBasic(ctx, "", tagged); err != nil {
		t.Fatalf("re-keyed credential after dropping previous key: %v", err)
	}
	if _, err := svc.AuthenticateBasic(ctx, "", unused); !errors.Is(err, auth.ErrInvalidAppPassword) {
		t.Fatalf("credential never re-keyed after dropping previous key = %v, want ErrInvalidAppPassword", err)
	}
}
