package auth_test

import (
	"bytes"
	"context"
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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

func TestMasterKeyLifecycleDerivationAndRotation(t *testing.T) {
	dir := t.TempDir()

	mk1, generated1, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateMasterKey: %v", err)
	}
	if !generated1 {
		t.Fatalf("expected generated=true on first start")
	}

	fi, err := os.Stat(filepath.Join(dir, auth.MasterKeyFilename))
	if err != nil {
		t.Fatalf("stat davd.key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("davd.key mode = %o, want 0600", fi.Mode().Perm())
	}

	// Reload reuses exact same key material.
	mk2, generated2, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateMasterKey: %v", err)
	}
	if generated2 {
		t.Fatalf("expected generated=false on restart")
	}
	if !bytes.Equal(mk1.AppPasswordPepper, mk2.AppPasswordPepper) || !bytes.Equal(mk1.CookieHashKey, mk2.CookieHashKey) {
		t.Fatalf("derived subkeys changed across restart")
	}
	// All 4 subkeys must be distinct.
	if bytes.Equal(mk1.CookieHashKey, mk1.CookieBlockKey) || bytes.Equal(mk1.AppPasswordPepper, mk1.RefreshTokenKey) {
		t.Fatalf("derived subkeys must be distinct")
	}

	// Refresh token AES-256-GCM round-trip.
	ct, err := mk1.EncryptRefreshToken("rt-secret-value")
	if err != nil {
		t.Fatalf("EncryptRefreshToken: %v", err)
	}
	pt, err := mk2.DecryptRefreshToken(ct)
	if err != nil || pt != "rt-secret-value" {
		t.Fatalf("DecryptRefreshToken = (%q, %v), want rt-secret-value", pt, err)
	}

	// Rotate invalidates old encrypted refresh tokens and changes pepper.
	mk3, err := auth.RotateMasterKey(dir)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if bytes.Equal(mk1.AppPasswordPepper, mk3.AppPasswordPepper) {
		t.Fatalf("RotateMasterKey did not change pepper")
	}
	if _, err := mk3.DecryptRefreshToken(ct); err == nil {
		t.Fatalf("expected rotated key to reject old refresh token ciphertext")
	}

	// LogValue must redact key material.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("key", "mk", mk3)
	if !strings.Contains(logBuf.String(), "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log output: %s", logBuf.String())
	}
}

type countingTokenStore struct {
	store.Store
	getTokenCalls atomic.Int64
}

func (c *countingTokenStore) GetAppToken(ctx context.Context, keyID string) (*store.AppToken, error) {
	c.getTokenCalls.Add(1)
	return c.Store.GetAppToken(ctx, keyID)
}

func TestAppPasswordFormatChecksumZeroDBHitAndScoping(t *testing.T) {
	st := openTestStore(t)
	counting := &countingTokenStore{Store: st}
	mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}

	now := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	ctx := context.Background()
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
	if _, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "bad", ExpiryDays: 14}); err == nil {
		t.Errorf("expected error for non-menu expiry 14 days")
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
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	st := openTestStore(t)
	mk, _, _ := auth.LoadOrCreateMasterKey(dataDir)
	now := time.Now().UTC()

	ctx := context.Background()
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
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	davH := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, st), logger)
	protected := auth.Middleware(pubURL, nil, appSvc, logger)(davH)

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

func TestAuthFailureRateLimitingDoesNotCountProbesOrLockOtherTokens(t *testing.T) {
	st := openTestStore(t)
	mk, _, _ := auth.LoadOrCreateMasterKey(t.TempDir())
	now := time.Now().UTC()
	ctx := context.Background()

	u, _ := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "alice"})
	_ = st.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, now, nil)

	appSvc := auth.NewAppPasswordService(st, mk, "dav-users")
	tokA, parsedA, _ := appSvc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "A", ExpiryDays: 30})
	tokB, _, _ := appSvc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "B", ExpiryDays: 30})
	// Construct a valid-checksum token for key_id A with WRONG secret!
	wrongSecretA := forgeWrongSecretSameKeyID(t, parsedA.KeyID)
	_ = tokA

	limiter := auth.NewAuthFailureLimiterWithLimits(5, 3, time.Minute, func() time.Time { return now })
	pubURL, _ := url.Parse("https://dav.example.com")
	mw := auth.Middleware(pubURL, nil, appSvc, slog.New(slog.NewJSONHandler(io.Discard, nil)), auth.WithAuthFailureLimiter(limiter))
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
	// Mint a second temporary secret? Even simpler: build a valid checksum over 43 'A's with keyID.
	secret := strings.Repeat("A", 43)
	// Reuse ParseAppPassword check indirectly via crc32.
	// Inline checksum calculation matching apppassword.go:
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	sum := uint64(crc32IEEE("davd_" + keyID + "_" + secret))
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

func crc32IEEE(s string) uint32 {
	// Standard IEEE polynomial 0xedb88320
	var crc uint32 = 0xffffffff
	for i := 0; i < len(s); i++ {
		crc ^= uint32(s[i])
		for range 8 {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xedb88320
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func TestIdentityRevalidationAndPortalOIDCPKCEEndToEnd(t *testing.T) {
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
				"iss":    idpSrv.URL,
				"sub":    "authentik-alice",
				"aud":    "davd",
				"exp":    time.Now().Add(10 * time.Minute).Unix(),
				"iat":    time.Now().Unix(),
				"nonce":  storedNonce,
				"name":   "Alice",
				"email":  "alice@example.com",
				"groups": currentGroups,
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
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	var clockMu sync.Mutex
	curTime := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	oidcSvc := auth.NewOIDCService(idpSrv.URL, idpSrv.Client(), logger, auth.WithClock(clock))
	if err := oidcSvc.Init(context.Background()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse(idpSrv.URL)

	bearerAuth := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         st,
		Issuer:        idpSrv.URL,
		ClientID:      "davd",
		RequiredGroup: "dav-users",
		HTTPClient:    idpSrv.Client(),
	}, auth.WithBearerClock(clock))
	appSvc := auth.NewAppPasswordService(st, mk, "dav-users", auth.WithAppPasswordClock(clock))
	revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
		OIDC:          oidcSvc,
		Store:         st,
		MasterKey:     mk,
		AppPasswords:  appSvc,
		Bearer:        bearerAuth,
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
	protectedDAV := auth.Middleware(pubURL, bearerAuth, appSvc, logger)(davH)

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
	if !strings.Contains(q.Get("scope"), "offline_access") {
		t.Fatalf("missing offline_access scope: %q", q.Get("scope"))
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

	// 4. Same-origin POST mints an app password.
	mintRec := doPortal(http.MethodPost, "/_/account/tokens", strings.NewReader("name=Finder&expiry_days=90"), map[string]string{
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
	putReq := httptest.NewRequest(http.MethodPut, "/dav/home/from-finder.txt", strings.NewReader("synced!"))
	putReq.RemoteAddr = "127.0.0.1:12345"
	putReq.Header.Set("X-Forwarded-Proto", "https")
	putReq.SetBasicAuth("alice@example.com", mintedPlaintext)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("WebDAV PUT with minted app password = %d, want 201", putRec.Code)
	}

	// 7. Step-up enforcement: after 11 minutes, minting redirects to /_/login?stepup=1.
	clockMu.Lock()
	curTime = curTime.Add(11 * time.Minute)
	clockMu.Unlock()
	stepUpRec := doPortal(http.MethodPost, "/_/account/tokens", strings.NewReader("name=Second&expiry_days=30"), map[string]string{
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
	})
	if stepUpRec.Code != http.StatusSeeOther || !strings.Contains(stepUpRec.Header().Get("Location"), "stepup=1") {
		t.Fatalf("expected step-up redirect after 11m, got (%d, %q)", stepUpRec.Code, stepUpRec.Header().Get("Location"))
	}

	// 8. Hourly identity revalidation updates groups snapshot and rotated refresh token.
	mu.Lock()
	currentGroups = []string{"dav-users", "design"}
	mu.Unlock()
	if err := revalidator.RevalidateAll(context.Background()); err != nil {
		t.Fatalf("RevalidateAll success case: %v", err)
	}
	aliceID := store.CanonicalUserID(idpSrv.URL, "authentik-alice")
	uAfter, _ := st.GetUser(context.Background(), aliceID)
	if !slices.Equal(uAfter.GroupsSnapshot, []string{"dav-users", "design"}) {
		t.Errorf("revalidated groups = %v, want [dav-users design]", uAfter.GroupsSnapshot)
	}

	// 9. When IdP returns invalid_grant (user disabled/offboarded in authentik),
	//    RevalidateAll immediately disables user and rejects app password!
	mu.Lock()
	refreshInvalidGrant = true
	mu.Unlock()
	if err := revalidator.RevalidateAll(context.Background()); err != nil {
		t.Fatalf("RevalidateAll invalid_grant should disable cleanly, got err: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/dav/home/from-finder.txt", nil)
	getReq.RemoteAddr = "127.0.0.1:12345"
	getReq.Header.Set("X-Forwarded-Proto", "https")
	getReq.SetBasicAuth("alice@example.com", mintedPlaintext)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusForbidden {
		t.Fatalf("after invalid_grant offboarding, WebDAV GET = %d, want 403", getRec.Code)
	}
}

func BenchmarkAppPasswordAuthenticateCached(b *testing.B) {
	st := openTestStore(b)
	mk, _, err := auth.LoadOrCreateMasterKey(b.TempDir())
	if err != nil {
		b.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	ctx := context.Background()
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
	b.ResetTimer()
	for range b.N {
		if _, err := svc.AuthenticateBasic(ctx, "bench", plain); err != nil {
			b.Fatalf("AuthenticateBasic: %v", err)
		}
	}
}
