package auth_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.uber.org/goleak"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestMain(m *testing.M) {
	// hashicorp/golang-lru/v2/expirable.NewLRU spawns a process-lifetime eviction
	// ticker with no Close method; ignore only that stack so all other leaks fail tests.
	goleak.VerifyTestMain(m,
		goleak.IgnoreTopFunction("github.com/hashicorp/golang-lru/v2/expirable.NewLRU[...].func1"),
	)
}

type mockOIDCProvider struct {
	srv *httptest.Server

	mu            sync.RWMutex
	keys          []jose.JSONWebKey
	userInfoResp  map[string]any
	jwksFetches   atomic.Int64
	userInfoCalls atomic.Int64
	badJWKSURL    string
}

func newMockOIDCProvider(tb testing.TB) *mockOIDCProvider {
	tb.Helper()
	m := &mockOIDCProvider{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		jwksURI := m.srv.URL + "/jwks"
		if m.badJWKSURL != "" {
			jwksURI = m.badJWKSURL
		}
		m.mu.RUnlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.srv.URL,
			"authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint":         m.srv.URL + "/token",
			"jwks_uri":               jwksURI,
			"userinfo_endpoint":      m.srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		m.jwksFetches.Add(1)
		m.mu.RLock()
		jwks := jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey(nil), m.keys...)}
		m.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		m.userInfoCalls.Add(1)
		m.mu.RLock()
		resp := m.userInfoResp
		m.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	m.srv = httptest.NewTLSServer(mux)
	tb.Cleanup(m.srv.Close)
	return m
}

func (m *mockOIDCProvider) setKeys(keys ...jose.JSONWebKey) {
	m.mu.Lock()
	m.keys = keys
	m.mu.Unlock()
}

func (m *mockOIDCProvider) setUserInfo(resp map[string]any) {
	m.mu.Lock()
	m.userInfoResp = resp
	m.mu.Unlock()
}

func genRSAKey(tb testing.TB, kid string) (*rsa.PrivateKey, jose.JSONWebKey) {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}
	return priv, pub
}

func genECKey(t *testing.T, curve elliptic.Curve, alg jose.SignatureAlgorithm, kid string) (*ecdsa.PrivateKey, jose.JSONWebKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	pub := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: string(alg), Use: "sig"}
	return priv, pub
}

func genEd25519Key(t *testing.T, kid string) (ed25519.PrivateKey, jose.JSONWebKey) {
	t.Helper()
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	pub := jose.JSONWebKey{Key: pubKey, KeyID: kid, Algorithm: string(jose.EdDSA), Use: "sig"}
	return priv, pub
}

func signJWT(tb testing.TB, alg jose.SignatureAlgorithm, key any, kid, typ string, claims map[string]any) string {
	tb.Helper()
	opts := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		tb.Fatalf("jose.NewSigner(%s): %v", alg, err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		tb.Fatalf("marshal claims: %v", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		tb.Fatalf("sign: %v", err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		tb.Fatalf("compact: %v", err)
	}
	return compact
}

func makeUnsignedAlgNoneJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return hdr + "." + payload + "."
}

func openTestStore(tb testing.TB) *store.SQLiteStore {
	tb.Helper()
	st, err := store.OpenSQLite(tb.Context(), filepath.Join(tb.TempDir(), "davd.db"))
	if err != nil {
		tb.Fatalf("OpenSQLite: %v", err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	return st
}

func TestJWTValidationMatrix(t *testing.T) {
	t.Parallel()
	idp := newMockOIDCProvider(t)
	rsaPriv, rsaPub := genRSAKey(t, "rsa-1")
	ec256Priv, ec256Pub := genECKey(t, elliptic.P256(), jose.ES256, "ec-256")
	ec384Priv, ec384Pub := genECKey(t, elliptic.P384(), jose.ES384, "ec-384")
	edPriv, edPub := genEd25519Key(t, "ed-1")
	otherRSAPriv, _ := genRSAKey(t, "rsa-1") // same kid, wrong private key

	idp.setKeys(rsaPub, ec256Pub, ec384Pub, edPub)

	now := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), slog.New(slog.DiscardHandler), auth.WithClock(clock))
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("OIDCService.Init: %v", err)
	}

	st := openTestStore(t)
	ba := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         st,
		Issuer:        idp.srv.URL,
		ClientID:      "davd",
		RequiredGroup: "dav-users",
		HTTPClient:    idp.srv.Client(),
	}, auth.WithBearerClock(clock))

	baseClaims := func() map[string]any {
		return map[string]any{
			"iss":                idp.srv.URL,
			"sub":                "user-alice",
			"aud":                "davd",
			"exp":                now.Add(5 * time.Minute).Unix(),
			"iat":                now.Unix(),
			"nbf":                now.Unix(),
			"name":               "Alice",
			"preferred_username": "alice",
			"email":              "alice@example.com",
			"groups":             []string{"dav-users", "engineering"},
		}
	}

	// Valid cases across all allowed algorithms, typ headers, audience forms, and skew.
	validCases := []struct {
		name  string
		token string
	}{
		{"RS256 no typ", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "", baseClaims())},
		{"RS256 typ JWT", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "JWT", baseClaims())},
		{"RS256 typ at+jwt", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", baseClaims())},
		{"RS256 typ application/at+jwt", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "application/at+jwt", baseClaims())},
		{"ES256", signJWT(t, jose.ES256, ec256Priv, "ec-256", "at+jwt", baseClaims())},
		{"ES384", signJWT(t, jose.ES384, ec384Priv, "ec-384", "at+jwt", baseClaims())},
		{"EdDSA", signJWT(t, jose.EdDSA, edPriv, "ed-1", "at+jwt", baseClaims())},
		{"array aud containing client_id", func() string {
			c := baseClaims()
			c["aud"] = []string{"other-app", "davd"}
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}()},
		{"exp within 30s clock skew", func() string {
			c := baseClaims()
			c["exp"] = now.Add(-15 * time.Second).Unix()
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "", c)
		}()},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			p, err := ba.Authenticate(t.Context(), tc.token)
			if err != nil {
				t.Fatalf("Authenticate failed: %v", err)
			}
			if p.UserID != store.CanonicalUserID(idp.srv.URL, "user-alice") {
				t.Errorf("UserID = %q", p.UserID)
			}
			if p.AuthMethod != "oidc_bearer" {
				t.Errorf("AuthMethod = %q, want oidc_bearer", p.AuthMethod)
			}
			if !slices.Contains(p.Groups, "engineering") {
				t.Errorf("Groups = %v", p.Groups)
			}
		})
	}
	if idp.userInfoCalls.Load() != 0 {
		t.Errorf("expected 0 userinfo calls when groups claim present, got %d", idp.userInfoCalls.Load())
	}

	// Rejection cases (invalid tokens -> ErrInvalidToken; missing required_group -> ErrForbidden).
	invalidCases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"alg none rejected", makeUnsignedAlgNoneJWT(t, baseClaims()), auth.ErrInvalidToken},
		{"HS256 symmetric rejected", signJWT(t, jose.HS256, []byte("super-secret-hmac-key-32-bytes!!"), "rsa-1", "JWT", baseClaims()), auth.ErrInvalidToken},
		{"disallowed typ id+jwt", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "id+jwt", baseClaims()), auth.ErrInvalidToken},
		{"disallowed typ logout+jwt", signJWT(t, jose.RS256, rsaPriv, "rsa-1", "logout+jwt", baseClaims()), auth.ErrInvalidToken},
		{"portal ID token with nonce rejected", func() string {
			c := baseClaims()
			c["nonce"] = "portal-login-nonce-123"
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "JWT", c)
		}(), auth.ErrInvalidToken},
		{"wrong signature key", signJWT(t, jose.RS256, otherRSAPriv, "rsa-1", "at+jwt", baseClaims()), auth.ErrInvalidToken},
		{"wrong issuer", func() string {
			c := baseClaims()
			c["iss"] = "https://evil.example.com/"
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"wrong audience", func() string {
			c := baseClaims()
			c["aud"] = "some-other-client"
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"missing sub", func() string {
			c := baseClaims()
			delete(c, "sub")
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"missing exp", func() string {
			c := baseClaims()
			delete(c, "exp")
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"expired past 30s skew", func() string {
			c := baseClaims()
			c["exp"] = now.Add(-31 * time.Second).Unix()
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"nbf in future past 30s skew", func() string {
			c := baseClaims()
			c["nbf"] = now.Add(31 * time.Second).Unix()
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"iat in future past 30s skew", func() string {
			c := baseClaims()
			c["iat"] = now.Add(31 * time.Second).Unix()
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrInvalidToken},
		{"missing required_group returns ErrForbidden", func() string {
			c := baseClaims()
			c["groups"] = []string{"other-group"}
			return signJWT(t, jose.RS256, rsaPriv, "rsa-1", "at+jwt", c)
		}(), auth.ErrForbidden},
	}

	for _, tc := range invalidCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			_, err := ba.Authenticate(t.Context(), tc.token)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Authenticate error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestJWKSForgedKidRateLimitedAndKeyRotation(t *testing.T) {
	t.Parallel()
	idp := newMockOIDCProvider(t)
	k1Priv, k1Pub := genRSAKey(t, "kid-1")
	k2Priv, k2Pub := genRSAKey(t, "kid-2")
	forgedPriv, _ := genRSAKey(t, "forged-kid")
	idp.setKeys(k1Pub)

	var mu sync.Mutex
	curTime := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), slog.New(slog.DiscardHandler), auth.WithClock(clock))
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if got := idp.jwksFetches.Load(); got != 1 {
		t.Fatalf("initial JWKS fetches = %d, want 1", got)
	}

	st := openTestStore(t)
	ba := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:       oidcSvc,
		Store:      st,
		Issuer:     idp.srv.URL,
		ClientID:   "davd",
		HTTPClient: idp.srv.Client(),
	}, auth.WithBearerClock(clock))

	claims := func() map[string]any {
		return map[string]any{
			"iss":    idp.srv.URL,
			"sub":    "alice",
			"aud":    "davd",
			"exp":    clock().Add(10 * time.Minute).Unix(),
			"groups": []string{"users"},
		}
	}

	// Verify kid-1 works with zero extra fetches.
	tok1 := signJWT(t, jose.RS256, k1Priv, "kid-1", "at+jwt", claims())
	if _, err := ba.Authenticate(t.Context(), tok1); err != nil {
		t.Fatalf("kid-1 Authenticate: %v", err)
	}
	if got := idp.jwksFetches.Load(); got != 1 {
		t.Fatalf("JWKS fetches after cached kid-1 = %d, want 1", got)
	}

	// Flood 20 forged-kid tokens inside the 1-minute cooldown: ZERO upstream fetches allowed!
	for range 20 {
		forged := signJWT(t, jose.RS256, forgedPriv, "forged-kid", "at+jwt", claims())
		if _, err := ba.Authenticate(t.Context(), forged); !errors.Is(err, auth.ErrInvalidToken) {
			t.Fatalf("forged-kid Authenticate = %v, want ErrInvalidToken", err)
		}
	}
	if got := idp.jwksFetches.Load(); got != 1 {
		t.Fatalf("forged-kid flood amplified into %d JWKS fetches, want 1", got)
	}
	if got := oidcSvc.KeySet().RateLimitedRefetches(); got != 20 {
		t.Errorf("RateLimitedRefetches = %d, want 20", got)
	}

	// Rotate IdP key to kid-2 and advance clock past 1-minute cooldown -> single refetch succeeds!
	idp.setKeys(k2Pub)
	mu.Lock()
	curTime = curTime.Add(61 * time.Second)
	mu.Unlock()

	tok2 := signJWT(t, jose.RS256, k2Priv, "kid-2", "at+jwt", claims())
	if _, err := ba.Authenticate(t.Context(), tok2); err != nil {
		t.Fatalf("rotated kid-2 Authenticate failed: %v", err)
	}
	if got := idp.jwksFetches.Load(); got != 2 {
		t.Fatalf("JWKS fetches after rotation = %d, want 2", got)
	}
}

func TestUserInfoFallbackCachedAndDisabledUserRejected(t *testing.T) {
	t.Parallel()
	idp := newMockOIDCProvider(t)
	priv, pub := genRSAKey(t, "k1")
	idp.setKeys(pub)
	idp.setUserInfo(map[string]any{
		"sub":    "bob",
		"name":   "Bob",
		"email":  "bob@example.com",
		"groups": []string{"dav-users", "design"},
	})

	now := time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), slog.New(slog.DiscardHandler), auth.WithClock(clock))
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	st := openTestStore(t)
	ba := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         st,
		Issuer:        idp.srv.URL,
		ClientID:      "davd",
		RequiredGroup: "dav-users",
		HTTPClient:    idp.srv.Client(),
	}, auth.WithBearerClock(clock))

	// Token WITHOUT "groups" claim triggers one userinfo fetch, then caches for subsequent requests.
	tok := signJWT(t, jose.RS256, priv, "k1", "at+jwt", map[string]any{
		"iss": idp.srv.URL,
		"sub": "bob",
		"aud": "davd",
		"exp": now.Add(5 * time.Minute).Unix(),
	})

	p1, err := ba.Authenticate(t.Context(), tok)
	if err != nil {
		t.Fatalf("first Authenticate: %v", err)
	}
	if !slices.Contains(p1.Groups, "design") || p1.Email != "bob@example.com" {
		t.Errorf("userinfo fields not merged: %+v", p1)
	}
	if _, err := ba.Authenticate(t.Context(), tok); err != nil {
		t.Fatalf("second Authenticate: %v", err)
	}
	if got := idp.userInfoCalls.Load(); got != 1 {
		t.Errorf("userinfo calls = %d, want 1 (cached per token until exp)", got)
	}

	// Disabling user in SQLite + cache invalidation rejects the still-unexpired JWT immediately.
	if err := st.SetUserDisabled(t.Context(), p1.UserID, true); err != nil {
		t.Fatalf("SetUserDisabled: %v", err)
	}
	ba.InvalidateUserStatus(p1.UserID)

	if _, err := ba.Authenticate(t.Context(), tok); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("disabled user Authenticate = %v, want ErrForbidden", err)
	}

	// Re-enabling without explicit invalidation (as `davd admin users enable` does from another
	// process) takes effect once the auth epoch watcher observes the change.
	if err := st.SetUserDisabled(t.Context(), p1.UserID, false); err != nil {
		t.Fatalf("SetUserDisabled(false): %v", err)
	}
	auth.NewAuthEpochWatcher(st, nil, ba, slog.New(slog.DiscardHandler)).Poll(t.Context())
	if _, err := ba.Authenticate(t.Context(), tok); err != nil {
		t.Errorf("re-enabled user Authenticate after epoch poll = %v, want success", err)
	}
}

func TestOIDCReadinessAndHTTPSDiscoveryEnforcement(t *testing.T) {
	t.Parallel()
	// Non-HTTPS jwks_uri must be rejected.
	badIDP := newMockOIDCProvider(t)
	badIDP.badJWKSURL = "http://insecure.example.com/jwks"
	badSvc := auth.NewOIDCService(badIDP.srv.URL, badIDP.srv.Client(), slog.New(slog.DiscardHandler))
	if err := badSvc.Init(t.Context()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https error for http jwks_uri, got %v", err)
	}
	if err := badSvc.ReadyCheck(t.Context()); !errors.Is(err, auth.ErrOIDCNotReady) {
		t.Errorf("ReadyCheck before Init = %v, want ErrOIDCNotReady", err)
	}

	// Once Init succeeds, ReadyCheck stays healthy even if the IdP goes down (§7).
	idp := newMockOIDCProvider(t)
	_, pub := genRSAKey(t, "k1")
	idp.setKeys(pub)
	svc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err := svc.Init(t.Context()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := svc.ReadyCheck(t.Context()); err != nil {
		t.Fatalf("ReadyCheck after Init: %v", err)
	}
	idp.srv.Close() // Simulate IdP outage.
	if err := svc.ReadyCheck(t.Context()); err != nil {
		t.Errorf("ReadyCheck failed during IdP outage after startup succeeded: %v", err)
	}
}

func TestMiddlewareChallengesRFC9728MetadataAndEndToEndBearerDAV(t *testing.T) {
	t.Parallel()
	idp := newMockOIDCProvider(t)
	priv, pub := genRSAKey(t, "k1")
	idp.setKeys(pub)

	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	db := openTestStore(t)
	logger := slog.New(slog.DiscardHandler)

	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), logger)
	if err := oidcSvc.Init(t.Context()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	ba := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         db,
		Issuer:        idp.srv.URL,
		ClientID:      "davd",
		RequiredGroup: "dav-users",
		HTTPClient:    idp.srv.Client(),
	})

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse(idp.srv.URL)
	cfg := &config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}

	davHandler := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, db), logger)
	protectedDAV := auth.Middleware(pubURL, ba, nil, logger)(davHandler)

	srv := server.New(cfg, logger,
		server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(pubURL, issURL)),
		server.WithDAVHandler(protectedDAV),
	)

	// 1. RFC 9728 protected resource metadata endpoint.
	metaReq := httptest.NewRequest(http.MethodGet, auth.ProtectedResourceMetadataPath, nil)
	metaRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metaRec, metaReq)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", metaRec.Code)
	}
	var meta auth.ProtectedResourceMetadata
	if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if meta.Resource != "https://dav.example.com" || !slices.Equal(meta.AuthorizationServers, []string{idp.srv.URL}) || !slices.Equal(meta.BearerMethodsSupported, []string{"header"}) {
		t.Errorf("unexpected RFC 9728 metadata: %+v", meta)
	}

	// 2. Credential-less probe returns 401 with Basic BEFORE Bearer.
	probeReq := httptest.NewRequest("PROPFIND", "/dav/home/", nil)
	probeReq.RemoteAddr = "127.0.0.1:12345"
	probeReq.Header.Set("X-Forwarded-Proto", "https")
	probeReq.Header.Set("Depth", "0")
	probeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusUnauthorized {
		t.Fatalf("probe status = %d, want 401", probeRec.Code)
	}
	challenges := probeRec.Header().Values("WWW-Authenticate")
	if len(challenges) != 2 || !strings.HasPrefix(challenges[0], "Basic ") || !strings.HasPrefix(challenges[1], "Bearer resource_metadata=\"https://dav.example.com/.well-known/oauth-protected-resource\"") {
		t.Fatalf("WWW-Authenticate = %#v, want [Basic..., Bearer resource_metadata=...]", challenges)
	}

	// 3. Invalid Bearer token returns 401 with Basic first and Bearer error="invalid_token" second.
	badReq := httptest.NewRequest(http.MethodGet, "/dav/home/a.txt", nil)
	badReq.RemoteAddr = "127.0.0.1:12345"
	badReq.Header.Set("X-Forwarded-Proto", "https")
	badReq.Header.Set("Authorization", "Bearer not-a-valid-jwt")
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bearer status = %d, want 401", badRec.Code)
	}
	badChallenges := badRec.Header().Values("WWW-Authenticate")
	if len(badChallenges) != 2 || !strings.HasPrefix(badChallenges[0], "Basic ") || !strings.Contains(badChallenges[1], `error="invalid_token"`) {
		t.Fatalf("invalid bearer WWW-Authenticate = %#v", badChallenges)
	}

	// 4. End-to-end Bearer PUT + GET + PROPFIND through full server stack.
	validTok := signJWT(t, jose.RS256, priv, "k1", "at+jwt", map[string]any{
		"iss":    idp.srv.URL,
		"sub":    "authentik-user-42",
		"aud":    "davd",
		"exp":    time.Now().Add(5 * time.Minute).Unix(),
		"iat":    time.Now().Unix(),
		"email":  "alice@example.com",
		"groups": []string{"dav-users"},
	})

	putReq := httptest.NewRequest(http.MethodPut, "/dav/home/notes.txt", strings.NewReader("bearer-ok"))
	putReq.RemoteAddr = "127.0.0.1:12345"
	putReq.Header.Set("X-Forwarded-Proto", "https")
	putReq.Header.Set("Authorization", "Bearer "+validTok)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("Bearer PUT status = %d, want 201: %s", putRec.Code, putRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, "/dav/home/notes.txt", nil)
	getReq.RemoteAddr = "127.0.0.1:12345"
	getReq.Header.Set("X-Forwarded-Proto", "https")
	getReq.Header.Set("Authorization", "Bearer "+validTok)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || getRec.Body.String() != "bearer-ok" {
		t.Fatalf("Bearer GET = (%d, %q), want (200, bearer-ok)", getRec.Code, getRec.Body.String())
	}
}

func BenchmarkBearerAuthenticateCached(b *testing.B) {
	idp := newMockOIDCProvider(b)
	priv, pub := genRSAKey(b, "k1")
	idp.setKeys(pub)

	oidcSvc := auth.NewOIDCService(idp.srv.URL, idp.srv.Client(), slog.New(slog.DiscardHandler))
	if err := oidcSvc.Init(b.Context()); err != nil {
		b.Fatalf("Init: %v", err)
	}
	st := openTestStore(b)
	ba := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         st,
		Issuer:        idp.srv.URL,
		ClientID:      "davd",
		RequiredGroup: "dav-users",
		HTTPClient:    idp.srv.Client(),
	})

	tok := signJWT(b, jose.RS256, priv, "k1", "at+jwt", map[string]any{
		"iss":    idp.srv.URL,
		"sub":    "bench-user",
		"aud":    "davd",
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
		"groups": []string{"dav-users"},
	})
	// Warm the user-status cache.
	if _, err := ba.Authenticate(b.Context(), tok); err != nil {
		b.Fatalf("warm Authenticate: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := ba.Authenticate(b.Context(), tok); err != nil {
			b.Fatalf("Authenticate: %v", err)
		}
	}
}
