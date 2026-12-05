package auth_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.uber.org/goleak"

	"github.com/abraham/davd/internal/auth"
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
	tokenResp     map[string]any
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

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		resp := m.tokenResp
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

func genRSAKey(tb testing.TB, kid string) (*rsa.PrivateKey, jose.JSONWebKey) {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}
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

func openTestStore(tb testing.TB) *store.SQLiteStore {
	tb.Helper()
	st, err := store.OpenSQLite(tb.Context(), filepath.Join(tb.TempDir(), "davd.db"))
	if err != nil {
		tb.Fatalf("OpenSQLite: %v", err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	return st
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
	ks := oidcSvc.KeySet()
	claims := map[string]any{"iss": idp.srv.URL, "sub": "alice", "aud": "davd"}

	if _, err := ks.VerifySignature(t.Context(), signJWT(t, jose.RS256, k1Priv, "kid-1", "JWT", claims)); err != nil {
		t.Fatalf("kid-1 VerifySignature: %v", err)
	}
	if got := idp.jwksFetches.Load(); got != 1 {
		t.Fatalf("JWKS fetches after cached kid-1 = %d, want 1", got)
	}

	// Flood 20 forged-kid tokens inside the 1-minute cooldown: ZERO upstream fetches allowed.
	for range 20 {
		forged := signJWT(t, jose.RS256, forgedPriv, "forged-kid", "JWT", claims)
		if _, err := ks.VerifySignature(t.Context(), forged); err == nil {
			t.Fatal("forged-kid VerifySignature succeeded, want error")
		}
	}
	if got := idp.jwksFetches.Load(); got != 1 {
		t.Fatalf("forged-kid flood amplified into %d JWKS fetches, want 1", got)
	}
	if got := ks.RateLimitedRefetches(); got != 20 {
		t.Errorf("RateLimitedRefetches = %d, want 20", got)
	}

	// Rotate IdP key to kid-2 and advance past the cooldown: a single refetch succeeds.
	idp.setKeys(k2Pub)
	mu.Lock()
	curTime = curTime.Add(61 * time.Second)
	mu.Unlock()
	if _, err := ks.VerifySignature(t.Context(), signJWT(t, jose.RS256, k2Priv, "kid-2", "JWT", claims)); err != nil {
		t.Fatalf("rotated kid-2 VerifySignature: %v", err)
	}
	if got := idp.jwksFetches.Load(); got != 2 {
		t.Fatalf("JWKS fetches after rotation = %d, want 2", got)
	}

	// Symmetric algorithms are never accepted, even with a matching kid.
	hs := signJWT(t, jose.HS256, []byte("0123456789abcdef0123456789abcdef"), "kid-2", "JWT", claims)
	if _, err := ks.VerifySignature(t.Context(), hs); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("HS256 VerifySignature = %v, want ErrInvalidToken", err)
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
