package auth_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

func TestDAVCORSPerCredentialOrigins(t *testing.T) {
	t.Parallel()
	const webOrigin = "https://notes.example.com"
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	st := openTestStore(t)
	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	ctx := t.Context()
	u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "alice"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st.UpdateUserIdentity(ctx, u.ID, nil, time.Now().UTC(), nil); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}
	homeFS, err := localStore.OpenUser(u.ID)
	if err != nil {
		t.Fatalf("OpenUser: %v", err)
	}
	if err := homeFS.Mkdir(ctx, "/docs"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	_ = homeFS.Close()

	appSvc := auth.NewAppPasswordService(st, mk, "")
	mint := func(name string, origins ...string) string {
		t.Helper()
		plain, _, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
			UserID: u.ID, Name: name, ExpiryDays: 30, PathPrefix: "/docs", AllowedOrigins: origins,
		})
		if err != nil {
			t.Fatalf("Mint %s: %v", name, err)
		}
		return plain
	}
	webTok := mint("Notes web app", "https://NOTES.example.com:443")
	nativeTok := mint("Laptop")

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	logger := slog.New(slog.DiscardHandler)
	davH := dav.NewHandler(pubURL, dav.NewLockManager(), authz.NewHomeMountResolver(localStore, st), logger)
	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}, logger, server.WithDAVHandler(auth.Middleware(pubURL, appSvc, logger)(davH)))

	do := func(t *testing.T, method, target, pass, origin string, body io.Reader, hdrs map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, body)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Forwarded-Proto", "https")
		if pass != "" {
			req.SetBasicAuth("ignored", pass)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		// Credentialed CORS would let browsers attach cached Basic credentials cross-site.
		if v := rec.Header().Get("Access-Control-Allow-Credentials"); v != "" {
			t.Errorf("%s %s from %q sent Access-Control-Allow-Credentials: %q", method, target, origin, v)
		}
		return rec
	}
	expect := func(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantACAO string) {
		t.Helper()
		if rec.Code != wantStatus {
			t.Errorf("status = %d, want %d (body %q)", rec.Code, wantStatus, rec.Body.String())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != wantACAO {
			t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, wantACAO)
		}
	}
	preflight := map[string]string{"Access-Control-Request-Method": "PROPFIND", "Access-Control-Request-Headers": "authorization, depth"}
	depth1 := map[string]string{"Depth": "1"}

	t.Run("preflight is answered without credentials", func(t *testing.T) {
		t.Parallel()
		// Preflights carry no credential, so any valid origin passes; the actual request is enforced.
		for _, origin := range []string{webOrigin, "https://other.example"} {
			rec := do(t, http.MethodOptions, "/dav/home/docs/", "", origin, nil, preflight)
			expect(t, rec, http.StatusNoContent, origin)
			if m := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(m, "PROPFIND") || !strings.Contains(m, "MOVE") {
				t.Errorf("Access-Control-Allow-Methods = %q", m)
			}
			if h := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(h, "Authorization") || !strings.Contains(h, "Depth") {
				t.Errorf("Access-Control-Allow-Headers = %q", h)
			}
			if v := rec.Header().Values("Vary"); !strings.Contains(strings.Join(v, ","), "Origin") {
				t.Errorf("Vary = %v, want Origin", v)
			}
		}
	})
	t.Run("opaque origin preflight is not granted", func(t *testing.T) {
		t.Parallel()
		expect(t, do(t, http.MethodOptions, "/dav/home/docs/", "", "null", nil, preflight), http.StatusUnauthorized, "")
	})
	t.Run("allowed origin can use the credential", func(t *testing.T) {
		t.Parallel()
		rec := do(t, "PROPFIND", "/dav/home/docs/", webTok, webOrigin, nil, depth1)
		expect(t, rec, http.StatusMultiStatus, webOrigin)
		if eh := rec.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(eh, "ETag") || !strings.Contains(eh, "DAV") {
			t.Errorf("Access-Control-Expose-Headers = %q", eh)
		}
	})
	t.Run("unauthenticated cross-origin request gets a readable 401", func(t *testing.T) {
		t.Parallel()
		rec := do(t, "PROPFIND", "/dav/home/docs/", "", webOrigin, nil, depth1)
		expect(t, rec, http.StatusUnauthorized, webOrigin)
		if eh := rec.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(eh, "WWW-Authenticate") {
			t.Errorf("Access-Control-Expose-Headers = %q, want WWW-Authenticate", eh)
		}
	})
	t.Run("origin not on the credential is rejected before any side effect", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ name, tok, origin, file string }{
			{"other origin", webTok, "https://evil.example", "/dav/home/docs/evil.txt"},
			{"native-only credential", nativeTok, webOrigin, "/dav/home/docs/native.txt"},
			{"opaque origin", webTok, "null", "/dav/home/docs/null.txt"},
		} {
			rec := do(t, http.MethodPut, tc.file, tc.tok, tc.origin, strings.NewReader("x"), nil)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s: PUT status = %d, want 403", tc.name, rec.Code)
			}
			if got := do(t, http.MethodGet, tc.file, nativeTok, "", nil, nil); got.Code != http.StatusNotFound {
				t.Errorf("%s: rejected PUT created the file (GET = %d)", tc.name, got.Code)
			}
		}
	})
	t.Run("native and same-origin requests are unchanged", func(t *testing.T) {
		t.Parallel()
		for _, origin := range []string{"", "https://dav.example.com"} {
			rec := do(t, "PROPFIND", "/dav/home/docs/", nativeTok, origin, nil, depth1)
			expect(t, rec, http.StatusMultiStatus, "")
			if v := rec.Header().Values("Vary"); strings.Contains(strings.Join(v, ","), "Origin") {
				t.Errorf("Origin %q: Vary = %v, want no Origin", origin, v)
			}
		}
	})
}
