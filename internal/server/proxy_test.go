package server_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/abraham/davd/internal/server"
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func TestTrustedProxyMiddleware(t *testing.T) {
	t.Parallel()
	defaultTrusted := mustPrefixes("127.0.0.1/32", "::1/128", "10.0.0.0/24")

	tests := []struct {
		name        string
		trusted     []netip.Prefix
		remoteAddr  string
		unixCtx     bool
		xff         []string
		xfp         []string
		wantTrusted bool
		wantHTTPS   bool
		wantIP      string // empty string means invalid/zero netip.Addr
	}{
		{
			name:        "untrusted peer spoofing XFF and XFP ignored",
			trusted:     defaultTrusted,
			remoteAddr:  "198.51.100.9:54321",
			xff:         []string{"1.2.3.4"},
			xfp:         []string{"https"},
			wantTrusted: false,
			wantHTTPS:   false,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "trusted loopback single hop",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"203.0.113.5"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "203.0.113.5",
		},
		{
			name:        "trusted IPv6 loopback",
			trusted:     defaultTrusted,
			remoteAddr:  "[::1]:43210",
			xff:         []string{"2001:db8::42"},
			xfp:         []string{"HTTPS"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "2001:db8::42",
		},
		{
			name:        "trusted IPv4-mapped IPv6 peer matches IPv4 CIDR",
			trusted:     defaultTrusted,
			remoteAddr:  "[::ffff:127.0.0.1]:43210",
			xff:         []string{"203.0.113.9"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "203.0.113.9",
		},
		{
			name:        "right-to-left XFF defeats client-spoofed leftmost IP",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"1.2.3.4, 198.51.100.9"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "right-to-left XFF skips multiple trusted proxy hops",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"1.2.3.4, 198.51.100.9, 10.0.0.5"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "multiple XFF header lines parsed right-to-left",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"1.2.3.4, 198.51.100.9", "10.0.0.5"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "malformed left XFF ignored when rightmost untrusted IP is valid",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"not-an-ip, 198.51.100.9"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "malformed rightmost XFF fails closed to immediate peer",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"198.51.100.9, not-an-ip"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "127.0.0.1",
		},
		{
			name:        "all XFF entries trusted returns leftmost trusted entry",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"10.0.0.5, 10.0.0.6"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "10.0.0.5",
		},
		{
			name:        "trusted peer without XFF falls back to peer IP",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "127.0.0.1",
		},
		{
			name:        "spoofed XFP with proxy appending http fails closed",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"198.51.100.9"},
			xfp:         []string{"https, http"},
			wantTrusted: true,
			wantHTTPS:   false,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "XFF ip:port entry from load balancer",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"203.0.113.5:51234, 10.0.0.7:443"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "203.0.113.5",
		},
		{
			name:        "XFF bracketed IPv6 with port",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"[2001:db8::9]:8443"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "2001:db8::9",
		},
		{
			name:        "XFF unknown token stops at leftmost trusted hop walked",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"203.0.113.5, unknown, 10.0.0.9, 10.0.0.8"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "10.0.0.9",
		},
		{
			name:        "missing XFP from trusted peer is not HTTPS",
			trusted:     defaultTrusted,
			remoteAddr:  "127.0.0.1:43210",
			xff:         []string{"198.51.100.9"},
			wantTrusted: true,
			wantHTTPS:   false,
			wantIP:      "198.51.100.9",
		},
		{
			name:        "unix socket peer via context is always trusted even with empty CIDRs",
			trusted:     nil,
			remoteAddr:  "",
			unixCtx:     true,
			xff:         []string{"1.2.3.4, 203.0.113.7"},
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "203.0.113.7",
		},
		{
			name:        "unix socket peer via @ RemoteAddr without XFF",
			trusted:     nil,
			remoteAddr:  "@",
			xfp:         []string{"https"},
			wantTrusted: true,
			wantHTTPS:   true,
			wantIP:      "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got server.ClientInfo
			h := server.TrustedProxy(tc.trusted, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = server.ClientInfoFromContext(r.Context())
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.unixCtx {
				req = req.WithContext(server.WithUnixPeer(req.Context()))
			}
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			for _, v := range tc.xfp {
				req.Header.Add("X-Forwarded-Proto", v)
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if got.TrustedProxy != tc.wantTrusted {
				t.Errorf("TrustedProxy = %v, want %v", got.TrustedProxy, tc.wantTrusted)
			}
			if got.IsHTTPS != tc.wantHTTPS {
				t.Errorf("IsHTTPS = %v, want %v", got.IsHTTPS, tc.wantHTTPS)
			}
			gotIP := ""
			if got.IP.IsValid() {
				gotIP = got.IP.String()
			}
			if gotIP != tc.wantIP {
				t.Errorf("IP = %q, want %q", gotIP, tc.wantIP)
			}
		})
	}
}

func TestProxyAuthHeadersIgnoredAndStripped(t *testing.T) {
	t.Parallel()
	headers := []string{
		"Remote-User",
		"X-Remote-User",
		"X-Forwarded-User",
		"X-Forwarded-Email",
		"X-Forwarded-Groups",
		"X-Auth-Request-User",
		"X-Auth-Request-Email",
		"X-Auth-Request-Groups",
	}

	h := server.TrustedProxy(mustPrefixes("127.0.0.1/32"), nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, hdr := range headers {
			if v := r.Header.Get(hdr); v != "" {
				t.Errorf("expected proxy auth header %q to be stripped, got %q", hdr, v)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	for _, hdr := range headers {
		req.Header.Set(hdr, "admin")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
}

func TestRequireHTTPSRejectsUnverifiedCredentials(t *testing.T) {
	t.Parallel()
	trusted := mustPrefixes("127.0.0.1/32")
	called := false
	h := server.TrustedProxy(trusted, nil)(server.RequireHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})))

	// 1. Credentialed request from untrusted peer spoofing X-Forwarded-Proto: https -> rejected.
	req := httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
	req.RemoteAddr = "198.51.100.9:55555"
	req.Header.Set("Authorization", "Bearer fake-jwt")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("untrusted spoofed HTTPS: status = %d, want 403", rec.Code)
	}
	if called {
		t.Errorf("handler must not be invoked when HTTPS is unverified")
	}

	// 2. Credentialed request from trusted peer over HTTP -> rejected.
	req = httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	req.Header.Set("X-Forwarded-Proto", "http")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("trusted HTTP: status = %d, want 403", rec.Code)
	}
	if called {
		t.Errorf("handler must not be invoked over HTTP")
	}

	// 3. Credentialed request from trusted peer with X-Forwarded-Proto: https -> allowed.
	req = httptest.NewRequest(http.MethodGet, "/dav/home/", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	req.Header.Set("Authorization", "Bearer valid-jwt")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("trusted HTTPS: status = %d, want 200", rec.Code)
	}
	if !called {
		t.Errorf("expected handler to be invoked over trusted HTTPS")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTrustedProxyWarnsOnceAboutUnusableXFF(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	h := server.TrustedProxy(mustPrefixes("127.0.0.1/32"), logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	send := func(path, xff string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	send("/healthz", "")
	if logs.String() != "" {
		t.Fatalf("direct health probe logged a warning: %s", logs.String())
	}
	send("/dav/home/", "203.0.113.5")
	if logs.String() != "" {
		t.Fatalf("well-formed XFF logged a warning: %s", logs.String())
	}

	for range 3 {
		send("/dav/home/", "")
	}
	for range 3 {
		send("/dav/home/", "unknown")
	}
	out := logs.String()
	if n := strings.Count(out, "missing X-Forwarded-For"); n != 1 {
		t.Errorf("missing-XFF warnings = %d, want 1 (rate-limited per peer): %s", n, out)
	}
	if n := strings.Count(out, "malformed X-Forwarded-For entry"); n != 1 {
		t.Errorf("malformed-XFF warnings = %d, want 1 (rate-limited per peer): %s", n, out)
	}
	if !strings.Contains(out, `"peer":"127.0.0.1"`) {
		t.Errorf("warning does not identify the proxy peer: %s", out)
	}
}
