package server

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// proxyWarnInterval rate-limits misconfigured-proxy warnings per peer.
	proxyWarnInterval   = 10 * time.Minute
	proxyWarnMaxEntries = 1024
)

type clientInfoKey struct{}
type unixPeerKey struct{}

// ClientInfo holds the proxy-validated client metadata for a request.
type ClientInfo struct {
	// IP is the resolved client IP address. It may be invalid (zero value) for
	// direct Unix-socket requests that carry no X-Forwarded-For header.
	IP netip.Addr
	// TrustedProxy reports whether the immediate network peer is trusted.
	TrustedProxy bool
	// IsHTTPS reports whether the request arrived via HTTPS according to a
	// trusted reverse proxy (X-Forwarded-Proto: https).
	IsHTTPS bool
}

// ClientInfoFromContext retrieves the ClientInfo stored by TrustedProxy.
func ClientInfoFromContext(ctx context.Context) ClientInfo {
	info, _ := ctx.Value(clientInfoKey{}).(ClientInfo)
	return info
}

// WithUnixPeer marks a context as originating from a Unix domain socket connection.
func WithUnixPeer(ctx context.Context) context.Context {
	return context.WithValue(ctx, unixPeerKey{}, true)
}

func isUnixPeer(r *http.Request) bool {
	if v, _ := r.Context().Value(unixPeerKey{}).(bool); v {
		return true
	}
	// Go's net/http uses "@" as RemoteAddr for unnamed Unix domain socket clients.
	return r.RemoteAddr == "@"
}

// Proxy identity headers that davd never trusts; stripped unconditionally as defense in depth.
var untrustedProxyAuthHeaders = []string{
	"Remote-User",
	"X-Remote-User",
	"X-Forwarded-User",
	"X-Forwarded-Email",
	"X-Forwarded-Groups",
	"X-Auth-Request-User",
	"X-Auth-Request-Email",
	"X-Auth-Request-Groups",
}

// TrustedProxy resolves client IP and HTTPS status from reverse-proxy headers
// only when the immediate peer is a Unix socket or matches one of the trusted CIDRs.
// X-Forwarded-For is parsed right-to-left, skipping trusted hops. When logger is
// non-nil, trusted peers that omit X-Forwarded-For or send malformed entries are
// reported at most once per peer per proxyWarnInterval, because every client behind
// them would otherwise silently share one per-IP rate-limit bucket.
func TrustedProxy(trusted []netip.Prefix, logger *slog.Logger) func(http.Handler) http.Handler {
	prefixes := make([]netip.Prefix, len(trusted))
	copy(prefixes, trusted)
	warned := newWarnLimiter(proxyWarnInterval, proxyWarnMaxEntries)

	warnOnce := func(r *http.Request, peer string, res xffResult) {
		if logger == nil || isHealthPath(r.URL.Path) {
			return
		}
		key := peer + "|" + res.String()
		if !warned.allow(key, time.Now()) {
			return
		}
		logger.WarnContext(r.Context(), "trusted proxy sent unusable X-Forwarded-For; clients behind it share one rate-limit bucket",
			"peer", peer,
			"problem", res.String(),
		)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range untrustedProxyAuthHeaders {
				r.Header.Del(h)
			}

			var info ClientInfo
			if isUnixPeer(r) {
				var res xffResult
				info.TrustedProxy = true
				info.IP, res = resolveXFF(r.Header.Values("X-Forwarded-For"), prefixes, netip.Addr{})
				info.IsHTTPS = isForwardedHTTPS(r.Header.Values("X-Forwarded-Proto"))
				if res == xffMissing || res == xffMalformed {
					warnOnce(r, "unix", res)
				}
			} else {
				peerIP := parseRemoteIP(r.RemoteAddr)
				if peerIP.IsValid() && isTrustedIP(peerIP, prefixes) {
					var res xffResult
					info.TrustedProxy = true
					info.IP, res = resolveXFF(r.Header.Values("X-Forwarded-For"), prefixes, peerIP)
					info.IsHTTPS = isForwardedHTTPS(r.Header.Values("X-Forwarded-Proto"))
					if res == xffMissing || res == xffMalformed {
						warnOnce(r, peerIP.String(), res)
					}
				} else {
					info.TrustedProxy = false
					info.IP = peerIP
					info.IsHTTPS = false
				}
			}

			ctx := context.WithValue(r.Context(), clientInfoKey{}, info)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireHTTPS rejects requests that did not arrive with X-Forwarded-Proto: https
// from a trusted reverse proxy.
func RequireHTTPS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ClientInfoFromContext(r.Context()).IsHTTPS {
			http.Error(w, "HTTPS is required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap()
		}
	}
	if addr, err := netip.ParseAddr(remoteAddr); err == nil {
		return addr.Unmap()
	}
	return netip.Addr{}
}

func isTrustedIP(ip netip.Addr, trusted []netip.Prefix) bool {
	ip = ip.Unmap()
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// xffResult classifies how resolveXFF derived the client IP.
type xffResult int

const (
	xffClient     xffResult = iota // first untrusted hop found
	xffMissing                     // no X-Forwarded-For entries; fell back to peer
	xffMalformed                   // unparseable entry before an untrusted hop
	xffAllTrusted                  // every entry is a trusted proxy
)

func (r xffResult) String() string {
	switch r {
	case xffClient:
		return "ok"
	case xffMissing:
		return "missing X-Forwarded-For"
	case xffMalformed:
		return "malformed X-Forwarded-For entry"
	case xffAllTrusted:
		return "all X-Forwarded-For entries trusted"
	}
	return "unknown"
}

// resolveXFF parses X-Forwarded-For header values right-to-left, skipping trusted
// proxy hops, and returns the first untrusted client IP. If a malformed entry is
// encountered before finding an untrusted IP, parsing stops to fail closed and the
// most recently walked (leftmost reached) trusted hop is returned.
func resolveXFF(headers []string, trusted []netip.Prefix, fallback netip.Addr) (netip.Addr, xffResult) {
	var tokens []string
	for _, h := range headers {
		if h == "" {
			continue
		}
		parts := strings.Split(h, ",")
		tokens = append(tokens, parts...)
	}
	if len(tokens) == 0 {
		return fallback, xffMissing
	}

	var lastValid netip.Addr
	res := xffAllTrusted
	for _, token := range slices.Backward(tokens) {
		addr, ok := parseXFFToken(strings.TrimSpace(token))
		if !ok {
			res = xffMalformed
			break
		}
		lastValid = addr
		if !isTrustedIP(addr, trusted) {
			return addr, xffClient
		}
	}
	if lastValid.IsValid() {
		return lastValid, res
	}
	return fallback, res
}

// parseXFFToken accepts a bare IP or an ip:port / [ipv6]:port entry, since some
// load balancers append the client source port.
func parseXFFToken(tok string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(tok); err == nil {
		return addr.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(tok); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// isForwardedHTTPS checks the rightmost X-Forwarded-Proto value across all header lines.
func isForwardedHTTPS(headers []string) bool {
	if len(headers) == 0 {
		return false
	}
	lastHeader := headers[len(headers)-1]
	parts := strings.Split(lastHeader, ",")
	if len(parts) == 0 {
		return false
	}
	rightmost := strings.TrimSpace(parts[len(parts)-1])
	return strings.EqualFold(rightmost, "https")
}

// warnLimiter allows one event per key per interval with bounded memory.
type warnLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	maxKeys  int
	last     map[string]time.Time
}

func newWarnLimiter(interval time.Duration, maxKeys int) *warnLimiter {
	return &warnLimiter{interval: interval, maxKeys: maxKeys, last: make(map[string]time.Time)}
}

func (l *warnLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.last[key]; ok && now.Sub(t) < l.interval {
		return false
	}
	if len(l.last) >= l.maxKeys {
		for k, t := range l.last {
			if now.Sub(t) >= l.interval {
				delete(l.last, k)
			}
		}
		if len(l.last) >= l.maxKeys {
			return false
		}
	}
	l.last[key] = now
	return true
}

func isHealthPath(p string) bool {
	return p == "/healthz" || p == "/readyz"
}
