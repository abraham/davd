package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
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
// X-Forwarded-For is parsed right-to-left, skipping trusted hops.
func TrustedProxy(trusted []netip.Prefix) func(http.Handler) http.Handler {
	prefixes := make([]netip.Prefix, len(trusted))
	copy(prefixes, trusted)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range untrustedProxyAuthHeaders {
				r.Header.Del(h)
			}

			var info ClientInfo
			if isUnixPeer(r) {
				info.TrustedProxy = true
				info.IP = resolveXFF(r.Header.Values("X-Forwarded-For"), prefixes, netip.Addr{})
				info.IsHTTPS = isForwardedHTTPS(r.Header.Values("X-Forwarded-Proto"))
			} else {
				peerIP := parseRemoteIP(r.RemoteAddr)
				if peerIP.IsValid() && isTrustedIP(peerIP, prefixes) {
					info.TrustedProxy = true
					info.IP = resolveXFF(r.Header.Values("X-Forwarded-For"), prefixes, peerIP)
					info.IsHTTPS = isForwardedHTTPS(r.Header.Values("X-Forwarded-Proto"))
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

// resolveXFF parses X-Forwarded-For header values right-to-left, skipping trusted
// proxy hops, and returns the first untrusted client IP. If a malformed entry is
// encountered before finding an untrusted IP, parsing stops to fail closed.
func resolveXFF(headers []string, trusted []netip.Prefix, fallback netip.Addr) netip.Addr {
	var tokens []string
	for _, h := range headers {
		if h == "" {
			continue
		}
		parts := strings.Split(h, ",")
		tokens = append(tokens, parts...)
	}
	if len(tokens) == 0 {
		return fallback
	}

	var lastValid netip.Addr
	for _, token := range slices.Backward(tokens) {
		tok := strings.TrimSpace(token)
		addr, err := netip.ParseAddr(tok)
		if err != nil {
			break
		}
		addr = addr.Unmap()
		lastValid = addr
		if !isTrustedIP(addr, trusted) {
			return addr
		}
	}
	if lastValid.IsValid() {
		return lastValid
	}
	return fallback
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
