package auth

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
)

// maxAllowedOrigins bounds how many browser origins one credential may list.
const maxAllowedOrigins = 10

// normalizeOrigin returns the RFC 6454 serialization ("scheme://host[:port]", lowercase,
// default port omitted) of raw, which must be an https origin or an http origin on a
// loopback host (for local development). Opaque origins such as "null" are rejected.
func normalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 256 || strings.ContainsAny(raw, "?#") {
		return "", errInvalidOrigin
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return "", errInvalidOrigin
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.IndexFunc(host, func(r rune) bool { return r > 0x7f }) >= 0 {
		return "", errInvalidOrigin
	}
	port := u.Port()
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "443" {
			port = ""
		}
	case "http":
		if !isLoopbackHost(host) {
			return "", errInvalidOrigin
		}
		if port == "80" {
			port = ""
		}
	default:
		return "", errInvalidOrigin
	}
	scheme := strings.ToLower(u.Scheme)
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]", nil
	}
	return scheme + "://" + host, nil
}

var errInvalidOrigin = errors.New("invalid origin")

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// normalizeAllowedOrigins validates, normalizes, and de-duplicates a credential's
// browser origins, preserving their order.
func normalizeAllowedOrigins(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if strings.TrimSpace(r) == "" {
			continue
		}
		o, err := normalizeOrigin(r)
		if err != nil {
			shown := r
			if len(shown) > 80 {
				shown = shown[:80] + "…"
			}
			return nil, &appPasswordInputError{msg: fmt.Sprintf(
				"invalid web origin %q: use https://host[:port] with no path (http is allowed only for localhost)", shown)}
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	if len(out) > maxAllowedOrigins {
		return nil, &appPasswordInputError{msg: fmt.Sprintf("at most %d web origins are allowed", maxAllowedOrigins)}
	}
	return out, nil
}

// SplitOriginList splits a user-entered list of origins on whitespace and commas.
func SplitOriginList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
}
