package auth

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/abraham/davd/internal/storage"
)

const (
	// ProtectedResourceMetadataPath is the RFC 9728 well-known metadata path.
	ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"
	// AuthorizationServerMetadataPath is the RFC 8414 well-known metadata path.
	AuthorizationServerMetadataPath = "/.well-known/oauth-authorization-server"

	vaultResourcePathPrefix = "/dav/home/"
)

// Scope values understood by the OAuth broker (§2.3).
const (
	ScopeDAVRead       = "dav:read"
	ScopeDAVWrite      = "dav:write"
	ScopeOfflineAccess = "offline_access"
)

var supportedScopes = []string{ScopeDAVRead, ScopeDAVWrite, ScopeOfflineAccess}

// ProtectedResourceMetadata represents the RFC 9728 OAuth 2.0 Protected Resource Metadata document.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// AuthorizationServerMetadata represents the RFC 8414 Authorization Server Metadata document.
type AuthorizationServerMetadata struct {
	Issuer                                 string   `json:"issuer"`
	AuthorizationEndpoint                  string   `json:"authorization_endpoint"`
	TokenEndpoint                          string   `json:"token_endpoint"`
	RevocationEndpoint                     string   `json:"revocation_endpoint"`
	RegistrationEndpoint                   string   `json:"registration_endpoint"`
	ResponseTypesSupported                 []string `json:"response_types_supported"`
	GrantTypesSupported                    []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported          []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported      []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                        []string `json:"scopes_supported"`
	AuthorizationResponseISSParamSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

func publicBase(publicURL *url.URL) string {
	return strings.TrimRight(publicURL.String(), "/")
}

// ProtectedResourceMetadataURL returns the root metadata URL derived from public_url.
func ProtectedResourceMetadataURL(publicURL *url.URL) string {
	return publicBase(publicURL) + ProtectedResourceMetadataPath
}

// VaultResource returns the canonical RFC 8707 resource identifier for a vault (§2.1):
// no trailing slash, NFC-normalized name percent-encoded as a single path segment.
func VaultResource(publicURL *url.URL, vault string) string {
	return publicBase(publicURL) + vaultResourcePathPrefix + url.PathEscape(storage.NormalizePath(vault))
}

// VaultDAVURL returns the WebDAV collection URL for a vault (its resource plus a trailing slash).
func VaultDAVURL(publicURL *url.URL, vault string) string {
	return VaultResource(publicURL, vault) + "/"
}

// ResourceMetadataURLForPath returns the RFC 9728 metadata URL advertised in a /dav challenge:
// the vault's document for paths under /dav/home/<vault>, otherwise the root document.
func ResourceMetadataURLForPath(publicURL *url.URL, requestPath string) string {
	rest, ok := strings.CutPrefix(requestPath, vaultResourcePathPrefix)
	if !ok {
		return ProtectedResourceMetadataURL(publicURL)
	}
	seg, _, _ := strings.Cut(rest, "/")
	vault, err := validateVaultName(seg)
	if err != nil {
		return ProtectedResourceMetadataURL(publicURL)
	}
	return publicBase(publicURL) + ProtectedResourceMetadataPath + vaultResourcePathPrefix + url.PathEscape(vault)
}

var errInvalidResource = errors.New("resource does not identify this server's vaults")

// parseResource canonicalizes an RFC 8707 resource parameter (§2.1). It returns the vault
// name, or "" when the resource means "let the user select a vault" (root or /dav/home).
func parseResource(publicURL *url.URL, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errInvalidResource
	}
	if !strings.EqualFold(u.Scheme, publicURL.Scheme) || !sameHost(u.Host, publicURL.Host, u.Scheme) {
		return "", errInvalidResource
	}
	p := strings.TrimSuffix(storage.NormalizePath(u.Path), "/")
	if p == "" || p == "/dav/home" {
		return "", nil
	}
	rest, ok := strings.CutPrefix(p, vaultResourcePathPrefix)
	if !ok || strings.Contains(rest, "/") {
		return "", errInvalidResource
	}
	vault, err := validateVaultName(rest)
	if err != nil || vault != rest {
		return "", errInvalidResource
	}
	return vault, nil
}

func sameHost(a, b, scheme string) bool {
	return normalizeHost(a, scheme) == normalizeHost(b, scheme)
}

func normalizeHost(host, scheme string) string {
	h := strings.ToLower(host)
	defaultPort := "443"
	if strings.EqualFold(scheme, "http") {
		defaultPort = "80"
	}
	if hostOnly, port, err := net.SplitHostPort(h); err == nil && port == defaultPort {
		if strings.Contains(hostOnly, ":") {
			return "[" + hostOnly + "]"
		}
		return hostOnly
	}
	return h
}

// ProtectedResourceMetadataHandler serves RFC 9728 metadata for the root resource and for
// every syntactically valid vault (…/dav/home/<vault>), naming davd as the authorization
// server (§2.1). Vault documents never depend on whether such a vault exists.
func ProtectedResourceMetadataHandler(publicURL *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		suffix := strings.TrimPrefix(r.URL.Path, ProtectedResourceMetadataPath)
		resource := publicBase(publicURL)
		if suffix != "" {
			rest, ok := strings.CutPrefix(strings.TrimSuffix(suffix, "/"), vaultResourcePathPrefix)
			vault, err := validateVaultName(rest)
			if !ok || strings.Contains(rest, "/") || err != nil {
				http.NotFound(w, r)
				return
			}
			resource = VaultResource(publicURL, vault)
		}
		writeMetadataJSON(w, r, ProtectedResourceMetadata{
			Resource:               resource,
			AuthorizationServers:   []string{publicBase(publicURL)},
			ScopesSupported:        supportedScopes,
			BearerMethodsSupported: []string{"header"},
		})
	})
}

// AuthorizationServerMetadataHandler serves RFC 8414 metadata for davd's OAuth broker (§2.1).
func AuthorizationServerMetadataHandler(publicURL *url.URL) http.Handler {
	base := publicBase(publicURL)
	doc := AuthorizationServerMetadata{
		Issuer:                                 base,
		AuthorizationEndpoint:                  base + "/_/oauth/authorize",
		TokenEndpoint:                          base + "/_/oauth/token",
		RevocationEndpoint:                     base + "/_/oauth/revoke",
		RegistrationEndpoint:                   base + "/_/oauth/register",
		ResponseTypesSupported:                 []string{"code"},
		GrantTypesSupported:                    []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:          []string{"S256"},
		TokenEndpointAuthMethodsSupported:      []string{"none"},
		ScopesSupported:                        supportedScopes,
		AuthorizationResponseISSParamSupported: true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeMetadataJSON(w, r, doc)
	})
}

func writeMetadataJSON(w http.ResponseWriter, r *http.Request, doc any) {
	payload, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	payload = append(payload, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}
