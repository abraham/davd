package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// ProtectedResourceMetadataPath is the RFC 9728 well-known metadata path.
const ProtectedResourceMetadataPath = "/.well-known/oauth-protected-resource"

// ProtectedResourceMetadata represents the RFC 9728 OAuth 2.0 Protected Resource Metadata document.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// ProtectedResourceMetadataURL returns the full metadata URL derived from public_url.
func ProtectedResourceMetadataURL(publicURL *url.URL) string {
	return strings.TrimRight(publicURL.String(), "/") + ProtectedResourceMetadataPath
}

// ProtectedResourceMetadataHandler serves the static RFC 9728 metadata JSON document (§2.1).
func ProtectedResourceMetadataHandler(publicURL, issuer *url.URL) http.Handler {
	doc := ProtectedResourceMetadata{
		Resource:               strings.TrimRight(publicURL.String(), "/"),
		AuthorizationServers:   []string{issuer.String()},
		BearerMethodsSupported: []string{"header"},
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		panic("auth: marshal protected resource metadata: " + err.Error())
	}
	payload = append(payload, '\n')

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(payload)
		}
	})
}
