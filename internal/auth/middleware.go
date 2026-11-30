package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/server"
)

// BasicAuthenticator validates HTTP Basic credentials (implemented by App Passwords in Phase 6).
type BasicAuthenticator interface {
	AuthenticateBasic(ctx context.Context, username, password string) (*authz.Principal, error)
}

// Middleware enforces authentication on WebDAV endpoints using OIDC Bearer JWTs or
// HTTP Basic Auth (App Passwords), emitting WWW-Authenticate: Basic before Bearer (§4.3).
func Middleware(publicURL *url.URL, bearer *BearerAuthenticator, basic BasicAuthenticator, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	metadataURL := ProtectedResourceMetadataURL(publicURL)
	basicChallenge := `Basic realm="davd", charset="UTF-8"`
	bearerChallenge := fmt.Sprintf(`Bearer resource_metadata=%q`, metadataURL)
	bearerInvalidTokenChallenge := fmt.Sprintf(`Bearer resource_metadata=%q, error="invalid_token"`, metadataURL)

	writeUnauthorized := func(w http.ResponseWriter, invalidBearer bool) {
		// Basic MUST come first because some native OS WebDAV clients only consider the first challenge (§4.3).
		w.Header().Add("WWW-Authenticate", basicChallenge)
		if invalidBearer {
			w.Header().Add("WWW-Authenticate", bearerInvalidTokenChallenge)
		} else {
			w.Header().Add("WWW-Authenticate", bearerChallenge)
		}
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHdr := r.Header.Get("Authorization")
			if authHdr == "" {
				writeUnauthorized(w, false)
				return
			}

			scheme, rest, hasSpace := strings.Cut(authHdr, " ")
			if !hasSpace {
				writeUnauthorized(w, false)
				return
			}

			switch strings.ToLower(scheme) {
			case "bearer":
				token := strings.TrimSpace(rest)
				if bearer == nil || token == "" {
					writeUnauthorized(w, true)
					return
				}
				principal, err := bearer.Authenticate(r.Context(), token)
				if err != nil {
					if errors.Is(err, ErrForbidden) {
						http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						return
					}
					if errors.Is(err, ErrOIDCNotReady) {
						http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
						return
					}
					logger.DebugContext(r.Context(), "bearer authentication rejected",
						"request_id", server.RequestIDFromContext(r.Context()),
						"reason", err.Error(),
					)
					writeUnauthorized(w, true)
					return
				}
				server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
				next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))

			case "basic":
				if basic == nil {
					writeUnauthorized(w, false)
					return
				}
				user, pass, ok := r.BasicAuth()
				if !ok {
					writeUnauthorized(w, false)
					return
				}
				principal, err := basic.AuthenticateBasic(r.Context(), user, pass)
				if err != nil {
					if errors.Is(err, ErrForbidden) {
						http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						return
					}
					writeUnauthorized(w, false)
					return
				}
				server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
				next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))

			default:
				writeUnauthorized(w, false)
			}
		})
	}
}
