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

// BasicAuthenticator validates HTTP Basic credentials (implemented by AppPasswordService).
type BasicAuthenticator interface {
	AuthenticateBasic(ctx context.Context, username, password string) (*authz.Principal, error)
}

// MiddlewareOption customizes auth Middleware.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	limiter *AuthFailureLimiter
}

// WithAuthFailureLimiter attaches an AuthFailureLimiter to the auth middleware.
func WithAuthFailureLimiter(l *AuthFailureLimiter) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.limiter = l
	}
}

// Middleware enforces authentication on WebDAV endpoints using OIDC Bearer JWTs or
// HTTP Basic Auth (App Passwords), requiring trusted HTTPS, emitting WWW-Authenticate:
// Basic before Bearer (§4.3), and rate-limiting failed credentialed attempts per IP and key_id (§5).
func Middleware(publicURL *url.URL, bearer *BearerAuthenticator, basic BasicAuthenticator, logger *slog.Logger, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	cfg := middlewareConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}
	limiter := cfg.limiter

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

	writeTooManyRequests := func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ci := server.ClientInfoFromContext(r.Context())
			if !ci.IsHTTPS {
				http.Error(w, "HTTPS is required", http.StatusForbidden)
				return
			}
			clientIP := ""
			if ci.IP.IsValid() {
				clientIP = ci.IP.String()
			}

			authHdr := r.Header.Get("Authorization")
			if authHdr == "" {
				// Credential-less probe: never counted as an auth failure (§5).
				writeUnauthorized(w, false)
				return
			}

			scheme, rest, hasSpace := strings.Cut(authHdr, " ")
			if !hasSpace {
				if limiter != nil {
					if !limiter.Allow(clientIP, "") {
						writeTooManyRequests(w)
						return
					}
					limiter.RecordFailure(clientIP, "")
				}
				writeUnauthorized(w, false)
				return
			}

			switch strings.ToLower(scheme) {
			case "bearer":
				if limiter != nil && !limiter.Allow(clientIP, "") {
					writeTooManyRequests(w)
					return
				}
				token := strings.TrimSpace(rest)
				if bearer == nil || token == "" {
					if limiter != nil {
						limiter.RecordFailure(clientIP, "")
					}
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
					if limiter != nil {
						limiter.RecordFailure(clientIP, "")
					}
					logger.WarnContext(r.Context(), "bearer authentication failed",
						"audit", true,
						"event", "auth_failure",
						"auth_method", "oidc_bearer",
						"client_ip", clientIP,
						"request_id", server.RequestIDFromContext(r.Context()),
					)
					writeUnauthorized(w, true)
					return
				}
				server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
				next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))

			case "basic":
				user, pass, ok := r.BasicAuth()
				var keyID string
				if ok {
					if parsed, parseErr := ParseAppPassword(pass); parseErr == nil {
						keyID = parsed.KeyID
					}
				}
				if limiter != nil && !limiter.Allow(clientIP, keyID) {
					writeTooManyRequests(w)
					return
				}
				if !ok || basic == nil {
					if limiter != nil {
						limiter.RecordFailure(clientIP, "")
					}
					writeUnauthorized(w, false)
					return
				}
				principal, err := basic.AuthenticateBasic(r.Context(), user, pass)
				if err != nil {
					if errors.Is(err, ErrForbidden) {
						http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
						return
					}
					if errors.Is(err, ErrIdentityStale) {
						logger.WarnContext(r.Context(), "app password rejected due to stale identity",
							"audit", true,
							"event", "auth_stale_identity",
							"auth_method", "app_password",
							"key_id", keyID,
							"client_ip", clientIP,
							"request_id", server.RequestIDFromContext(r.Context()),
						)
						writeUnauthorized(w, false)
						return
					}
					if limiter != nil {
						limiter.RecordFailure(clientIP, keyID)
					}
					logger.WarnContext(r.Context(), "app password authentication failed",
						"audit", true,
						"event", "auth_failure",
						"auth_method", "app_password",
						"key_id", keyID,
						"client_ip", clientIP,
						"request_id", server.RequestIDFromContext(r.Context()),
					)
					writeUnauthorized(w, false)
					return
				}
				server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
				next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))

			default:
				if limiter != nil {
					if !limiter.Allow(clientIP, "") {
						writeTooManyRequests(w)
						return
					}
					limiter.RecordFailure(clientIP, "")
				}
				writeUnauthorized(w, false)
			}
		})
	}
}
