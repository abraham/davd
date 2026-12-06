package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/server"
)

// CredentialAuthenticator validates davd-issued credentials (implemented by AppPasswordService):
// app passwords via HTTP Basic and OAuth broker access tokens via Bearer.
type CredentialAuthenticator interface {
	AuthenticateBasic(ctx context.Context, username, password string) (*authz.Principal, error)
	AuthenticateBearer(ctx context.Context, token string) (*authz.Principal, error)
}

// Authentication method names used in access logs, audit events, and davd_auth_total.
const (
	MethodAppPassword = "app_password"
	MethodOAuthBearer = "oauth_bearer" //nolint:gosec // auth method label, not a credential
	MethodOAuthToken  = "oauth_token"  //nolint:gosec // auth method label, not a credential
	MethodSession     = "session"
)

// AuthMetricsRecorder records auth successes and failures by method (app_password, oauth_bearer, oauth_token, session).
type AuthMetricsRecorder interface {
	RecordAuth(method, outcome string)
}

// MiddlewareOption customizes auth Middleware.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	limiter *AuthFailureLimiter
	metrics AuthMetricsRecorder
}

// WithAuthFailureLimiter attaches an AuthFailureLimiter to the auth middleware.
func WithAuthFailureLimiter(l *AuthFailureLimiter) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.limiter = l
	}
}

// WithAuthMetrics attaches a Prometheus AuthMetricsRecorder to the auth middleware.
func WithAuthMetrics(m AuthMetricsRecorder) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.metrics = m
	}
}

// Middleware enforces authentication on WebDAV endpoints using davd-issued credentials only:
// OAuth broker access tokens (Bearer) or app passwords (Basic). IdP-issued tokens are never
// accepted (§1). It requires trusted HTTPS, emits WWW-Authenticate: Basic before Bearer with a
// path-specific RFC 9728 metadata URL, and rate-limits failed attempts per IP and key_id (§6).
func Middleware(publicURL *url.URL, creds CredentialAuthenticator, logger *slog.Logger, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	logger = server.WithRequestContext(logger)
	cfg := middlewareConfig{}
	for _, opt := range opts {
		opt(&cfg)
	}
	limiter := cfg.limiter
	recordAuth := func(method, outcome string) {
		if cfg.metrics != nil {
			cfg.metrics.RecordAuth(method, outcome)
		}
	}

	const basicChallenge = `Basic realm="davd", charset="UTF-8"`
	writeUnauthorized := func(w http.ResponseWriter, r *http.Request, invalidBearer bool) {
		metadataURL := ResourceMetadataURLForPath(publicURL, r.URL.Path)
		// Basic MUST come first because some native OS WebDAV clients only consider the first challenge (§1).
		w.Header().Add("WWW-Authenticate", basicChallenge)
		if invalidBearer {
			w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q, error="invalid_token"`, metadataURL))
		} else {
			w.Header().Add("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q`, metadataURL))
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
				// Credential-less probe: never counted as an auth failure (§6).
				writeUnauthorized(w, r, false)
				return
			}

			var (
				method       string
				keyID        string
				isBearer     bool
				authenticate func() (*authz.Principal, error)
			)
			scheme, rest, _ := strings.Cut(authHdr, " ")
			switch strings.ToLower(scheme) {
			case "bearer":
				method, isBearer = MethodOAuthBearer, true
				token := strings.TrimSpace(rest)
				if parsed, err := ParseOAuthAccessToken(token); err == nil {
					keyID = parsed.KeyID
				}
				if creds != nil && token != "" {
					authenticate = func() (*authz.Principal, error) { return creds.AuthenticateBearer(r.Context(), token) }
				}
			case "basic":
				method = MethodAppPassword
				user, pass, ok := r.BasicAuth()
				if ok {
					if parsed, err := ParseAppPassword(pass); err == nil {
						keyID = parsed.KeyID
					}
				}
				if creds != nil && ok {
					authenticate = func() (*authz.Principal, error) { return creds.AuthenticateBasic(r.Context(), user, pass) }
				}
			}

			rateLimited := func(name string) {
				server.SetRateLimited(r.Context(), name)
				if method != "" {
					recordAuth(method, "rate_limited")
				}
				writeTooManyRequests(w)
			}
			if name := limiter.Check(clientIP, ""); name != "" {
				rateLimited(name)
				return
			}

			var (
				principal *authz.Principal
				err       = ErrInvalidAppPassword
			)
			if authenticate != nil {
				principal, err = authenticate()
			}
			if err != nil {
				switch {
				case errors.Is(err, ErrForbidden):
					recordAuth(method, "forbidden")
					http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				case errors.Is(err, ErrIdentityStale):
					recordAuth(method, "stale")
					audit.Warn(r.Context(), logger, audit.EventAuthStaleIdentity,
						"auth_method", method,
						"key_id", keyID,
					)
					writeUnauthorized(w, r, isBearer)
				default:
					// The key_id limit is checked only after a wrong secret: a 256-bit secret
					// cannot be brute-forced, so failures sent by someone who merely knows the
					// non-secret key_id must never lock out the valid credential.
					if name := limiter.Check("", keyID); name != "" {
						rateLimited(name)
						return
					}
					if limiter != nil {
						limiter.RecordFailure(clientIP, keyID)
					}
					if method != "" {
						recordAuth(method, "failure")
						audit.Warn(r.Context(), logger, audit.EventAuthFailure,
							"auth_method", method,
							"key_id", keyID,
						)
					}
					writeUnauthorized(w, r, isBearer)
				}
				return
			}
			recordAuth(method, "success")
			server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
			next.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))
		})
	}
}
