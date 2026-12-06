//go:build davdtest

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

// Test-only HTTP Basic Auth stub compiled exclusively under -tags davdtest for
// integration and litmus testing. Never included in release binaries.
func buildServerRuntime(_ context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, _ *auth.MasterKey, logger *slog.Logger) (serverRuntime, error) {
	logger.Warn("davdtest build tag active: test-only WebDAV auth stub enabled (NOT FOR PRODUCTION)")

	locks := dav.NewLockManager()
	davHandler := dav.NewHandler(cfg.PublicURL, locks, authz.NewMountResolver(localStore, db, cfg.Shares), logger)

	stubAuth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user == "" || pass != user {
			w.Header().Set("WWW-Authenticate", `Basic realm="davd-test"`)
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		principal, err := authz.ProvisionPrincipal(r.Context(), db, store.UserIdentity{
			Issuer:      cfg.OIDC.Issuer.String(),
			Subject:     user,
			DisplayName: user,
		}, nil, cfg.RequiredGroup, "davdtest_basic")
		if err != nil {
			if errors.Is(err, authz.ErrForbidden) || errors.Is(err, authz.ErrUserDisabled) {
				http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
				return
			}
			logger.ErrorContext(r.Context(), "failed to provision test principal", "error", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		server.SetLogPrincipal(r.Context(), principal.UserID, principal.AuthMethod)
		davHandler.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), principal)))
	})

	return serverRuntime{
		options: []server.Option{
			server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
			server.WithReadyCheck("storage", storage.HealthCheck),
			server.WithReadyCheck("sqlite", db.Ping),
			server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(cfg.PublicURL)),
			server.WithDAVHandler(stubAuth),
		},
		shutdownHooks: []func(context.Context) error{db.FlushCounters},
	}, nil
}
