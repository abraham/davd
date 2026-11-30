//go:build davdtest

package main

import (
	"log/slog"
	"net/http"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

// Test-only HTTP Basic Auth stub compiled exclusively under -tags davdtest for
// integration and litmus testing. Never included in release binaries.
func buildServerOptions(cfg *config.Config, store *storage.LocalStore, logger *slog.Logger) []server.Option {
	logger.Warn("davdtest build tag active: test-only WebDAV auth stub enabled (NOT FOR PRODUCTION)")

	locks := dav.NewLockManager()
	davHandler := dav.NewHandler(cfg.PublicURL, locks, func(r *http.Request) (*dav.RequestMounts, error) {
		user, _, _ := r.BasicAuth()
		if user == "" {
			user = "litmus"
		}
		homeFS, err := store.OpenUser(user)
		if err != nil {
			return nil, err
		}
		return &dav.RequestMounts{
			PrincipalID: user,
			Mounts: []dav.Mount{{
				Prefix:  "/home",
				RootKey: "user:" + user,
				FS:      homeFS,
			}},
			Close: homeFS.Close,
		}, nil
	}, logger)

	stubAuth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user == "" || pass != user {
			w.Header().Set("WWW-Authenticate", `Basic realm="davd-test"`)
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		server.SetLogPrincipal(r.Context(), user, "davdtest_basic")
		davHandler.ServeHTTP(w, r)
	})

	return []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithDAVHandler(stubAuth),
	}
}
