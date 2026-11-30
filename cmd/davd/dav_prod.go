//go:build !davdtest

package main

import (
	"context"
	"log/slog"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func buildServerOptions(ctx context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, logger *slog.Logger) []server.Option {
	oidcSvc := auth.NewOIDCService(cfg.OIDC.Issuer.String(), nil, logger)
	oidcSvc.StartAsync(ctx)

	bearerAuth := auth.NewBearerAuthenticator(
		oidcSvc,
		db,
		cfg.OIDC.Issuer.String(),
		cfg.OIDC.ClientID,
		cfg.RequiredGroup,
		nil,
	)

	locks := dav.NewLockManager()
	davHandler := dav.NewHandler(cfg.PublicURL, locks, authz.NewHomeMountResolver(localStore, db), logger)
	protectedDAV := auth.Middleware(cfg.PublicURL, bearerAuth, nil, logger)(davHandler)

	return []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithReadyCheck("sqlite", db.Ping),
		server.WithReadyCheck("oidc", oidcSvc.ReadyCheck),
		server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(cfg.PublicURL, cfg.OIDC.Issuer)),
		server.WithDAVHandler(protectedDAV),
		server.WithShutdownHook(func(ctx context.Context) error {
			return db.FlushCounters(ctx)
		}),
	}
}
