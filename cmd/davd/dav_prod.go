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

func buildServerOptions(ctx context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, masterKey *auth.MasterKey, logger *slog.Logger) []server.Option {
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

	appPasswords := auth.NewAppPasswordService(db, masterKey, cfg.RequiredGroup)
	failureLimiter := auth.NewAuthFailureLimiter()

	revalidator := auth.NewRevalidator(
		oidcSvc,
		db,
		masterKey,
		appPasswords,
		bearerAuth,
		cfg.OIDC.ClientID,
		cfg.OIDC.ClientSecret,
		cfg.RequiredGroup,
		nil,
		logger,
	)
	revalidator.Start(ctx)

	portal := auth.NewPortalHandler(
		cfg.PublicURL,
		oidcSvc,
		db,
		masterKey,
		appPasswords,
		cfg.OIDC.ClientID,
		cfg.OIDC.ClientSecret,
		cfg.RequiredGroup,
		cfg.DefaultQuota,
		nil,
		logger,
	)

	for _, sh := range cfg.Shares {
		if _, err := db.EnsureShare(ctx, sh.Name); err != nil {
			logger.Warn("failed to initialize share accounting row", "share", sh.Name, "error", err)
		}
	}

	locks := dav.NewLockManager()
	davHandler := dav.NewHandler(cfg.PublicURL, locks, authz.NewMountResolver(localStore, db, cfg.Shares), logger)
	protectedDAV := auth.Middleware(
		cfg.PublicURL,
		bearerAuth,
		appPasswords,
		logger,
		auth.WithAuthFailureLimiter(failureLimiter),
	)(davHandler)

	return []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithReadyCheck("sqlite", db.Ping),
		server.WithReadyCheck("oidc", oidcSvc.ReadyCheck),
		server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(cfg.PublicURL, cfg.OIDC.Issuer)),
		server.WithAccountHandler(portal),
		server.WithDAVHandler(protectedDAV),
		server.WithShutdownHook(func(ctx context.Context) error {
			return db.FlushCounters(ctx)
		}),
	}
}
