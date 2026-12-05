//go:build !davdtest

package main

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func buildServerRuntime(ctx context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, masterKey *auth.MasterKey, logger *slog.Logger) (serverRuntime, error) {
	oidcHTTPClient := auth.NewHTTPClient(auth.DefaultHTTPTimeout)
	oidcSvc := auth.NewOIDCService(cfg.OIDC.Issuer.String(), oidcHTTPClient, logger)

	bearerAuth := auth.NewBearerAuthenticator(auth.BearerConfig{
		OIDC:          oidcSvc,
		Store:         db,
		Issuer:        cfg.OIDC.Issuer.String(),
		ClientID:      cfg.OIDC.ClientID,
		RequiredGroup: cfg.RequiredGroup,
		HTTPClient:    oidcHTTPClient,
	})

	appPasswords := auth.NewAppPasswordService(db, masterKey, cfg.RequiredGroup)
	failureLimiter := auth.NewAuthFailureLimiter()

	revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
		OIDC:          oidcSvc,
		Store:         db,
		MasterKey:     masterKey,
		AppPasswords:  appPasswords,
		Bearer:        bearerAuth,
		ClientID:      cfg.OIDC.ClientID,
		ClientSecret:  cfg.OIDC.ClientSecret,
		RequiredGroup: cfg.RequiredGroup,
		HTTPClient:    oidcHTTPClient,
		Logger:        logger,
	})

	quotaMgr := storage.NewQuotaManager(cfg.DataDir, db)
	users, err := db.ListUsers(ctx)
	if err != nil {
		return serverRuntime{}, fmt.Errorf("preload user quotas: %w", err)
	}
	for _, u := range users {
		limit := cfg.DefaultQuota
		if u.QuotaBytes != nil {
			limit = *u.QuotaBytes
		}
		used := u.UsedBytes
		quotaMgr.ConfigureAccount("user:"+u.ID, limit, &used)
	}
	for _, sh := range cfg.Shares {
		sa, err := db.EnsureShare(ctx, sh.Name)
		if err != nil {
			return serverRuntime{}, fmt.Errorf("preload share %q quota: %w", sh.Name, err)
		}
		used := sa.UsedBytes
		quotaMgr.ConfigureAccount("share:"+sh.Name, sh.Quota, &used)
	}

	locks := dav.NewLockManager()

	var (
		metrics       *server.Metrics
		metricsServer *server.MetricsServer
	)
	if cfg.MetricsListen != "" {
		metrics = server.NewMetrics(server.MetricsProviders{
			ActiveLocks: locks.ActiveLocks,
			JWKSReady:   oidcSvc.IsReady,
			JWKSStats: func() (int64, int64) {
				if ks := oidcSvc.KeySet(); ks != nil {
					return ks.FetchErrors(), ks.RateLimitedRefetches()
				}
				return 0, 0
			},
			Revalidation: func() (int64, int64, int64, int64, int64) {
				st := revalidator.Stats()
				return st.Success, st.InvalidGrant, st.GroupRemoved, st.Errors, st.StaleUsers
			},
			QuotaSnapshot: quotaMgr.Snapshot,
		})
		metricsServer = server.NewMetricsServer(cfg.MetricsListen, metrics, logger)
	}

	portal, err := auth.NewPortalHandler(
		auth.PortalConfig{
			PublicURL:     cfg.PublicURL,
			OIDC:          oidcSvc,
			Store:         db,
			LocalStore:    localStore,
			QuotaManager:  quotaMgr,
			Shares:        cfg.Shares,
			MasterKey:     masterKey,
			AppPasswords:  appPasswords,
			ClientID:      cfg.OIDC.ClientID,
			ClientSecret:  cfg.OIDC.ClientSecret,
			RequiredGroup: cfg.RequiredGroup,
			DefaultQuota:  cfg.DefaultQuota,
			HTTPClient:    oidcHTTPClient,
			Logger:        logger,
		},
		auth.WithPortalAuthMetrics(metrics),
	)
	if err != nil {
		return serverRuntime{}, fmt.Errorf("init portal handler: %w", err)
	}

	davHandler := dav.NewHandler(
		cfg.PublicURL,
		locks,
		authz.NewMountResolverWithQuota(localStore, db, cfg.Shares, quotaMgr, cfg.DefaultQuota),
		logger,
	)
	rateLimitedDAV := auth.PrincipalRateLimit(auth.DefaultPrincipalRateLimit, auth.DefaultPrincipalRateLimitWindow)(davHandler)
	protectedDAV := auth.Middleware(
		cfg.PublicURL,
		bearerAuth,
		appPasswords,
		logger,
		auth.WithAuthFailureLimiter(failureLimiter),
		auth.WithAuthMetrics(metrics),
	)(rateLimitedDAV)

	opts := []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithReadyCheck("sqlite", db.Ping),
		server.WithReadyCheck("oidc", oidcSvc.ReadyCheck),
		server.WithIPRateLimit(server.DefaultIPRateLimit, server.DefaultIPRateLimitWindow),
		server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(cfg.PublicURL, cfg.OIDC.Issuer)),
		server.WithAccountHandler(portal),
		server.WithDAVHandler(protectedDAV),
		server.WithShutdownHook(func(ctx context.Context) error {
			return db.FlushCounters(ctx)
		}),
	}
	if metrics != nil {
		opts = append(opts, server.WithMetrics(metrics))
	}

	workers := []func(context.Context){
		oidcSvc.Run,
		revalidator.Run,
		auth.NewAuthEpochWatcher(db, appPasswords, bearerAuth, logger).Run,
		func(ctx context.Context) {
			storage.RunReconciler(ctx, localStore, quotaMgr, db.FlushCounters, logger)
		},
		func(ctx context.Context) {
			storage.RunRetentionPurger(ctx, localStore, db, quotaMgr, logger)
		},
	}

	return serverRuntime{
		options:       opts,
		metricsServer: metricsServer,
		workers:       workers,
	}, nil
}
