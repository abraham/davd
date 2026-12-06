//go:build !davdtest

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

type prodRuntimeRefs struct {
	portal       *auth.PortalHandler
	oidcSvc      *auth.OIDCService
	appPasswords *auth.AppPasswordService
}

func buildServerRuntime(ctx context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, masterKey *auth.MasterKey, logger *slog.Logger) (serverRuntime, error) {
	oidcHTTPClient, err := newOIDCHTTPClient(logger)
	if err != nil {
		return serverRuntime{}, err
	}
	rt, _, err := buildProdServerRuntime(ctx, cfg, localStore, db, masterKey, oidcHTTPClient, nil, logger)
	return rt, err
}

func buildProdServerRuntime(ctx context.Context, cfg *config.Config, localStore *storage.LocalStore, db store.Store, masterKey *auth.MasterKey, oidcHTTPClient *http.Client, clock func() time.Time, logger *slog.Logger) (serverRuntime, prodRuntimeRefs, error) {
	oidcSvc := auth.NewOIDCService(cfg.OIDC.Issuer.String(), oidcHTTPClient, logger)

	var appOpts []auth.AppPasswordOption
	if clock != nil {
		appOpts = append(appOpts, auth.WithAppPasswordClock(clock))
	}
	appPasswords := auth.NewAppPasswordService(db, masterKey, cfg.RequiredGroup, appOpts...)
	failureLimiter := auth.NewAuthFailureLimiter()

	revalidator := auth.NewRevalidator(auth.RevalidatorConfig{
		OIDC:          oidcSvc,
		Store:         db,
		MasterKey:     masterKey,
		AppPasswords:  appPasswords,
		ClientID:      cfg.OIDC.ClientID,
		ClientSecret:  cfg.OIDC.ClientSecret,
		RequiredGroup: cfg.RequiredGroup,
		HTTPClient:    oidcHTTPClient,
		Logger:        logger,
	})

	quotaMgr := storage.NewQuotaManager(cfg.DataDir, db)
	quotaMgr.SetDefaultUserLimit(cfg.DefaultQuota)
	users, err := db.ListUsers(ctx)
	if err != nil {
		return serverRuntime{}, prodRuntimeRefs{}, fmt.Errorf("preload user quotas: %w", err)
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
			return serverRuntime{}, prodRuntimeRefs{}, fmt.Errorf("preload share %q quota: %w", sh.Name, err)
		}
		used := sa.UsedBytes
		quotaMgr.ConfigureAccount("share:"+sh.Name, sh.Quota, &used)
	}

	locks := dav.NewLockManager()
	epochWatcher := auth.NewAuthEpochWatcher(db, appPasswords, logger)

	var (
		metrics       *server.Metrics
		metricsServer *server.MetricsServer
	)
	if cfg.MetricsListen != "" {
		schemaVersion, _ := store.TargetSchemaVersion()
		metrics = server.NewMetrics(server.MetricsProviders{
			BuildInfo: &server.BuildInfoMetadata{
				Version:       buildinfo.Version,
				SchemaVersion: schemaVersion,
				StorageFormat: storage.CurrentFormatVersion,
			},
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
			LaggingUsers:        func() int64 { return revalidator.Stats().LaggingUsers },
			QuotaSnapshot:       quotaMgr.Snapshot,
			AuthEpochPollErrors: epochWatcher.PollErrors,
			StorageRejections:   storage.RejectionCounts,
			DataDirFreeRatio:    func() (float64, error) { return storage.FreeRatio(cfg.DataDir) },
			Reconcile: func() (server.ReconcileStatus, bool) {
				st, ok := storage.LastReconcile()
				return server.ReconcileStatus{LastSuccess: st.At, NonNFCPaths: st.NonNFCCount}, ok
			},
		})
		audit.SetCounter(metrics.RecordAuditEvent)
		metricsServer = server.NewMetricsServer(cfg.MetricsListen, metrics, logger)
	}

	portalOpts := []auth.PortalOption{auth.WithPortalAuthMetrics(metrics)}
	if clock != nil {
		portalOpts = append(portalOpts, auth.WithPortalClock(clock))
	}
	portal, err := auth.NewPortalHandler(
		auth.PortalConfig{
			PublicURL:      cfg.PublicURL,
			OIDC:           oidcSvc,
			Store:          db,
			LocalStore:     localStore,
			QuotaManager:   quotaMgr,
			Shares:         cfg.Shares,
			MasterKey:      masterKey,
			AppPasswords:   appPasswords,
			ClientID:       cfg.OIDC.ClientID,
			ClientSecret:   cfg.OIDC.ClientSecret,
			RequiredGroup:  cfg.RequiredGroup,
			DefaultQuota:   cfg.DefaultQuota,
			HTTPClient:     oidcHTTPClient,
			Logger:         logger,
			FailureLimiter: failureLimiter,
		},
		portalOpts...,
	)
	if err != nil {
		return serverRuntime{}, prodRuntimeRefs{}, fmt.Errorf("init portal handler: %w", err)
	}

	davHandler := dav.NewHandler(
		cfg.PublicURL,
		locks,
		authz.NewMountResolverWithQuota(localStore, db, cfg.Shares, quotaMgr, cfg.DefaultQuota),
		logger,
	)
	cappedDAV := auth.PrincipalConcurrencyLimit(auth.DefaultPrincipalConcurrency, auth.DefaultPrincipalConcurrencyWait)(davHandler)
	rateLimitedDAV := auth.PrincipalRateLimit(auth.DefaultPrincipalRateLimit, auth.DefaultPrincipalRateLimitWindow)(cappedDAV)
	protectedDAV := auth.Middleware(
		cfg.PublicURL,
		appPasswords,
		logger,
		auth.WithAuthFailureLimiter(failureLimiter),
		auth.WithAuthMetrics(metrics),
	)(rateLimitedDAV)

	opts := []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithReadyCheck("storage", storage.HealthCheck),
		server.WithReadyCheck("sqlite", db.Ping),
		server.WithIPRateLimit(server.DefaultIPRateLimit, server.DefaultIPRateLimitWindow),
		server.WithProtectedResourceMetadata(auth.ProtectedResourceMetadataHandler(cfg.PublicURL)),
		server.WithAuthorizationServerMetadata(auth.AuthorizationServerMetadataHandler(cfg.PublicURL)),
		server.WithAccountHandler(portal),
		server.WithDAVHandler(protectedDAV),
	}
	if metrics != nil {
		opts = append(opts, server.WithMetrics(metrics))
	}

	workers := []func(context.Context){
		oidcSvc.Run,
		revalidator.Run,
		epochWatcher.Run,
		func(ctx context.Context) {
			auth.RunOAuthJanitor(ctx, db, time.Now, logger)
		},
		storage.NewQuotaLimitWatcher(db, quotaMgr, cfg.DefaultQuota, logger).Run,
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
		shutdownHooks: []func(context.Context) error{db.FlushCounters},
	}, prodRuntimeRefs{
		portal:       portal,
		oidcSvc:      oidcSvc,
		appPasswords: appPasswords,
	}, nil
}
