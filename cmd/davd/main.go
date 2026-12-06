package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

const (
	healthcheckTimeout = 5 * time.Second

	// exitConfig (EX_CONFIG from sysexits.h) signals an invalid configuration so
	// supervisors can skip restarts that can never succeed.
	exitConfig = 78
)

type serverRuntime struct {
	options       []server.Option
	metricsServer *server.MetricsServer
	workers       []func(context.Context)
	// shutdownHooks run after HTTP drain and background workers have stopped, so
	// no late counter update is lost.
	shutdownHooks []func(context.Context) error
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return run(ctx, os.Args[1:], os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "healthcheck":
			return runHealthcheck(ctx, args[1:], stderr)
		case "version":
			return runVersion(args[1:], stdout, stderr)
		case "admin":
			return runAdmin(ctx, args[1:], stdout, stderr)
		default:
			fmt.Fprintf(stderr, "unknown subcommand %q\nusage: davd [--config PATH] [--auto-migrate] | davd version | davd healthcheck [--config PATH] [--ready] | davd admin ...\n", args[0])
			return 2
		}
	}
	return runServe(ctx, args, stdout, stderr)
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultConfigPath, "path to YAML configuration file")
	autoMigrateFlag := fs.Bool("auto-migrate", false, "apply pending forward migrations on startup before serving")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	logger := newLogger(stdout, nil)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		return exitConfig
	}
	logger = newLogger(stdout, cfg)
	for _, w := range cfg.Warnings {
		logger.Warn("configuration warning", "warning", w)
	}

	// Acquire exclusive data_dir lock before localStore.Init() so a second server
	// instance can never delete in-flight staged uploads in .davd-tmp.
	dataLock, err := storage.AcquireDataDirLock(cfg.DataDir, "serve", buildinfo.Version)
	if err != nil {
		logger.Error("failed to acquire data directory lock", "data_dir", cfg.DataDir, "error", err)
		return 1
	}
	defer func() {
		if relErr := dataLock.Release(); relErr != nil {
			logger.Warn("failed to release data directory lock", "error", relErr)
		}
	}()

	fmtStatus, err := storage.InspectFormat(cfg.DataDir)
	if err != nil {
		logger.Error("failed to inspect storage format", "data_dir", cfg.DataDir, "error", err)
		return 1
	}
	if fmtStatus.Version > fmtStatus.Target {
		logger.Error("storage format is newer than this davd binary",
			"storage_format", fmtStatus.Version,
			"binary_storage_format", fmtStatus.Target,
		)
		return 1
	}

	localStore := storage.NewLocalStore(cfg.DataDir)
	orphansRemoved, err := localStore.Init()
	if err != nil {
		logger.Error("failed to initialize storage", "data_dir", cfg.DataDir, "error", err)
		return 1
	}
	if orphansRemoved > 0 {
		logger.Info("cleaned up orphaned staging files", "count", orphansRemoved)
	}

	masterKey, generated, err := auth.LoadOrCreateMasterKey(cfg.DataDir)
	if err != nil {
		logger.Error("failed to load or generate master key", "data_dir", cfg.DataDir, "error", err)
		return 1
	}
	if generated {
		logger.Info("generated new master key", "path", filepath.Join(cfg.DataDir, auth.MasterKeyFilename))
	}
	if masterKey.Previous != nil {
		logger.Warn("previous master key retained for a routine rotation; finish it with 'davd admin rotate-key --drop-previous'",
			"key_fingerprint", masterKey.Fingerprint(),
			"previous_key_fingerprint", masterKey.Previous.Fingerprint(),
		)
	}

	dbPath := filepath.Join(cfg.DataDir, "davd.db")
	autoMigrate := cfg.AutoMigrate || *autoMigrateFlag

	var db *store.SQLiteStore
	if autoMigrate {
		res, migErr := runUpgradeMigrations(ctx, cfg.DataDir, dbPath)
		if migErr != nil {
			logStoreOpenError(logger, dbPath, *configPath, migErr)
			return 1
		}
		if !res.SQLiteReport.Bootstrapped && (res.SQLiteReport.AppliedCount > 0 || res.StorageChanged) {
			audit.Log(ctx, logger, audit.EventAutoMigrateUp,
				"from_version", res.SQLiteReport.FromVersion,
				"to_version", res.SQLiteReport.ToVersion,
				"applied_count", res.SQLiteReport.AppliedCount,
				"from_storage_format", res.FromStorageFormat,
				"to_storage_format", res.ToStorageFormat,
				"duration_ms", res.SQLiteReport.Duration.Milliseconds(),
			)
		}
		db, err = store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict), store.WithLogger(logger))
		if err != nil {
			logStoreOpenError(logger, dbPath, *configPath, err)
			return 1
		}
	} else {
		if fmtStatus.Exists && fmtStatus.Version < fmtStatus.Target {
			logger.Error("storage format migration required",
				"storage_format", fmtStatus.Version,
				"binary_storage_format", fmtStatus.Target,
				"remediation", fmt.Sprintf("stop davd, back up data_dir, then run 'davd admin migrate up --config %s'", *configPath),
			)
			return 1
		}
		db, err = store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeBootstrap), store.WithLogger(logger))
		if err != nil {
			logStoreOpenError(logger, dbPath, *configPath, err)
			return 1
		}
		if db.Bootstrapped() {
			if err := storage.WriteFormat(cfg.DataDir, storage.CurrentFormatVersion); err != nil {
				_ = db.Close()
				logger.Error("failed to write storage format marker", "data_dir", cfg.DataDir, "error", err)
				return 1
			}
		}
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			logger.Warn("failed to close sqlite store", "error", closeErr)
		}
	}()

	rt, err := buildServerRuntime(ctx, cfg, localStore, db, masterKey, logger)
	if err != nil {
		logger.Error("failed to initialize server runtime", "error", err)
		return 1
	}
	srv := server.New(cfg, logger, rt.options...)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var bgWG sync.WaitGroup
	// Re-emit `davd admin` audit events persisted in audit_events (OBSERVABILITY.md §3.6).
	bgWG.Go(func() {
		audit.RunRelay(runCtx, db, logger, auth.AuthEpochPollInterval)
	})
	for _, worker := range rt.workers {
		bgWG.Go(func() {
			worker(runCtx)
		})
	}

	srvCount := 1
	if rt.metricsServer != nil {
		srvCount = 2
	}
	errCh := make(chan error, srvCount)

	var srvWG sync.WaitGroup
	srvWG.Go(func() {
		defer cancelRun()
		errCh <- srv.Run(runCtx)
	})
	if rt.metricsServer != nil {
		ms := rt.metricsServer
		srvWG.Go(func() {
			defer cancelRun()
			errCh <- ms.Run(runCtx)
		})
	}

	srvWG.Wait()
	cancelRun()
	bgWG.Wait()
	close(errCh)

	var errs []error
	for err := range errCh {
		if err != nil {
			errs = append(errs, err)
		}
	}
	// Fresh context: the drain deadline may already have expired.
	hookCtx, cancelHooks := context.WithTimeout(context.Background(), server.ShutdownHookTimeout)
	for _, hook := range rt.shutdownHooks {
		if err := hook(hookCtx); err != nil {
			errs = append(errs, fmt.Errorf("shutdown hook: %w", err))
		}
	}
	cancelHooks()
	if err := errors.Join(errs...); err != nil {
		logger.Error("server exited with error", "error", err)
		return 1
	}
	logger.Info("davd stopped cleanly")
	return 0
}

func runHealthcheck(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultConfigPath, "path to YAML configuration file")
	ready := fs.Bool("ready", false, "probe /readyz (readiness) instead of /healthz (liveness)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	explicitConfig := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicitConfig = true
		}
	})

	listenAddr := config.DefaultListen
	if explicitConfig {
		cfg, err := config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "healthcheck: %v\n", err)
			return 1
		}
		listenAddr = cfg.Listen
	} else if _, err := os.Stat(*configPath); err == nil {
		cfg, err := config.Load(*configPath)
		if err != nil {
			fmt.Fprintf(stderr, "healthcheck: %v\n", err)
			return 1
		}
		listenAddr = cfg.Listen
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "healthcheck: stat %q: %v\n", *configPath, err)
		return 1
	}

	probePath := "/healthz"
	if *ready {
		probePath = "/readyz"
	}
	if err := probeHealth(ctx, listenAddr, probePath); err != nil {
		fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	return 0
}

// probeHealth issues a direct GET with no forwarding headers, which the server
// requires before answering health endpoints.
func probeHealth(ctx context.Context, listen, path string) error {
	network, addr, err := config.ParseListen(listen)
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()

	var (
		client    *http.Client
		targetURL string
	)

	switch network {
	case "unix":
		transport := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: healthcheckTimeout}).DialContext(ctx, "unix", addr)
			},
		}
		defer transport.CloseIdleConnections()
		client = &http.Client{
			Timeout:   healthcheckTimeout,
			Transport: transport,
		}
		targetURL = "http://localhost" + path
	case "tcp":
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return err
		}
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		client = &http.Client{Timeout: healthcheckTimeout}
		targetURL = "http://" + net.JoinHostPort(host, port) + path
	default:
		return fmt.Errorf("unsupported listen network %q", network)
	}

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, targetURL)
	}
	return nil
}

func logStoreOpenError(logger *slog.Logger, dbPath, configPath string, err error) {
	if mismatch, ok := errors.AsType[*store.SchemaMismatchError](err); ok {
		switch {
		case errors.Is(err, store.ErrMigrationRequired):
			logger.Error("database schema migration required",
				"db_version", mismatch.CurrentVersion,
				"binary_version", mismatch.TargetVersion,
				"pending_migrations", mismatch.PendingMigrations,
				"remediation", fmt.Sprintf("stop davd, back up data_dir, then run 'davd admin migrate up --config %s'", configPath),
			)
			return
		case errors.Is(err, store.ErrSchemaNewerThanBinary):
			logger.Error("database schema is newer than this davd binary",
				"db_version", mismatch.CurrentVersion,
				"binary_version", mismatch.TargetVersion,
				"remediation", fmt.Sprintf("upgrade davd to a release supporting schema v%d, or restore a pre-upgrade backup for schema v%d", mismatch.CurrentVersion, mismatch.TargetVersion),
			)
			return
		default:
			logger.Error("database migration history is inconsistent",
				"db_version", mismatch.CurrentVersion,
				"binary_version", mismatch.TargetVersion,
				"missing_versions", mismatch.MissingVersions,
				"unknown_versions", mismatch.UnknownVersions,
			)
			return
		}
	}
	logger.Error("failed to open sqlite store", "path", dbPath, "error", err)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
