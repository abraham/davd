package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"text/tabwriter"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

const exitCodeMigrationsPending = 3

func runAdminMigrate(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAdminUsage(stderr)
		return 2
	}
	action := args[0]
	switch action {
	case "status":
		return runAdminMigrateStatus(ctx, defaultCfg, args[1:], stdout, stderr)
	case "up":
		return runAdminMigrateUp(ctx, defaultCfg, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown migrate subcommand %q\n", action)
		printAdminUsage(stderr)
		return 2
	}
}

func runAdminMigrateStatus(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin migrate status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	checkOnly := fs.Bool("check", false, "exit 3 if pending migrations exist")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: davd admin migrate status [--config PATH] [--check]")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "migrate status: %v\n", err)
		return 1
	}

	fmtStatus, err := storage.InspectFormat(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "migrate status: %v\n", err)
		return 1
	}

	dbPath := filepath.Join(cfg.DataDir, "davd.db")
	st, err := store.InspectSchema(ctx, dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "migrate status: %v\n", err)
		return 1
	}

	if !st.Exists {
		fmt.Fprintf(stdout, "database: not initialized (0 / %d)\n", st.TargetVersion)
	} else {
		fmt.Fprintf(stdout, "database: v%d (target: v%d, pending: %d)\n", st.CurrentVersion, st.TargetVersion, st.PendingCount)
	}
	if fmtStatus.Exists {
		fmt.Fprintf(stdout, "storage_format: v%d (target: v%d)\n", fmtStatus.Version, fmtStatus.Target)
	} else {
		fmt.Fprintf(stdout, "storage_format: implicit v%d (target: v%d, marker not written)\n", fmtStatus.Version, fmtStatus.Target)
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tNAME\tSTATE\tAPPLIED_AT")
	for _, m := range st.Migrations {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", m.Version, m.Name, m.State, m.AppliedAt)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintf(stderr, "write output: %v\n", err)
		return 1
	}

	if fmtStatus.Version > fmtStatus.Target {
		fmt.Fprintf(stderr, "storage format v%d is newer than this binary (v%d)\n", fmtStatus.Version, fmtStatus.Target)
		return 1
	}
	if st.IsNewerThanBinary() {
		fmt.Fprintf(stderr, "database schema v%d is newer than this binary (v%d)\n", st.CurrentVersion, st.TargetVersion)
		return 1
	}
	if st.HasInconsistentHistory() {
		fmt.Fprintf(stderr, "database migration history is inconsistent (missing=%v, unknown=%v)\n", st.MissingVersions, st.UnknownVersions)
		return 1
	}

	hasPending := !st.Exists || st.PendingCount > 0 || fmtStatus.Version < fmtStatus.Target
	if *checkOnly && hasPending {
		return exitCodeMigrationsPending
	}
	return 0
}

type migrationRunResult struct {
	SQLiteReport      *store.MigrationReport
	FromStorageFormat int
	ToStorageFormat   int
	StorageChanged    bool
}

func runUpgradeMigrations(ctx context.Context, dataDir, dbPath string) (*migrationRunResult, error) {
	fmtStatus, err := storage.InspectFormat(dataDir)
	if err != nil {
		return nil, err
	}
	if fmtStatus.Version > fmtStatus.Target {
		return nil, fmt.Errorf(
			"%w (on-disk v%d, binary supports v%d)",
			storage.ErrFormatTooNew, fmtStatus.Version, fmtStatus.Target,
		)
	}

	// Step 1: SQLite migrations first (transactional, quick_check, foreign_key_check, WAL truncate).
	rep, err := store.MigrateUp(ctx, dbPath)
	if err != nil {
		return nil, err
	}

	// Step 2: Storage format migrations and atomic davd.format marker update.
	fromFmt, toFmt, fmtChanged, err := storage.MigrateFormat(ctx, dataDir)
	if err != nil {
		return nil, err
	}

	return &migrationRunResult{
		SQLiteReport:      rep,
		FromStorageFormat: fromFmt,
		ToStorageFormat:   toFmt,
		StorageChanged:    fmtChanged,
	}, nil
}

func runAdminMigrateUp(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin migrate up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: davd admin migrate up [--config PATH]")
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "migrate up: %v\n", err)
		return 1
	}

	lock, err := storage.AcquireDataDirLock(cfg.DataDir, "migrate up", buildinfo.Version)
	if err != nil {
		fmt.Fprintf(stderr, "migrate up: %v\n", err)
		return 1
	}
	defer func() {
		if relErr := lock.Release(); relErr != nil {
			fmt.Fprintf(stderr, "release lock: %v\n", relErr)
		}
	}()

	dbPath := filepath.Join(cfg.DataDir, "davd.db")
	res, err := runUpgradeMigrations(ctx, cfg.DataDir, dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "migrate up: %v\n", err)
		return 1
	}

	if res.SQLiteReport.AppliedCount == 0 && !res.StorageChanged {
		fmt.Fprintf(stdout, "schema and storage format already up to date (schema v%d, storage format v%d)\n",
			res.SQLiteReport.ToVersion, res.ToStorageFormat)
		return 0
	}

	auditLog := newLogger(stderr)
	audit.Log(ctx, auditLog, audit.EventAdminMigrateUp,
		"from_version", res.SQLiteReport.FromVersion,
		"to_version", res.SQLiteReport.ToVersion,
		"applied_count", res.SQLiteReport.AppliedCount,
		"from_storage_format", res.FromStorageFormat,
		"to_storage_format", res.ToStorageFormat,
		"duration_ms", res.SQLiteReport.Duration.Milliseconds(),
	)
	fmt.Fprintf(stdout, "migrated schema v%d -> v%d (%d applied), storage format v%d -> v%d\n",
		res.SQLiteReport.FromVersion, res.SQLiteReport.ToVersion, res.SQLiteReport.AppliedCount,
		res.FromStorageFormat, res.ToStorageFormat)
	return 0
}
