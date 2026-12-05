package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/abraham/davd/migrations"
)

// OpenMode controls how OpenSQLite validates or applies schema migrations on open.
type OpenMode int

const (
	// OpenModeBootstrap bootstraps a brand-new database (when davd.db does not exist)
	// and requires any existing database to match the binary's exact target schema version.
	OpenModeBootstrap OpenMode = iota
	// OpenModeStrict requires an existing database matching the exact target schema version.
	// It never creates or migrates the database.
	OpenModeStrict
	// OpenModeMigrate applies pending forward migrations (creating a brand-new database if absent)
	// before opening the store. Databases newer than the binary still fail closed.
	OpenModeMigrate
)

var (
	// ErrDatabaseNotFound is returned when an expected davd.db file does not exist.
	ErrDatabaseNotFound = errors.New("store: database does not exist")
	// ErrDatabaseCorrupt is returned when davd.db is empty (0 bytes) or fails SQLite integrity checks.
	ErrDatabaseCorrupt = errors.New("store: database file is empty or corrupt")
	// ErrDatabaseUninitialized is returned when an existing non-empty davd.db lacks goose_db_version.
	ErrDatabaseUninitialized = errors.New("store: existing database is not initialized")
	// ErrMigrationRequired is returned when an existing database is behind the binary's schema version.
	ErrMigrationRequired = errors.New("store: database schema migration required")
	// ErrSchemaNewerThanBinary is returned when a database has a schema version newer than this binary.
	ErrSchemaNewerThanBinary = errors.New("store: database schema is newer than this davd binary")
	// ErrMigrationHistoryInvalid is returned when goose_db_version has gaps or unknown versions.
	ErrMigrationHistoryInvalid = errors.New("store: database migration history is inconsistent")
)

// SchemaMismatchError provides structured version details when schema validation fails closed.
type SchemaMismatchError struct {
	Sentinel          error
	CurrentVersion    int64
	TargetVersion     int64
	PendingMigrations int
	UnknownVersions   []int64
	MissingVersions   []int64
}

func (e *SchemaMismatchError) Error() string {
	switch {
	case errors.Is(e.Sentinel, ErrMigrationRequired):
		return fmt.Errorf(
			"%w: db_version=%d binary_version=%d pending=%d",
			e.Sentinel, e.CurrentVersion, e.TargetVersion, e.PendingMigrations,
		).Error()
	case errors.Is(e.Sentinel, ErrSchemaNewerThanBinary):
		return fmt.Errorf(
			"%w: db_version=%d binary_version=%d",
			e.Sentinel, e.CurrentVersion, e.TargetVersion,
		).Error()
	default:
		return fmt.Errorf(
			"%w: db_version=%d binary_version=%d missing=%v unknown=%v",
			e.Sentinel, e.CurrentVersion, e.TargetVersion, e.MissingVersions, e.UnknownVersions,
		).Error()
	}
}

func (e *SchemaMismatchError) Unwrap() error {
	return e.Sentinel
}

// MigrationState describes the state of a single migration version.
type MigrationState string

const (
	MigrationStateApplied MigrationState = "applied"
	MigrationStatePending MigrationState = "pending"
	MigrationStateUnknown MigrationState = "unknown"
)

// MigrationEntry describes one migration version in SchemaStatus.
type MigrationEntry struct {
	Version   int64
	Name      string
	State     MigrationState
	AppliedAt string
}

// SchemaStatus summarizes the database's applied migrations relative to the binary's embedded migrations.
type SchemaStatus struct {
	Exists          bool
	CurrentVersion  int64
	TargetVersion   int64
	PendingCount    int
	UnknownVersions []int64
	MissingVersions []int64
	Migrations      []MigrationEntry
}

// IsUpToDate reports whether the database exists and matches every embedded migration exactly.
func (s *SchemaStatus) IsUpToDate() bool {
	return s.Exists &&
		s.CurrentVersion == s.TargetVersion &&
		s.PendingCount == 0 &&
		len(s.UnknownVersions) == 0 &&
		len(s.MissingVersions) == 0
}

// HasInconsistentHistory reports whether goose_db_version contains unknown versions or skipped gaps.
func (s *SchemaStatus) HasInconsistentHistory() bool {
	return len(s.UnknownVersions) > 0 || len(s.MissingVersions) > 0
}

// IsNewerThanBinary reports whether the database has an applied version higher than TargetVersion.
func (s *SchemaStatus) IsNewerThanBinary() bool {
	return s.CurrentVersion > s.TargetVersion
}

// MigrationReport describes the outcome of MigrateUp.
type MigrationReport struct {
	FromVersion     int64
	ToVersion       int64
	AppliedCount    int
	AppliedVersions []int64
	Bootstrapped    bool
	Duration        time.Duration
}

type expectedMigration struct {
	version int64
	name    string
}

// TargetSchemaVersion returns the highest migration version embedded in migrations.FS.
func TargetSchemaVersion() (int64, error) {
	list, err := collectExpectedMigrations(migrations.FS, nil)
	if err != nil {
		return 0, err
	}
	if len(list) == 0 {
		return 0, nil
	}
	return list[len(list)-1].version, nil
}

// InspectSchema inspects dbPath strictly read-only without creating davd.db or goose_db_version
// and without enabling WAL mode.
func InspectSchema(ctx context.Context, dbPath string, opts ...Option) (*SchemaStatus, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: database path must not be empty", ErrInvalidInput)
	}
	cfg := defaultSQLiteOptions()
	for _, opt := range opts {
		opt(&cfg)
	}

	expected, err := collectExpectedMigrations(cfg.migrationsFS, cfg.goMigrations)
	if err != nil {
		return nil, fmt.Errorf("collect embedded migrations: %w", err)
	}
	var target int64
	if len(expected) > 0 {
		target = expected[len(expected)-1].version
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}

	fi, statErr := os.Stat(absPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			entries := make([]MigrationEntry, 0, len(expected))
			for _, m := range expected {
				entries = append(entries, MigrationEntry{
					Version: m.version,
					Name:    m.name,
					State:   MigrationStatePending,
				})
			}
			return &SchemaStatus{
				Exists:        false,
				TargetVersion: target,
				PendingCount:  len(expected),
				Migrations:    entries,
			}, nil
		}
		return nil, fmt.Errorf("stat database %q: %w", absPath, statErr)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is a directory", ErrDatabaseCorrupt, absPath)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("%w: %q is empty (0 bytes)", ErrDatabaseCorrupt, absPath)
	}

	db, err := sql.Open("sqlite", sqliteReadOnlyRawDSN(absPath))
	if err != nil {
		return nil, fmt.Errorf("open read-only sqlite %q: %w", absPath, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	var tableName string
	err = db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'goose_db_version'`).Scan(&tableName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %q has no goose_db_version table", ErrDatabaseUninitialized, absPath)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: query schema metadata in %q: %w", ErrDatabaseCorrupt, absPath, err)
	}

	applied, err := readAppliedVersions(ctx, db)
	if err != nil {
		return nil, err
	}

	return buildSchemaStatus(expected, target, applied), nil
}

// MigrateUp validates dbPath, checks PRAGMA quick_check on existing databases, applies all
// pending forward migrations via goose, verifies PRAGMA foreign_key_check, and truncates WAL.
func MigrateUp(ctx context.Context, dbPath string, opts ...Option) (*MigrationReport, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: database path must not be empty", ErrInvalidInput)
	}
	cfg := defaultSQLiteOptions()
	for _, opt := range opts {
		opt(&cfg)
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}

	status, err := InspectSchema(ctx, absPath, opts...)
	if err != nil {
		return nil, err
	}
	if status.IsNewerThanBinary() {
		return nil, newSchemaMismatchError(ErrSchemaNewerThanBinary, status)
	}
	if status.HasInconsistentHistory() {
		return nil, newSchemaMismatchError(ErrMigrationHistoryInvalid, status)
	}
	if status.IsUpToDate() {
		return &MigrationReport{
			FromVersion: status.CurrentVersion,
			ToVersion:   status.TargetVersion,
		}, nil
	}

	start := time.Now()
	writer, err := openWriterDB(ctx, absPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = writer.Close() }()

	if status.Exists {
		if err := runQuickCheck(ctx, writer); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDatabaseCorrupt, err)
		}
	}

	provider, err := newGooseProvider(writer, cfg.migrationsFS, cfg.goMigrations)
	if err != nil {
		return nil, fmt.Errorf("init migrations provider: %w", err)
	}
	results, err := provider.Up(ctx)
	if err != nil {
		return nil, fmt.Errorf("apply migrations: %w", err)
	}

	if err := runForeignKeyCheck(ctx, writer); err != nil {
		return nil, err
	}
	if err := runWALCheckpointTruncate(ctx, writer); err != nil {
		return nil, err
	}

	appliedVersions := make([]int64, 0, len(results))
	for _, r := range results {
		if r != nil && r.Source != nil {
			appliedVersions = append(appliedVersions, r.Source.Version)
		}
	}

	return &MigrationReport{
		FromVersion:     status.CurrentVersion,
		ToVersion:       status.TargetVersion,
		AppliedCount:    len(appliedVersions),
		AppliedVersions: appliedVersions,
		Bootstrapped:    !status.Exists,
		Duration:        time.Since(start),
	}, nil
}

// BackupSQLiteRaw writes a consistent standalone SQLite snapshot from srcDBPath to destDBPath
// using VACUUM INTO over a read-only connection (OpenModeRaw: mode=ro, busy_timeout=5000,
// without enabling WAL mode or applying migrations).
func BackupSQLiteRaw(ctx context.Context, srcDBPath, destDBPath string) error {
	if strings.TrimSpace(srcDBPath) == "" || strings.TrimSpace(destDBPath) == "" {
		return fmt.Errorf("%w: source and destination backup paths are required", ErrInvalidInput)
	}
	absSrc, err := filepath.Abs(srcDBPath)
	if err != nil {
		return fmt.Errorf("resolve source db path %q: %w", srcDBPath, err)
	}
	absDest, err := filepath.Abs(destDBPath)
	if err != nil {
		return fmt.Errorf("resolve backup destination %q: %w", destDBPath, err)
	}

	fi, err := os.Stat(absSrc)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrDatabaseNotFound, absSrc)
		}
		return fmt.Errorf("stat source db %q: %w", absSrc, err)
	}
	if fi.IsDir() || fi.Size() == 0 {
		return fmt.Errorf("%w: %q is empty or not a regular database file", ErrDatabaseCorrupt, absSrc)
	}
	if _, err := os.Stat(absDest); err == nil {
		return fmt.Errorf("%w: backup destination %q already exists", ErrAlreadyExists, absDest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat backup destination %q: %w", absDest, err)
	}

	db, err := sql.Open("sqlite", sqliteReadOnlyRawDSN(absSrc))
	if err != nil {
		return fmt.Errorf("open source sqlite %q: %w", absSrc, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, absDest); err != nil {
		_ = os.Remove(absDest)
		return fmt.Errorf("sqlite VACUUM INTO %q: %w", absDest, err)
	}
	if err := os.Chmod(absDest, 0o600); err != nil {
		return fmt.Errorf("chmod backup %q: %w", absDest, err)
	}
	return nil
}

// VerifySQLiteIntegrity validates dbPath with PRAGMA integrity_check and returns its SchemaStatus.
func VerifySQLiteIntegrity(ctx context.Context, dbPath string, opts ...Option) (*SchemaStatus, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: database path must not be empty", ErrInvalidInput)
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrDatabaseNotFound, absPath)
		}
		return nil, fmt.Errorf("stat db %q: %w", absPath, err)
	}
	if fi.IsDir() || fi.Size() == 0 {
		return nil, fmt.Errorf("%w: %q is empty or not a regular file", ErrDatabaseCorrupt, absPath)
	}

	db, err := sql.Open("sqlite", sqliteReadOnlyRawDSN(absPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q for integrity check: %w", absPath, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	if err := runIntegrityCheck(ctx, db); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDatabaseCorrupt, err)
	}

	return InspectSchema(ctx, absPath, opts...)
}

func sqliteReadOnlyRawDSN(absPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(absPath),
	}
	q := url.Values{}
	q.Add("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return u.String()
}

func openWriterDB(ctx context.Context, absPath string) (*sql.DB, error) {
	writerDSN := sqliteDSN(absPath, false)
	writer, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer %q: %w", absPath, err)
	}
	// Single-writer connection prevents SQLITE_BUSY write contention under concurrency (§4.4).
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	writer.SetConnMaxLifetime(0)

	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("ping sqlite writer: %w", err)
	}

	var journalMode string
	if err := writer.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journalMode); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("enable WAL mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		_ = writer.Close()
		return nil, fmt.Errorf("expected sqlite journal_mode=wal, got %q", journalMode)
	}
	return writer, nil
}

func newGooseProvider(writer *sql.DB, fsys fs.FS, goMigrations []*goose.Migration) (*goose.Provider, error) {
	providerOpts := []goose.ProviderOption{
		goose.WithDisableGlobalRegistry(true),
	}
	if len(goMigrations) > 0 {
		providerOpts = append(providerOpts, goose.WithGoMigrations(goMigrations...))
	}
	return goose.NewProvider(goose.DialectSQLite3, writer, fsys, providerOpts...)
}

func collectExpectedMigrations(fsys fs.FS, goMigrations []*goose.Migration) ([]expectedMigration, error) {
	seen := make(map[int64]string)
	var out []expectedMigration

	if fsys != nil {
		entries, err := fs.ReadDir(fsys, ".")
		if err != nil {
			return nil, fmt.Errorf("read migrations fs: %w", err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			v, err := parseMigrationVersion(entry.Name())
			if err != nil {
				return nil, fmt.Errorf("parse migration filename %q: %w", entry.Name(), err)
			}
			if prev, dup := seen[v]; dup {
				return nil, fmt.Errorf("duplicate migration version %d (%q and %q)", v, prev, entry.Name())
			}
			seen[v] = entry.Name()
			out = append(out, expectedMigration{version: v, name: entry.Name()})
		}
	}

	for _, gm := range goMigrations {
		if gm == nil {
			continue
		}
		if prev, dup := seen[gm.Version]; dup {
			return nil, fmt.Errorf("duplicate migration version %d (%q and go migration)", gm.Version, prev)
		}
		name := gm.Source
		if name == "" {
			name = fmt.Sprintf("%05d_go_migration", gm.Version)
		}
		seen[gm.Version] = name
		out = append(out, expectedMigration{version: gm.Version, name: name})
	}

	slices.SortFunc(out, func(a, b expectedMigration) int {
		if a.version < b.version {
			return -1
		}
		if a.version > b.version {
			return 1
		}
		return 0
	})
	return out, nil
}

func parseMigrationVersion(name string) (int64, error) {
	prefix, _, ok := strings.Cut(name, "_")
	if !ok || prefix == "" {
		return 0, fmt.Errorf("expected NNNNN_name.sql")
	}
	v, err := strconv.ParseInt(prefix, 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid positive version prefix %q", prefix)
	}
	return v, nil
}

func readAppliedVersions(ctx context.Context, db *sql.DB) (map[int64]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT version_id, is_applied, COALESCE(CAST(tstamp AS TEXT), '') FROM goose_db_version ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("%w: read goose_db_version: %w", ErrDatabaseCorrupt, err)
	}
	defer rows.Close()

	applied := make(map[int64]string)
	for rows.Next() {
		var (
			versionID int64
			isApplied int
			tstamp    string
		)
		if err := rows.Scan(&versionID, &isApplied, &tstamp); err != nil {
			return nil, fmt.Errorf("%w: scan goose_db_version: %w", ErrDatabaseCorrupt, err)
		}
		if versionID == 0 {
			continue
		}
		if isApplied != 0 {
			applied[versionID] = tstamp
		} else {
			delete(applied, versionID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate goose_db_version: %w", ErrDatabaseCorrupt, err)
	}
	return applied, nil
}

func buildSchemaStatus(expected []expectedMigration, target int64, applied map[int64]string) *SchemaStatus {
	expectedByVer := make(map[int64]expectedMigration, len(expected))
	for _, m := range expected {
		expectedByVer[m.version] = m
	}

	var current int64
	var unknown []int64
	for v := range applied {
		if v > current {
			current = v
		}
		if _, ok := expectedByVer[v]; !ok {
			unknown = append(unknown, v)
		}
	}
	slices.Sort(unknown)

	var missing []int64
	pending := 0
	entries := make([]MigrationEntry, 0, len(expected)+len(unknown))
	for _, m := range expected {
		if ts, ok := applied[m.version]; ok {
			entries = append(entries, MigrationEntry{
				Version:   m.version,
				Name:      m.name,
				State:     MigrationStateApplied,
				AppliedAt: ts,
			})
			continue
		}
		if m.version < current {
			missing = append(missing, m.version)
		} else {
			pending++
		}
		entries = append(entries, MigrationEntry{
			Version: m.version,
			Name:    m.name,
			State:   MigrationStatePending,
		})
	}
	for _, v := range unknown {
		entries = append(entries, MigrationEntry{
			Version:   v,
			Name:      "(unknown)",
			State:     MigrationStateUnknown,
			AppliedAt: applied[v],
		})
	}
	slices.SortFunc(entries, func(a, b MigrationEntry) int {
		if a.Version < b.Version {
			return -1
		}
		if a.Version > b.Version {
			return 1
		}
		return 0
	})

	return &SchemaStatus{
		Exists:          true,
		CurrentVersion:  current,
		TargetVersion:   target,
		PendingCount:    pending,
		UnknownVersions: unknown,
		MissingVersions: missing,
		Migrations:      entries,
	}
}

func newSchemaMismatchError(sentinel error, status *SchemaStatus) error {
	return &SchemaMismatchError{
		Sentinel:          sentinel,
		CurrentVersion:    status.CurrentVersion,
		TargetVersion:     status.TargetVersion,
		PendingMigrations: status.PendingCount,
		UnknownVersions:   slices.Clone(status.UnknownVersions),
		MissingVersions:   slices.Clone(status.MissingVersions),
	}
}

func runQuickCheck(ctx context.Context, db *sql.DB) error {
	return runCheckPragma(ctx, db, `PRAGMA quick_check`)
}

func runIntegrityCheck(ctx context.Context, db *sql.DB) error {
	return runCheckPragma(ctx, db, `PRAGMA integrity_check`)
}

func runCheckPragma(ctx context.Context, db *sql.DB, pragma string) error {
	rows, err := db.QueryContext(ctx, pragma)
	if err != nil {
		return fmt.Errorf("%s: %w", pragma, err)
	}
	defer rows.Close()

	var issues []string
	rowCount := 0
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return fmt.Errorf("scan %s: %w", pragma, err)
		}
		rowCount++
		if !strings.EqualFold(msg, "ok") {
			issues = append(issues, msg)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate %s: %w", pragma, err)
	}
	if rowCount == 0 {
		return fmt.Errorf("%s returned no rows", pragma)
	}
	if len(issues) > 0 {
		return fmt.Errorf("%s failed: %s", pragma, strings.Join(issues, "; "))
	}
	return nil
}

func runForeignKeyCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("PRAGMA foreign_key_check: %w", err)
	}
	defer rows.Close()

	violations := 0
	for rows.Next() {
		var table, parent string
		var rowID, fkid sql.NullInt64
		if err := rows.Scan(&table, &rowID, &parent, &fkid); err != nil {
			return fmt.Errorf("scan foreign_key_check: %w", err)
		}
		violations++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate foreign_key_check: %w", err)
	}
	if violations > 0 {
		return fmt.Errorf("PRAGMA foreign_key_check found %d violation(s)", violations)
	}
	return nil
}

func runWALCheckpointTruncate(ctx context.Context, db *sql.DB) error {
	var busy, logFrames, checkpointed int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("PRAGMA wal_checkpoint(TRUNCATE): %w", err)
	}
	return nil
}
