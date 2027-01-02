package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/abraham/davd/migrations"
)

const (
	// DefaultFlushInterval batches hot-path counter writes at most once per minute per row (§4.4).
	DefaultFlushInterval = time.Minute
	flushShutdownTimeout = 5 * time.Second
)

// Option configures a SQLiteStore or migration helper.
type Option func(*sqliteOptions)

type sqliteOptions struct {
	flushInterval time.Duration
	logger        *slog.Logger
	openMode      OpenMode
	migrationsFS  fs.FS
	goMigrations  []*goose.Migration
}

func defaultSQLiteOptions() sqliteOptions {
	return sqliteOptions{
		flushInterval: DefaultFlushInterval,
		logger:        slog.Default(),
		openMode:      OpenModeBootstrap,
		migrationsFS:  migrations.FS,
	}
}

// WithFlushInterval overrides the background batched counter flush interval (primarily for tests).
func WithFlushInterval(d time.Duration) Option {
	return func(o *sqliteOptions) {
		o.flushInterval = d
	}
}

// WithLogger sets the logger used for background counter flush errors.
func WithLogger(l *slog.Logger) Option {
	return func(o *sqliteOptions) {
		o.logger = l
	}
}

// WithOpenMode sets the migration/validation mode used by OpenSQLite.
func WithOpenMode(mode OpenMode) Option {
	return func(o *sqliteOptions) {
		o.openMode = mode
	}
}

// WithMigrationsFS overrides the SQL migration filesystem (primarily for tests).
func WithMigrationsFS(fsys fs.FS) Option {
	return func(o *sqliteOptions) {
		o.migrationsFS = fsys
	}
}

// WithGoMigrations registers transactional Go data migrations alongside SQL migrations.
func WithGoMigrations(ms ...*goose.Migration) Option {
	return func(o *sqliteOptions) {
		o.goMigrations = append(o.goMigrations, ms...)
	}
}

// SQLiteStore implements Store backed by modernc.org/sqlite in WAL mode with
// a single writer connection, a separate read pool, and coalesced batched counter flushes.
type SQLiteStore struct {
	writer       *sql.DB
	reader       *sql.DB
	logger       *slog.Logger
	bootstrapped bool

	counterMu  sync.Mutex
	userSeen   map[string]int64
	tokenUsed  map[string]int64
	userBytes  map[string]int64
	shareBytes map[string]int64
	flushMu    sync.Mutex // serializes FlushCounters calls

	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

var _ Store = (*SQLiteStore)(nil)

// Bootstrapped reports whether OpenSQLite created and initialized a brand-new database.
func (s *SQLiteStore) Bootstrapped() bool {
	return s.bootstrapped
}

// OpenSQLite opens (or bootstraps, depending on OpenMode) the SQLite database at dbPath,
// enforces schema version checks before serving, opens a separate read pool, and starts
// the background counter flusher.
func OpenSQLite(ctx context.Context, dbPath string, opts ...Option) (*SQLiteStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: database path must not be empty", ErrInvalidInput)
	}
	cfg := defaultSQLiteOptions()
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve db path %q: %w", dbPath, err)
	}

	status, err := InspectSchema(ctx, absPath, opts...)
	if err != nil {
		return nil, err
	}

	bootstrapped := false
	switch cfg.openMode {
	case OpenModeStrict:
		if !status.Exists {
			return nil, fmt.Errorf("%w: %q", ErrDatabaseNotFound, absPath)
		}
		if err := requireExactSchema(status); err != nil {
			return nil, err
		}
	case OpenModeBootstrap:
		if status.Exists {
			if err := requireExactSchema(status); err != nil {
				return nil, err
			}
		} else {
			rep, err := MigrateUp(ctx, absPath, opts...)
			if err != nil {
				return nil, err
			}
			bootstrapped = rep.Bootstrapped
		}
	case OpenModeMigrate:
		rep, err := MigrateUp(ctx, absPath, opts...)
		if err != nil {
			return nil, err
		}
		bootstrapped = rep.Bootstrapped
	default:
		return nil, fmt.Errorf("%w: unknown open mode %d", ErrInvalidInput, cfg.openMode)
	}

	writer, err := openWriterDB(ctx, absPath)
	if err != nil {
		return nil, err
	}

	readerDSN := sqliteDSN(absPath, true)
	reader, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open sqlite reader %q: %w", absPath, err)
	}
	readConns := max(4, runtime.NumCPU())
	reader.SetMaxOpenConns(readConns)
	reader.SetMaxIdleConns(readConns)
	reader.SetConnMaxLifetime(0)

	if err := reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("ping sqlite reader: %w", err)
	}

	s := &SQLiteStore{
		writer:       writer,
		reader:       reader,
		logger:       cfg.logger,
		bootstrapped: bootstrapped,
		userSeen:     make(map[string]int64),
		tokenUsed:    make(map[string]int64),
		userBytes:    make(map[string]int64),
		shareBytes:   make(map[string]int64),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}

	//nolint:gosec // background flusher outlives startup ctx and is stopped via stopCh/doneCh in Close
	go s.flushLoop(cfg.flushInterval)

	return s, nil
}

func requireExactSchema(status *SchemaStatus) error {
	if status.IsNewerThanBinary() {
		return newSchemaMismatchError(ErrSchemaNewerThanBinary, status)
	}
	if status.HasInconsistentHistory() {
		return newSchemaMismatchError(ErrMigrationHistoryInvalid, status)
	}
	if status.CurrentVersion < status.TargetVersion {
		return newSchemaMismatchError(ErrMigrationRequired, status)
	}
	return nil
}

func sqliteDSN(absPath string, readOnly bool) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(absPath),
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(ON)")
	if readOnly {
		q.Add("_pragma", "query_only(ON)")
	} else {
		q.Add("_pragma", "journal_mode(WAL)")
		q.Add("_pragma", "synchronous(NORMAL)")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *SQLiteStore) flushLoop(interval time.Duration) {
	defer close(s.doneCh)
	if interval <= 0 {
		<-s.stopCh
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), flushShutdownTimeout)
			if err := s.FlushCounters(ctx); err != nil {
				s.logger.Warn("failed to flush coalesced counters", "error", err)
			}
			cancel()
		}
	}
}

// Backup flushes pending counters and writes a consistent online SQLite snapshot
// to destDBPath via VACUUM INTO (§4.6). destDBPath must not already exist.
func (s *SQLiteStore) Backup(ctx context.Context, destDBPath string) error {
	if strings.TrimSpace(destDBPath) == "" {
		return fmt.Errorf("%w: backup destination path is required", ErrInvalidInput)
	}
	absDest, err := filepath.Abs(destDBPath)
	if err != nil {
		return fmt.Errorf("resolve backup path %q: %w", destDBPath, err)
	}
	if err := s.FlushCounters(ctx); err != nil {
		return fmt.Errorf("flush counters before backup: %w", err)
	}
	if _, err := s.writer.ExecContext(ctx, `VACUUM INTO ?`, absDest); err != nil {
		return fmt.Errorf("sqlite VACUUM INTO %q: %w", absDest, err)
	}
	return nil
}

// AuthEpoch returns the trigger-maintained auth invalidation counter.
func (s *SQLiteStore) AuthEpoch(ctx context.Context) (int64, error) {
	var epoch int64
	if err := s.reader.QueryRowContext(ctx, `SELECT epoch FROM auth_epoch WHERE id = 1`).Scan(&epoch); err != nil {
		return 0, fmt.Errorf("read auth epoch: %w", err)
	}
	return epoch, nil
}

// QuotaEpoch returns the trigger-maintained quota limit invalidation counter.
func (s *SQLiteStore) QuotaEpoch(ctx context.Context) (int64, error) {
	var epoch int64
	if err := s.reader.QueryRowContext(ctx, `SELECT epoch FROM quota_epoch WHERE id = 1`).Scan(&epoch); err != nil {
		return 0, fmt.Errorf("read quota epoch: %w", err)
	}
	return epoch, nil
}

// Ping verifies both reader and writer SQLite connections are healthy.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	if err := s.reader.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite reader ping: %w", err)
	}
	if err := s.writer.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite writer ping: %w", err)
	}
	return nil
}

// Close stops background flushing, flushes all pending counters, and closes SQLite cleanly.
func (s *SQLiteStore) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
		<-s.doneCh

		var errs []error
		ctx, cancel := context.WithTimeout(context.Background(), flushShutdownTimeout)
		if err := s.FlushCounters(ctx); err != nil {
			errs = append(errs, fmt.Errorf("final counter flush: %w", err))
		}
		cancel()

		if err := s.reader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close reader: %w", err))
		}
		if err := s.writer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close writer: %w", err))
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// EnsureUser performs JIT provisioning for (issuer, subject), returning the user record.
// Existing display_name, email, and last_seen_at are refreshed without modifying disabled/quota/used_bytes.
func (s *SQLiteStore) EnsureUser(ctx context.Context, ident UserIdentity) (*User, error) {
	if strings.TrimSpace(ident.Issuer) == "" || strings.TrimSpace(ident.Subject) == "" {
		return nil, fmt.Errorf("%w: issuer and subject are required", ErrInvalidInput)
	}
	id := CanonicalUserID(ident.Issuer, ident.Subject)
	now := time.Now().UTC().Unix()

	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO users (id, issuer, subject, display_name, email, created_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			display_name = excluded.display_name,
			email        = excluded.email,
			last_seen_at = MAX(users.last_seen_at, excluded.last_seen_at)
	`, id, ident.Issuer, ident.Subject, ident.DisplayName, ident.Email, now, now)
	if err != nil {
		return nil, fmt.Errorf("ensure user: %w", err)
	}
	return s.getUserFrom(ctx, s.writer, id)
}

// GetUser retrieves a user by canonical ID.
func (s *SQLiteStore) GetUser(ctx context.Context, userID string) (*User, error) {
	return s.getUserFrom(ctx, s.reader, userID)
}

func (s *SQLiteStore) getUserFrom(ctx context.Context, db *sql.DB, userID string) (*User, error) {
	row := db.QueryRowContext(ctx, `
		SELECT id, issuer, subject, display_name, email, quota_bytes, used_bytes,
		       disabled, groups_snapshot, identity_validated_at, refresh_token_enc,
		       deleted_at, created_at, last_seen_at
		FROM users
		WHERE id = ?
	`, userID)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user %q: %w", userID, err)
	}
	return u, nil
}

// ListUsers returns all users ordered by creation time.
func (s *SQLiteStore) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, issuer, subject, display_name, email, quota_bytes, used_bytes,
		       disabled, groups_snapshot, identity_validated_at, refresh_token_enc,
		       deleted_at, created_at, last_seen_at
		FROM users
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users: %w", err)
	}
	return users, nil
}

// ListUsersWithActiveAppTokens returns enabled, non-deleted users that have at least
// one non-revoked, unexpired app password as of now, in a single query.
func (s *SQLiteStore) ListUsersWithActiveAppTokens(ctx context.Context, now time.Time) ([]*User, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT u.id, u.issuer, u.subject, u.display_name, u.email, u.quota_bytes, u.used_bytes,
		       u.disabled, u.groups_snapshot, u.identity_validated_at, u.refresh_token_enc,
		       u.deleted_at, u.created_at, u.last_seen_at
		FROM users u
		WHERE u.disabled = 0
		  AND u.deleted_at IS NULL
		  AND EXISTS (
		      SELECT 1 FROM app_tokens t
		      WHERE t.user_id = u.id
		        AND t.revoked_at IS NULL
		        AND t.expires_at > ?
		  )
		ORDER BY u.created_at ASC, u.id ASC
	`, now.UTC().Unix())
	if err != nil {
		return nil, fmt.Errorf("list users with active app tokens: %w", err)
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate users with active app tokens: %w", err)
	}
	return users, nil
}

// SetUserDisabled enables or disables a user account. Re-enabling clears deleted_at (§4.6).
func (s *SQLiteStore) SetUserDisabled(ctx context.Context, userID string, disabled bool) error {
	var (
		res sql.Result
		err error
	)
	if disabled {
		res, err = s.writer.ExecContext(ctx, `UPDATE users SET disabled = 1 WHERE id = ?`, userID)
	} else {
		res, err = s.writer.ExecContext(ctx, `UPDATE users SET disabled = 0, deleted_at = NULL WHERE id = ?`, userID)
	}
	if err != nil {
		return fmt.Errorf("set user disabled: %w", err)
	}
	return requireRowsAffected(res)
}

// SetUserQuota sets (or clears when nil) a per-user quota override in bytes.
func (s *SQLiteStore) SetUserQuota(ctx context.Context, userID string, quotaBytes *int64) error {
	if quotaBytes != nil && *quotaBytes <= 0 {
		return fmt.Errorf("%w: quota_bytes must be positive or nil", ErrInvalidInput)
	}
	res, err := s.writer.ExecContext(ctx, `UPDATE users SET quota_bytes = ? WHERE id = ?`, quotaBytes, userID)
	if err != nil {
		return fmt.Errorf("set user quota: %w", err)
	}
	return requireRowsAffected(res)
}

// UpdateUserIdentity persists the revalidated groups snapshot, validation timestamp, and
// optionally an updated encrypted refresh token (when refreshTokenEnc != nil).
func (s *SQLiteStore) UpdateUserIdentity(ctx context.Context, userID string, groups []string, validatedAt time.Time, refreshTokenEnc []byte) error {
	if groups == nil {
		groups = []string{}
	}
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode groups snapshot: %w", err)
	}
	ts := validatedAt.UTC().Unix()

	var res sql.Result
	if refreshTokenEnc != nil {
		res, err = s.writer.ExecContext(ctx, `
			UPDATE users
			SET groups_snapshot = ?, identity_validated_at = ?, refresh_token_enc = ?
			WHERE id = ?
		`, string(groupsJSON), ts, refreshTokenEnc, userID)
	} else {
		res, err = s.writer.ExecContext(ctx, `
			UPDATE users
			SET groups_snapshot = ?, identity_validated_at = ?
			WHERE id = ?
		`, string(groupsJSON), ts, userID)
	}
	if err != nil {
		return fmt.Errorf("update user identity: %w", err)
	}
	return requireRowsAffected(res)
}

// SetUserRefreshToken replaces the user's encrypted IdP refresh token only.
func (s *SQLiteStore) SetUserRefreshToken(ctx context.Context, userID string, refreshTokenEnc []byte) error {
	if len(refreshTokenEnc) == 0 {
		return errors.New("set user refresh token: empty ciphertext")
	}
	res, err := s.writer.ExecContext(ctx, `UPDATE users SET refresh_token_enc = ? WHERE id = ?`, refreshTokenEnc, userID)
	if err != nil {
		return fmt.Errorf("set user refresh token: %w", err)
	}
	return requireRowsAffected(res)
}

// MarkUserDeleted soft-deletes a user, immediately disabling the account and revoking all tokens.
func (s *SQLiteStore) MarkUserDeleted(ctx context.Context, userID string, deletedAt time.Time) error {
	ts := deletedAt.UTC().Unix()
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mark user deleted: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE users SET disabled = 1, deleted_at = ? WHERE id = ?
	`, ts, userID)
	if err != nil {
		return fmt.Errorf("mark user deleted: %w", err)
	}
	if err := requireRowsAffected(res); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE app_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?
	`, ts, userID); err != nil {
		return fmt.Errorf("revoke user tokens on delete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mark user deleted: %w", err)
	}
	return nil
}

// PurgeUser permanently deletes a user row (cascading to app_tokens).
func (s *SQLiteStore) PurgeUser(ctx context.Context, userID string) error {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return fmt.Errorf("purge user: %w", err)
	}
	return requireRowsAffected(res)
}

// PurgeDeletedUser deletes a user row (cascading to app_tokens) only if it is still
// soft-deleted at or before cutoff.
func (s *SQLiteStore) PurgeDeletedUser(ctx context.Context, userID string, cutoff time.Time) (bool, error) {
	res, err := s.writer.ExecContext(ctx, `
		DELETE FROM users WHERE id = ? AND deleted_at IS NOT NULL AND deleted_at <= ?
	`, userID, cutoff.UTC().Unix())
	if err != nil {
		return false, fmt.Errorf("purge deleted user: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("purge deleted user rows affected: %w", err)
	}
	return n > 0, nil
}

// CreateAppToken inserts a new scoped app password record.
func (s *SQLiteStore) CreateAppToken(ctx context.Context, tok *AppToken) error {
	if tok == nil || tok.KeyID == "" || tok.UserID == "" || tok.Name == "" || len(tok.SecretHash) == 0 || tok.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: app token requires key_id, user_id, name, secret_hash, and expires_at", ErrInvalidInput)
	}
	createdAt := tok.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := insertAppToken(ctx, s.writer, tok, createdAt)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return fmt.Errorf("%w: %w", ErrAlreadyExists, err)
		}
		return fmt.Errorf("create app token: %w", err)
	}
	return nil
}

// GetAppToken fetches an app password by its indexed key_id.
func (s *SQLiteStore) GetAppToken(ctx context.Context, keyID string) (*AppToken, error) {
	row := s.reader.QueryRowContext(ctx, `
		SELECT `+appTokenColumns+`
		FROM app_tokens
		WHERE key_id = ?
	`, keyID)
	tok, err := scanAppToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get app token %q: %w", keyID, err)
	}
	return tok, nil
}

// ListAppTokens returns all app tokens across all users ordered newest first.
func (s *SQLiteStore) ListAppTokens(ctx context.Context) ([]*AppToken, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT `+appTokenColumns+`
		FROM app_tokens
		ORDER BY created_at DESC, key_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list app tokens: %w", err)
	}
	defer rows.Close()

	var tokens []*AppToken
	for rows.Next() {
		tok, err := scanAppToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan app token: %w", err)
		}
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate app tokens: %w", err)
	}
	return tokens, nil
}

// ListUserAppTokens returns all app tokens belonging to userID ordered newest first.
func (s *SQLiteStore) ListUserAppTokens(ctx context.Context, userID string) ([]*AppToken, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT `+appTokenColumns+`
		FROM app_tokens
		WHERE user_id = ?
		ORDER BY created_at DESC, key_id ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user app tokens: %w", err)
	}
	defer rows.Close()

	var tokens []*AppToken
	for rows.Next() {
		tok, err := scanAppToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan app token: %w", err)
		}
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate app tokens: %w", err)
	}
	return tokens, nil
}

// RevokeAppToken marks a single app token as revoked.
func (s *SQLiteStore) RevokeAppToken(ctx context.Context, keyID string, revokedAt time.Time) error {
	res, err := s.writer.ExecContext(ctx, `
		UPDATE app_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE key_id = ?
	`, revokedAt.UTC().Unix(), keyID)
	if err != nil {
		return fmt.Errorf("revoke app token: %w", err)
	}
	return requireRowsAffected(res)
}

// RevokeAllUserAppTokens marks all active app tokens for userID as revoked.
func (s *SQLiteStore) RevokeAllUserAppTokens(ctx context.Context, userID string, revokedAt time.Time) error {
	_, err := s.writer.ExecContext(ctx, `
		UPDATE app_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?
	`, revokedAt.UTC().Unix(), userID)
	if err != nil {
		return fmt.Errorf("revoke all user app tokens: %w", err)
	}
	return nil
}

// UpdateAppTokenSecretHash replaces keyID's digest with newHash only while it still equals
// oldHash, so concurrent re-keying of the same credential is a harmless no-op.
func (s *SQLiteStore) UpdateAppTokenSecretHash(ctx context.Context, keyID string, oldHash, newHash []byte) error {
	if len(newHash) == 0 {
		return fmt.Errorf("%w: new secret hash is empty", ErrInvalidInput)
	}
	_, err := s.writer.ExecContext(ctx, `
		UPDATE app_tokens SET secret_hash = ? WHERE key_id = ? AND secret_hash = ?
	`, newHash, keyID, oldHash)
	if err != nil {
		return fmt.Errorf("update app token secret hash: %w", err)
	}
	return nil
}

// EnsureShare ensures a share accounting row exists for name.
func (s *SQLiteStore) EnsureShare(ctx context.Context, name string) (*ShareAccounting, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: share name is required", ErrInvalidInput)
	}
	if _, err := s.writer.ExecContext(ctx, `
		INSERT INTO shares (name, used_bytes) VALUES (?, 0) ON CONFLICT(name) DO NOTHING
	`, name); err != nil {
		return nil, fmt.Errorf("ensure share %q: %w", name, err)
	}
	return s.getShareFrom(ctx, s.writer, name)
}

// GetShare retrieves persisted accounting for share name.
func (s *SQLiteStore) GetShare(ctx context.Context, name string) (*ShareAccounting, error) {
	return s.getShareFrom(ctx, s.reader, name)
}

func (s *SQLiteStore) getShareFrom(ctx context.Context, db *sql.DB, name string) (*ShareAccounting, error) {
	var sh ShareAccounting
	err := db.QueryRowContext(ctx, `SELECT name, used_bytes FROM shares WHERE name = ?`, name).Scan(&sh.Name, &sh.UsedBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get share %q: %w", name, err)
	}
	return &sh, nil
}

// ListShares returns all share accounting rows ordered by name.
func (s *SQLiteStore) ListShares(ctx context.Context) ([]*ShareAccounting, error) {
	rows, err := s.reader.QueryContext(ctx, `SELECT name, used_bytes FROM shares ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list shares: %w", err)
	}
	defer rows.Close()

	var out []*ShareAccounting
	for rows.Next() {
		var sh ShareAccounting
		if err := rows.Scan(&sh.Name, &sh.UsedBytes); err != nil {
			return nil, fmt.Errorf("scan share: %w", err)
		}
		out = append(out, &sh)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate shares: %w", err)
	}
	return out, nil
}

// RecordUserSeen coalesces last_seen_at updates in memory for batched persistence.
func (s *SQLiteStore) RecordUserSeen(userID string, at time.Time) {
	if userID == "" {
		return
	}
	ts := at.UTC().Unix()
	s.counterMu.Lock()
	if cur, ok := s.userSeen[userID]; !ok || ts > cur {
		s.userSeen[userID] = ts
	}
	s.counterMu.Unlock()
}

// RecordTokenUsed coalesces app_tokens.last_used_at updates in memory for batched persistence.
func (s *SQLiteStore) RecordTokenUsed(keyID string, at time.Time) {
	if keyID == "" {
		return
	}
	ts := at.UTC().Unix()
	s.counterMu.Lock()
	if cur, ok := s.tokenUsed[keyID]; !ok || ts > cur {
		s.tokenUsed[keyID] = ts
	}
	s.counterMu.Unlock()
}

// RecordUserUsedBytes coalesces users.used_bytes updates in memory for batched persistence.
func (s *SQLiteStore) RecordUserUsedBytes(userID string, usedBytes int64) {
	if userID == "" {
		return
	}
	if usedBytes < 0 {
		usedBytes = 0
	}
	s.counterMu.Lock()
	s.userBytes[userID] = usedBytes
	s.counterMu.Unlock()
}

// ForgetUserUsedBytes drops a pending coalesced used_bytes update (e.g. for a purged user).
func (s *SQLiteStore) ForgetUserUsedBytes(userID string) {
	s.counterMu.Lock()
	delete(s.userBytes, userID)
	s.counterMu.Unlock()
}

// RecordShareUsedBytes coalesces shares.used_bytes updates in memory for batched persistence.
func (s *SQLiteStore) RecordShareUsedBytes(shareName string, usedBytes int64) {
	if shareName == "" {
		return
	}
	if usedBytes < 0 {
		usedBytes = 0
	}
	s.counterMu.Lock()
	s.shareBytes[shareName] = usedBytes
	s.counterMu.Unlock()
}

// FlushCounters persists all coalesced in-memory counter updates in a single SQLite transaction.
func (s *SQLiteStore) FlushCounters(ctx context.Context) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.counterMu.Lock()
	if len(s.userSeen) == 0 && len(s.tokenUsed) == 0 && len(s.userBytes) == 0 && len(s.shareBytes) == 0 {
		s.counterMu.Unlock()
		return nil
	}
	userSeen := s.userSeen
	tokenUsed := s.tokenUsed
	userBytes := s.userBytes
	shareBytes := s.shareBytes
	s.userSeen = make(map[string]int64)
	s.tokenUsed = make(map[string]int64)
	s.userBytes = make(map[string]int64)
	s.shareBytes = make(map[string]int64)
	s.counterMu.Unlock()

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return fmt.Errorf("begin flush counters: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := execCounterBatch(ctx, tx, `UPDATE users SET last_seen_at = MAX(last_seen_at, ?) WHERE id = ?`, userSeen, true); err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return err
	}
	if err := execCounterBatch(ctx, tx, `UPDATE app_tokens SET last_used_at = MAX(COALESCE(last_used_at, 0), ?) WHERE key_id = ?`, tokenUsed, true); err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return err
	}
	if err := execCounterBatch(ctx, tx, `UPDATE users SET used_bytes = ? WHERE id = ?`, userBytes, true); err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return err
	}
	if err := execCounterBatch(ctx, tx, `
		INSERT INTO shares (name, used_bytes) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET used_bytes = excluded.used_bytes
	`, shareBytes, false); err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return err
	}

	if err := tx.Commit(); err != nil {
		s.requeueCounters(userSeen, tokenUsed, userBytes, shareBytes)
		return fmt.Errorf("commit flush counters: %w", err)
	}
	return nil
}

func execCounterBatch(ctx context.Context, tx *sql.Tx, query string, entries map[string]int64, valFirst bool) error {
	if len(entries) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for k, v := range entries {
		if valFirst {
			if _, err := stmt.ExecContext(ctx, v, k); err != nil {
				return err
			}
		} else {
			if _, err := stmt.ExecContext(ctx, k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *SQLiteStore) requeueCounters(userSeen, tokenUsed, userBytes, shareBytes map[string]int64) {
	s.counterMu.Lock()
	defer s.counterMu.Unlock()
	for id, ts := range userSeen {
		if cur, ok := s.userSeen[id]; !ok || ts > cur {
			s.userSeen[id] = ts
		}
	}
	for id, ts := range tokenUsed {
		if cur, ok := s.tokenUsed[id]; !ok || ts > cur {
			s.tokenUsed[id] = ts
		}
	}
	for id, used := range userBytes {
		if _, ok := s.userBytes[id]; !ok {
			s.userBytes[id] = used
		}
	}
	for name, used := range shareBytes {
		if _, ok := s.shareBytes[name]; !ok {
			s.shareBytes[name] = used
		}
	}
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(sc rowScanner) (*User, error) {
	var (
		u             User
		quotaBytes    sql.NullInt64
		disabledInt   int
		groupsJSON    string
		validatedAt   sql.NullInt64
		deletedAt     sql.NullInt64
		createdAtUnix int64
		lastSeenUnix  int64
	)
	err := sc.Scan(
		&u.ID, &u.Issuer, &u.Subject, &u.DisplayName, &u.Email,
		&quotaBytes, &u.UsedBytes, &disabledInt, &groupsJSON,
		&validatedAt, &u.RefreshTokenEnc, &deletedAt,
		&createdAtUnix, &lastSeenUnix,
	)
	if err != nil {
		return nil, err
	}
	if quotaBytes.Valid {
		v := quotaBytes.Int64
		u.QuotaBytes = &v
	}
	u.Disabled = disabledInt != 0
	if groupsJSON != "" {
		if err := json.Unmarshal([]byte(groupsJSON), &u.GroupsSnapshot); err != nil {
			return nil, fmt.Errorf("decode groups_snapshot: %w", err)
		}
	}
	if u.GroupsSnapshot == nil {
		u.GroupsSnapshot = []string{}
	}
	if validatedAt.Valid {
		t := time.Unix(validatedAt.Int64, 0).UTC()
		u.IdentityValidatedAt = &t
	}
	if deletedAt.Valid {
		t := time.Unix(deletedAt.Int64, 0).UTC()
		u.DeletedAt = &t
	}
	u.CreatedAt = time.Unix(createdAtUnix, 0).UTC()
	u.LastSeenAt = time.Unix(lastSeenUnix, 0).UTC()
	return &u, nil
}

// appTokenColumns lists app_tokens columns in scanAppToken order.
//
//nolint:gosec // G101: column list, not a credential
const appTokenColumns = `key_id, user_id, name, secret_hash, read_only, path_prefix,
		       expires_at, revoked_at, last_used_at, created_at,
		       kind, COALESCE(grant_id, ''), COALESCE(client_id, ''), COALESCE(parent_key_id, ''), used_at,
		       allowed_origins`

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertAppToken(ctx context.Context, db execer, tok *AppToken, createdAt time.Time) (sql.Result, error) {
	kind := tok.Kind
	if kind == "" {
		kind = TokenKindAppPassword
	}
	origins := tok.AllowedOrigins
	if origins == nil {
		origins = []string{}
	}
	originsJSON, err := json.Marshal(origins)
	if err != nil {
		return nil, fmt.Errorf("encode allowed origins: %w", err)
	}
	return db.ExecContext(ctx, `
		INSERT INTO app_tokens (key_id, user_id, name, secret_hash, read_only, path_prefix, expires_at, created_at,
		                        kind, grant_id, client_id, parent_key_id, allowed_origins)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tok.KeyID, tok.UserID, tok.Name, tok.SecretHash, boolToInt(tok.ReadOnly), tok.PathPrefix,
		tok.ExpiresAt.UTC().Unix(), createdAt.UTC().Unix(),
		kind, nullIfEmpty(tok.GrantID), nullIfEmpty(tok.ClientID), nullIfEmpty(tok.ParentKeyID), string(originsJSON))
}

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func scanAppToken(sc rowScanner) (*AppToken, error) {
	var (
		t           AppToken
		readOnlyInt int
		expiresUnix int64
		revokedAt   sql.NullInt64
		lastUsedAt  sql.NullInt64
		createdUnix int64
		usedAt      sql.NullInt64
		originsJSON string
	)
	err := sc.Scan(
		&t.KeyID, &t.UserID, &t.Name, &t.SecretHash,
		&readOnlyInt, &t.PathPrefix, &expiresUnix,
		&revokedAt, &lastUsedAt, &createdUnix,
		&t.Kind, &t.GrantID, &t.ClientID, &t.ParentKeyID, &usedAt,
		&originsJSON,
	)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(originsJSON), &t.AllowedOrigins); err != nil {
		return nil, fmt.Errorf("decode allowed origins for %s: %w", t.KeyID, err)
	}
	if usedAt.Valid {
		v := time.Unix(usedAt.Int64, 0).UTC()
		t.UsedAt = &v
	}
	t.ReadOnly = readOnlyInt != 0
	t.ExpiresAt = time.Unix(expiresUnix, 0).UTC()
	if revokedAt.Valid {
		v := time.Unix(revokedAt.Int64, 0).UTC()
		t.RevokedAt = &v
	}
	if lastUsedAt.Valid {
		v := time.Unix(lastUsedAt.Int64, 0).UTC()
		t.LastUsedAt = &v
	}
	t.CreatedAt = time.Unix(createdUnix, 0).UTC()
	return &t, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func requireRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func isSQLiteUniqueErr(err error) bool {
	if sqliteErr, ok := errors.AsType[*sqlite.Error](err); ok {
		code := sqliteErr.Code()
		return code == sqlite3.SQLITE_CONSTRAINT_UNIQUE || code == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
	}
	return false
}
