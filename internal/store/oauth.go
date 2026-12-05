package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// oauthCodeRetention keeps redeemed and expired codes long enough to detect replays.
const oauthCodeRetention = 24 * time.Hour

// Unused DCR clients are removed after 24 hours; clients whose last grant ended are
// removed after 30 days (docs/AUTH.md §2.4).
const (
	oauthUnusedClientTTL   = 24 * time.Hour
	oauthInactiveClientTTL = 30 * 24 * time.Hour
)

// CreateOAuthClient inserts a dynamically registered public client.
func (s *SQLiteStore) CreateOAuthClient(ctx context.Context, c *OAuthClient) error {
	if c == nil || c.ClientID == "" || c.ClientName == "" || len(c.RedirectURIs) == 0 {
		return fmt.Errorf("%w: oauth client requires client_id, client_name, and redirect_uris", ErrInvalidInput)
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("encode redirect_uris: %w", err)
	}
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err = s.writer.ExecContext(ctx, `
		INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at)
		VALUES (?, ?, ?, ?)
	`, c.ClientID, c.ClientName, string(uris), createdAt.UTC().Unix())
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return fmt.Errorf("%w: %w", ErrAlreadyExists, err)
		}
		return fmt.Errorf("create oauth client: %w", err)
	}
	return nil
}

// GetOAuthClient fetches a registered client by client_id.
func (s *SQLiteStore) GetOAuthClient(ctx context.Context, clientID string) (*OAuthClient, error) {
	var (
		c        OAuthClient
		uris     string
		created  int64
		lastUsed sql.NullInt64
	)
	err := s.reader.QueryRowContext(ctx, `
		SELECT client_id, client_name, redirect_uris, created_at, last_used_at
		FROM oauth_clients WHERE client_id = ?
	`, clientID).Scan(&c.ClientID, &c.ClientName, &uris, &created, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get oauth client: %w", err)
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return nil, fmt.Errorf("decode redirect_uris: %w", err)
	}
	c.CreatedAt = time.Unix(created, 0).UTC()
	if lastUsed.Valid {
		t := time.Unix(lastUsed.Int64, 0).UTC()
		c.LastUsedAt = &t
	}
	return &c, nil
}

// CreateOAuthCode stores a new single-use authorization code (by HMAC digest).
func (s *SQLiteStore) CreateOAuthCode(ctx context.Context, code *OAuthCode) error {
	if code == nil || len(code.CodeHash) == 0 || code.ClientID == "" || code.UserID == "" || code.GrantID == "" || code.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: oauth code requires hash, client_id, user_id, grant_id, and expires_at", ErrInvalidInput)
	}
	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, resource,
		                         path_prefix, read_only, scope, grant_id, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, code.CodeHash, code.ClientID, code.UserID, code.RedirectURI, code.CodeChallenge, code.Resource,
		code.PathPrefix, boolToInt(code.ReadOnly), code.Scope, code.GrantID, code.ExpiresAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("create oauth code: %w", err)
	}
	return nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getOAuthCode(ctx context.Context, db queryRower, codeHash []byte) (*OAuthCode, error) {
	var (
		c          OAuthCode
		readOnly   int
		expires    int64
		redeemedAt sql.NullInt64
	)
	err := db.QueryRowContext(ctx, `
		SELECT code_hash, client_id, user_id, redirect_uri, code_challenge, resource, path_prefix,
		       read_only, scope, grant_id, expires_at, redeemed_at
		FROM oauth_codes WHERE code_hash = ?
	`, codeHash).Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.CodeChallenge, &c.Resource,
		&c.PathPrefix, &readOnly, &c.Scope, &c.GrantID, &expires, &redeemedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup oauth code: %w", err)
	}
	c.ReadOnly = readOnly != 0
	c.ExpiresAt = time.Unix(expires, 0).UTC()
	if redeemedAt.Valid {
		t := time.Unix(redeemedAt.Int64, 0).UTC()
		c.RedeemedAt = &t
	}
	return &c, nil
}

// GetOAuthCode returns a stored authorization code (read from the writer for consistency).
func (s *SQLiteStore) GetOAuthCode(ctx context.Context, codeHash []byte) (*OAuthCode, error) {
	return getOAuthCode(ctx, s.writer, codeHash)
}

// RevokeVaultAccess deletes a user's codes for vaultPrefix and revokes every credential of
// that user scoped to vaultPrefix or a path below it, atomically. Grant families share one
// path_prefix, so whole OAuth grants (including concurrently rotated tokens) are covered.
func (s *SQLiteStore) RevokeVaultAccess(ctx context.Context, userID, vaultPrefix string, revokedAt time.Time) ([]string, error) {
	if userID == "" || vaultPrefix == "" {
		return nil, fmt.Errorf("%w: user_id and vault prefix are required", ErrInvalidInput)
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin revoke vault access: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_codes WHERE user_id = ? AND path_prefix = ?`, userID, vaultPrefix); err != nil {
		return nil, fmt.Errorf("delete vault oauth codes: %w", err)
	}
	keys, err := revokeTokens(ctx, tx, revokeByVault, revokedAt.UTC().Unix(), userID, vaultPrefix, vaultPrefix+"/", vaultPrefix+"0")
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit revoke vault access: %w", err)
	}
	return keys, nil
}

// RedeemOAuthCode atomically burns an authorization code and inserts the grant's tokens.
func (s *SQLiteStore) RedeemOAuthCode(ctx context.Context, codeHash []byte, now time.Time, tokens ...*AppToken) (*OAuthCode, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin redeem oauth code: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	c, err := getOAuthCode(ctx, tx, codeHash)
	if err != nil {
		return nil, err
	}
	if c.RedeemedAt != nil {
		return c, ErrCodeRedeemed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_codes SET redeemed_at = ? WHERE code_hash = ?`, now.UTC().Unix(), codeHash); err != nil {
		return nil, fmt.Errorf("redeem oauth code: %w", err)
	}
	if err := insertOAuthTokens(ctx, tx, tokens); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit redeem oauth code: %w", err)
	}
	t := now.UTC()
	c.RedeemedAt = &t
	return c, nil
}

// CreateOAuthTokens inserts a grant's initial tokens atomically and records client use.
func (s *SQLiteStore) CreateOAuthTokens(ctx context.Context, tokens ...*AppToken) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create oauth tokens: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertOAuthTokens(ctx, tx, tokens); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit create oauth tokens: %w", err)
	}
	return nil
}

func insertOAuthTokens(ctx context.Context, tx *sql.Tx, tokens []*AppToken) error {
	for _, tok := range tokens {
		if tok == nil || tok.KeyID == "" || tok.UserID == "" || tok.Name == "" || len(tok.SecretHash) == 0 ||
			tok.ExpiresAt.IsZero() || tok.GrantID == "" || tok.ClientID == "" ||
			(tok.Kind != TokenKindOAuthAccess && tok.Kind != TokenKindOAuthRefresh) {
			return fmt.Errorf("%w: oauth token requires key_id, user_id, name, secret_hash, expires_at, grant_id, client_id, and an oauth kind", ErrInvalidInput)
		}
		createdAt := tok.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		}
		if _, err := insertAppToken(ctx, tx, tok, createdAt); err != nil {
			if isSQLiteUniqueErr(err) {
				return fmt.Errorf("%w: %w", ErrAlreadyExists, err)
			}
			return fmt.Errorf("create oauth token: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE oauth_clients SET last_used_at = MAX(COALESCE(last_used_at, 0), ?) WHERE client_id = ?
		`, createdAt.UTC().Unix(), tok.ClientID); err != nil {
			return fmt.Errorf("touch oauth client: %w", err)
		}
	}
	return nil
}

// OAuthGrantStartedAt returns the creation time of the grant's earliest token.
func (s *SQLiteStore) OAuthGrantStartedAt(ctx context.Context, grantID string) (time.Time, error) {
	var started sql.NullInt64
	if err := s.reader.QueryRowContext(ctx, `
		SELECT MIN(created_at) FROM app_tokens WHERE grant_id = ?
	`, grantID).Scan(&started); err != nil {
		return time.Time{}, fmt.Errorf("oauth grant start: %w", err)
	}
	if !started.Valid {
		return time.Time{}, ErrNotFound
	}
	return time.Unix(started.Int64, 0).UTC(), nil
}

// RotateRefreshToken implements single-use refresh rotation with reuse detection.
func (s *SQLiteStore) RotateRefreshToken(ctx context.Context, oldKeyID string, now time.Time, grace time.Duration, successors ...*AppToken) ([]string, error) {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin rotate refresh token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		grantID   string
		revokedAt sql.NullInt64
		usedAt    sql.NullInt64
	)
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(grant_id, ''), revoked_at, used_at FROM app_tokens
		WHERE key_id = ? AND kind = ?
	`, oldKeyID, TokenKindOAuthRefresh).Scan(&grantID, &revokedAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup refresh token: %w", err)
	}
	if revokedAt.Valid {
		return nil, ErrNotFound
	}
	nowUnix := now.UTC().Unix()

	var revoked []string
	if usedAt.Valid {
		// Grace applies only while exactly one successor refresh token exists and the
		// client has never used it (it never received the first rotation's response).
		var successorRefreshes, usedSuccessors int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(SUM(used_at IS NOT NULL OR revoked_at IS NOT NULL), 0)
			FROM app_tokens WHERE parent_key_id = ? AND kind = ?
		`, oldKeyID, TokenKindOAuthRefresh).Scan(&successorRefreshes, &usedSuccessors); err != nil {
			return nil, fmt.Errorf("count refresh successors: %w", err)
		}
		withinGrace := now.Sub(time.Unix(usedAt.Int64, 0)) <= grace
		if !withinGrace || successorRefreshes != 1 || usedSuccessors != 0 {
			revoked, err = revokeTokens(ctx, tx, revokeByGrant, nowUnix, grantID)
			if err != nil {
				return nil, err
			}
			if err := tx.Commit(); err != nil {
				return nil, fmt.Errorf("commit grant revocation: %w", err)
			}
			return revoked, ErrRefreshTokenReused
		}
		// Retry grace: the client never received the first rotation's tokens.
		revoked, err = revokeTokens(ctx, tx, revokeByParent, nowUnix, oldKeyID)
		if err != nil {
			return nil, err
		}
	} else if _, err := tx.ExecContext(ctx, `UPDATE app_tokens SET used_at = ? WHERE key_id = ?`, nowUnix, oldKeyID); err != nil {
		return nil, fmt.Errorf("mark refresh token used: %w", err)
	}

	for _, tok := range successors {
		tok.ParentKeyID = oldKeyID
	}
	if err := insertOAuthTokens(ctx, tx, successors); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit rotate refresh token: %w", err)
	}
	return revoked, nil
}

// RevokeOAuthGrant revokes every active token in a grant family.
func (s *SQLiteStore) RevokeOAuthGrant(ctx context.Context, grantID string, revokedAt time.Time) ([]string, error) {
	if grantID == "" {
		return nil, fmt.Errorf("%w: grant_id is required", ErrInvalidInput)
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin revoke oauth grant: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	revoked, err := revokeTokens(ctx, tx, revokeByGrant, revokedAt.UTC().Unix(), grantID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit revoke oauth grant: %w", err)
	}
	return revoked, nil
}

const (
	revokeByGrant  = `UPDATE app_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL RETURNING key_id`
	revokeByParent = `UPDATE app_tokens SET revoked_at = ? WHERE parent_key_id = ? AND revoked_at IS NULL RETURNING key_id`
	// Paths below a vault are exactly those in [prefix+"/", prefix+"0"), since '0' follows '/'.
	revokeByVault = `UPDATE app_tokens SET revoked_at = ?
		WHERE user_id = ? AND revoked_at IS NULL
		  AND (path_prefix = ? OR (path_prefix >= ? AND path_prefix < ?))
		RETURNING key_id`
)

// revokeTokens runs one of the revokeBy* statements and returns the revoked key IDs.
func revokeTokens(ctx context.Context, tx *sql.Tx, query string, revokedAt int64, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query, append([]any{revokedAt}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("revoke tokens: %w", err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("scan revoked key: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate revoked keys: %w", err)
	}
	return keys, nil
}

// DeleteStaleOAuthState removes old codes and clients that are unused or long inactive.
func (s *SQLiteStore) DeleteStaleOAuthState(ctx context.Context, now time.Time) error {
	nowUnix := now.UTC().Unix()
	if _, err := s.writer.ExecContext(ctx, `
		DELETE FROM oauth_codes WHERE expires_at < ?
	`, now.Add(-oauthCodeRetention).UTC().Unix()); err != nil {
		return fmt.Errorf("delete stale oauth codes: %w", err)
	}
	if _, err := s.writer.ExecContext(ctx, `
		DELETE FROM oauth_clients
		WHERE created_at < ?
		  AND NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.client_id = oauth_clients.client_id)
		  AND NOT EXISTS (
		      SELECT 1 FROM app_tokens t
		      WHERE t.client_id = oauth_clients.client_id AND t.revoked_at IS NULL AND t.expires_at > ?
		  )
		  AND COALESCE((
		      SELECT MAX(COALESCE(t.revoked_at, t.expires_at)) FROM app_tokens t
		      WHERE t.client_id = oauth_clients.client_id
		  ), 0) < ?
	`, now.Add(-oauthUnusedClientTTL).UTC().Unix(), nowUnix, now.Add(-oauthInactiveClientTTL).UTC().Unix()); err != nil {
		return fmt.Errorf("delete stale oauth clients: %w", err)
	}
	return nil
}
