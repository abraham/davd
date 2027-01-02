package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrAlreadyExists is returned when inserting a duplicate unique key.
	ErrAlreadyExists = errors.New("store: already exists")
	// ErrInvalidInput is returned when required fields (such as issuer/subject or expires_at) are missing.
	ErrInvalidInput = errors.New("store: invalid input")
	// ErrCodeRedeemed is returned (with the code) when an authorization code is presented again.
	ErrCodeRedeemed = errors.New("store: authorization code already redeemed")
	// ErrRefreshTokenReused is returned when a rotated refresh token is replayed outside the
	// retry grace window; the whole grant family has been revoked.
	ErrRefreshTokenReused = errors.New("store: refresh token reuse detected")
)

// Token kinds stored in app_tokens.kind.
const (
	TokenKindAppPassword  = "app_password"
	TokenKindOAuthAccess  = "oauth_access"
	TokenKindOAuthRefresh = "oauth_refresh" //nolint:gosec // G101: token kind label, not a credential
)

// CanonicalUserID derives an immutable, path-safe canonical user identifier from
// (issuer, subject) as hex(SHA-256(issuer + "\x00" + subject)).
// Users and storage roots are always keyed by this ID, never by mutable email or username.
func CanonicalUserID(issuer, subject string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(issuer))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(subject))
	return hex.EncodeToString(h.Sum(nil))
}

// UserIdentity carries identity claims used for JIT user provisioning.
type UserIdentity struct {
	Issuer      string
	Subject     string
	DisplayName string
	Email       string
}

// User represents a persisted user account.
type User struct {
	ID                  string
	Issuer              string
	Subject             string
	DisplayName         string
	Email               string
	QuotaBytes          *int64 // nil means use default_quota
	UsedBytes           int64
	Disabled            bool
	GroupsSnapshot      []string
	IdentityValidatedAt *time.Time
	RefreshTokenEnc     []byte
	DeletedAt           *time.Time
	CreatedAt           time.Time
	LastSeenAt          time.Time
}

// AppToken represents a scoped credential: an HTTP Basic Auth app password, or an OAuth
// broker access or refresh token (Kind). OAuth tokens of one grant share GrantID.
type AppToken struct {
	KeyID       string
	UserID      string
	Name        string
	SecretHash  []byte
	ReadOnly    bool
	PathPrefix  string
	ExpiresAt   time.Time
	RevokedAt   *time.Time
	LastUsedAt  *time.Time
	CreatedAt   time.Time
	Kind        string // TokenKind*; empty is treated as TokenKindAppPassword on insert
	GrantID     string
	ClientID    string
	ParentKeyID string
	UsedAt      *time.Time
	// AllowedOrigins lists the serialized browser origins (e.g. "https://app.example.com")
	// this credential may be used from via CORS. Empty means native clients only.
	AllowedOrigins []string
}

// OAuthClient is a public client registered via RFC 7591 Dynamic Client Registration.
type OAuthClient struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

// OAuthCode is a single-use authorization code bound to an approved vault grant.
type OAuthCode struct {
	CodeHash      []byte
	ClientID      string
	UserID        string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	PathPrefix    string
	ReadOnly      bool
	Scope         string
	GrantID       string
	ExpiresAt     time.Time
	RedeemedAt    *time.Time
}

// ShareAccounting stores persisted disk-usage accounting for a configured shared space.
type ShareAccounting struct {
	Name      string
	UsedBytes int64
}

// Store abstracts davd persistence (SQLite in v1, swappable for Postgres later).
type Store interface {
	// Users
	EnsureUser(ctx context.Context, id UserIdentity) (*User, error)
	GetUser(ctx context.Context, userID string) (*User, error)
	ListUsers(ctx context.Context) ([]*User, error)
	ListUsersWithActiveAppTokens(ctx context.Context, now time.Time) ([]*User, error)
	SetUserDisabled(ctx context.Context, userID string, disabled bool) error
	SetUserQuota(ctx context.Context, userID string, quotaBytes *int64) error
	UpdateUserIdentity(ctx context.Context, userID string, groups []string, validatedAt time.Time, refreshTokenEnc []byte) error
	// SetUserRefreshToken replaces only the encrypted IdP refresh token, leaving
	// identity_validated_at and groups_snapshot untouched.
	SetUserRefreshToken(ctx context.Context, userID string, refreshTokenEnc []byte) error
	MarkUserDeleted(ctx context.Context, userID string, deletedAt time.Time) error
	PurgeUser(ctx context.Context, userID string) error
	// PurgeDeletedUser deletes userID only if it is still soft-deleted with deleted_at at or
	// before cutoff, reporting whether a row was deleted (false when re-enabled meanwhile).
	PurgeDeletedUser(ctx context.Context, userID string, cutoff time.Time) (bool, error)

	// App tokens
	CreateAppToken(ctx context.Context, tok *AppToken) error
	GetAppToken(ctx context.Context, keyID string) (*AppToken, error)
	ListAppTokens(ctx context.Context) ([]*AppToken, error)
	ListUserAppTokens(ctx context.Context, userID string) ([]*AppToken, error)
	RevokeAppToken(ctx context.Context, keyID string, revokedAt time.Time) error
	RevokeAllUserAppTokens(ctx context.Context, userID string, revokedAt time.Time) error
	// UpdateAppTokenSecretHash replaces keyID's digest with newHash only if it still equals
	// oldHash (re-keying a credential verified under a legacy or previous master key).
	UpdateAppTokenSecretHash(ctx context.Context, keyID string, oldHash, newHash []byte) error

	// OAuth broker
	CreateOAuthClient(ctx context.Context, c *OAuthClient) error
	GetOAuthClient(ctx context.Context, clientID string) (*OAuthClient, error)
	CreateOAuthCode(ctx context.Context, code *OAuthCode) error
	// GetOAuthCode returns a stored authorization code without redeeming it.
	GetOAuthCode(ctx context.Context, codeHash []byte) (*OAuthCode, error)
	// RedeemOAuthCode atomically marks a code redeemed and inserts the grant's tokens (if any)
	// in the same transaction, so a concurrent replay can never miss them. A code that was
	// already redeemed is returned together with ErrCodeRedeemed and nothing is inserted.
	RedeemOAuthCode(ctx context.Context, codeHash []byte, now time.Time, tokens ...*AppToken) (*OAuthCode, error)
	// RevokeVaultAccess deletes userID's outstanding authorization codes for vaultPrefix
	// (/home/<vault>) and revokes every credential of userID scoped to vaultPrefix or below
	// (app passwords and OAuth tokens) in one transaction, returning the revoked key IDs.
	RevokeVaultAccess(ctx context.Context, userID, vaultPrefix string, revokedAt time.Time) ([]string, error)
	// CreateOAuthTokens inserts the tokens of a new grant atomically and records client use.
	CreateOAuthTokens(ctx context.Context, tokens ...*AppToken) error
	// OAuthGrantStartedAt returns when the grant's first token was issued.
	OAuthGrantStartedAt(ctx context.Context, grantID string) (time.Time, error)
	// RotateRefreshToken marks refresh token oldKeyID used and inserts successors atomically.
	// A token already used within grace (and graced at most once) has its unreceived
	// successors revoked and is rotated again; any other reuse revokes the entire grant and
	// returns ErrRefreshTokenReused. Revoked key IDs are returned for cache invalidation.
	RotateRefreshToken(ctx context.Context, oldKeyID string, now time.Time, grace time.Duration, successors ...*AppToken) (revokedKeyIDs []string, err error)
	// RevokeOAuthGrant revokes every token sharing grantID and returns the revoked key IDs.
	RevokeOAuthGrant(ctx context.Context, grantID string, revokedAt time.Time) ([]string, error)
	// DeleteStaleOAuthState garbage-collects expired codes and unused or long-inactive clients.
	DeleteStaleOAuthState(ctx context.Context, now time.Time) error

	// Shares
	EnsureShare(ctx context.Context, name string) (*ShareAccounting, error)
	GetShare(ctx context.Context, name string) (*ShareAccounting, error)
	ListShares(ctx context.Context) ([]*ShareAccounting, error)

	// Hot-path coalesced counters (flushed periodically and on Close)
	RecordUserSeen(userID string, at time.Time)
	RecordTokenUsed(keyID string, at time.Time)
	RecordUserUsedBytes(userID string, usedBytes int64)
	RecordShareUsedBytes(shareName string, usedBytes int64)
	FlushCounters(ctx context.Context) error

	// AuthEpoch returns a counter that increases whenever any process revokes a token or
	// disables, enables, deletes, or purges a user, so in-memory auth caches can be invalidated.
	AuthEpoch(ctx context.Context) (int64, error)

	// QuotaEpoch returns a counter that increases whenever any process changes a per-user
	// quota override, so in-memory quota limits can be reloaded.
	QuotaEpoch(ctx context.Context) (int64, error)

	// Lifecycle & maintenance
	Backup(ctx context.Context, destDBPath string) error
	Ping(ctx context.Context) error
	Close() error
}
