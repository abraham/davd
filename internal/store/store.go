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

// AppToken represents a scoped per-device HTTP Basic Auth app password.
type AppToken struct {
	KeyID      string
	UserID     string
	Name       string
	SecretHash []byte
	ReadOnly   bool
	PathPrefix string
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedAt  time.Time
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
	MarkUserDeleted(ctx context.Context, userID string, deletedAt time.Time) error
	PurgeUser(ctx context.Context, userID string) error

	// App tokens
	CreateAppToken(ctx context.Context, tok *AppToken) error
	GetAppToken(ctx context.Context, keyID string) (*AppToken, error)
	ListAppTokens(ctx context.Context) ([]*AppToken, error)
	ListUserAppTokens(ctx context.Context, userID string) ([]*AppToken, error)
	RevokeAppToken(ctx context.Context, keyID string, revokedAt time.Time) error
	RevokeAllUserAppTokens(ctx context.Context, userID string, revokedAt time.Time) error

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

	// Lifecycle & maintenance
	Backup(ctx context.Context, destDBPath string) error
	Ping(ctx context.Context) error
	Close() error
}
