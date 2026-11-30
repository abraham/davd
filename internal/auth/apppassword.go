package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash/crc32"
	"math/big"
	"path"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

const (
	appPasswordPrefix      = "davd"
	appPasswordKeyIDLen    = 12
	appPasswordSecretLen   = 43 // 62^43 > 2^256 (256 bits CSPRNG entropy)
	appPasswordChecksumLen = 6  // 62^6 > 2^32 (full CRC32 checksum)

	// IdentityStaleAfter is the fail-closed staleness window for app passwords (§2.4).
	IdentityStaleAfter = 24 * time.Hour

	appTokenCacheSize = 4096
	appTokenCacheTTL  = 60 * time.Second

	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// AllowedAppPasswordDays lists the fixed expiry options available when minting an app password (§2.2).
var AllowedAppPasswordDays = []int{30, 90, 365}

var (
	// ErrInvalidAppPassword indicates a malformed, bad-checksum, unknown, wrong-secret,
	// expired, revoked, or stale app password.
	ErrInvalidAppPassword = errors.New("auth: invalid app password")
	// ErrInvalidAppPasswordInput indicates a user-fixable validation error when minting an app password.
	ErrInvalidAppPasswordInput = errors.New("auth: invalid app password input")
	// ErrIdentityStale indicates the user has not been revalidated within 24 hours (§2.4).
	ErrIdentityStale = errors.New("auth: user identity revalidation is stale")
)

type appPasswordInputError struct {
	msg string
}

func (e *appPasswordInputError) Error() string { return e.msg }
func (e *appPasswordInputError) Unwrap() error { return ErrInvalidAppPasswordInput }

// ParsedAppPassword holds the validated components of a davd_<key_id>_<secret><checksum> token.
type ParsedAppPassword struct {
	KeyID  string
	Secret string
}

// ParseAppPassword parses and checksum-verifies davd_<key_id>_<secret><checksum> without any DB lookup (§2.2).
func ParseAppPassword(raw string) (ParsedAppPassword, error) {
	parts := strings.SplitN(raw, "_", 3)
	if len(parts) != 3 || parts[0] != appPasswordPrefix {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}
	keyID := parts[1]
	tail := parts[2]
	if len(keyID) != appPasswordKeyIDLen || len(tail) != appPasswordSecretLen+appPasswordChecksumLen {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}
	if !isBase62(keyID) || !isBase62(tail) {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}

	secret := tail[:appPasswordSecretLen]
	givenChecksum := tail[appPasswordSecretLen:]
	wantChecksum := computeAppPasswordChecksum(keyID, secret)
	if subtle.ConstantTimeCompare([]byte(givenChecksum), []byte(wantChecksum)) != 1 {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}
	return ParsedAppPassword{KeyID: keyID, Secret: secret}, nil
}

// NormalizeTokenPathPrefix validates and normalizes an optional path_prefix scope on a token.
// Empty string means unrestricted access. Non-empty paths are cleaned, NFC-normalized, and
// must start with "/" without traversal or .davd-tmp segments.
func NormalizeTokenPathPrefix(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", &appPasswordInputError{msg: "path_prefix must not contain NUL bytes"}
	}
	nfc := storage.NormalizePath(trimmed)
	for seg := range strings.SplitSeq(nfc, "/") {
		if seg == ".." {
			return "", &appPasswordInputError{msg: "path_prefix must not contain traversal segments"}
		}
		if seg == storage.StagingDirName {
			return "", &appPasswordInputError{msg: fmt.Sprintf("path_prefix must not reference %s", storage.StagingDirName)}
		}
	}
	if !strings.HasPrefix(nfc, "/") {
		nfc = "/" + nfc
	}
	cleaned := path.Clean(nfc)
	// Strip leading /dav if user pasted a full WebDAV path.
	if cleaned == "/dav" {
		return "", nil
	}
	if after, ok := strings.CutPrefix(cleaned, "/dav/"); ok {
		cleaned = "/" + after
	}
	if cleaned == "/" {
		return "", nil
	}
	// If user entered a home-relative folder like "/docs", scope under "/home/docs" unless already under /home or /shared.
	if cleaned != "/home" && !strings.HasPrefix(cleaned, "/home/") &&
		cleaned != "/shared" && !strings.HasPrefix(cleaned, "/shared/") {
		cleaned = "/home" + cleaned
	}
	return cleaned, nil
}

// MintAppPasswordRequest describes parameters for minting a new per-device app password.
type MintAppPasswordRequest struct {
	UserID     string
	Name       string
	ExpiryDays int
	ReadOnly   bool
	PathPrefix string
}

type cachedAppToken struct {
	token *store.AppToken
	user  *store.User
	epoch int64
}

// AppPasswordService mints, revokes, and verifies scoped app passwords with HMAC-SHA256 + 60 s caching.
type AppPasswordService struct {
	store         store.Store
	pepper        []byte
	requiredGroup string
	now           func() time.Time
	cache         *expirable.LRU[string, cachedAppToken]
	authEpoch     atomic.Int64
}

// AppPasswordOption configures an AppPasswordService (primarily for tests).
type AppPasswordOption func(*AppPasswordService)

// WithAppPasswordClock overrides time.Now on the AppPasswordService.
func WithAppPasswordClock(fn func() time.Time) AppPasswordOption {
	return func(s *AppPasswordService) {
		s.now = fn
	}
}

// NewAppPasswordService creates an AppPasswordService using the HKDF-derived pepper.
func NewAppPasswordService(st store.Store, mk *MasterKey, requiredGroup string, opts ...AppPasswordOption) *AppPasswordService {
	s := &AppPasswordService{
		store:         st,
		pepper:        mk.AppPasswordPepper,
		requiredGroup: requiredGroup,
		now:           time.Now,
		cache:         expirable.NewLRU[string, cachedAppToken](appTokenCacheSize, nil, appTokenCacheTTL),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Mint generates a new davd_<key_id>_<secret><checksum> app password, persists its HMAC-SHA256
// digest, and returns the plaintext token (displayed once) and stored metadata.
func (s *AppPasswordService) Mint(ctx context.Context, req MintAppPasswordRequest) (plaintext string, tok *store.AppToken, err error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		return "", nil, &appPasswordInputError{msg: "device name must be 1–100 characters"}
	}
	if !slices.Contains(AllowedAppPasswordDays, req.ExpiryDays) {
		return "", nil, &appPasswordInputError{msg: fmt.Sprintf("expiry must be one of 30, 90, or 365 days (got %d)", req.ExpiryDays)}
	}
	normPrefix, err := NormalizeTokenPathPrefix(req.PathPrefix)
	if err != nil {
		return "", nil, err
	}

	keyID, err := randomBase62(appPasswordKeyIDLen)
	if err != nil {
		return "", nil, fmt.Errorf("generate key_id: %w", err)
	}
	secret, err := randomSecret256Base62()
	if err != nil {
		return "", nil, fmt.Errorf("generate secret: %w", err)
	}
	checksum := computeAppPasswordChecksum(keyID, secret)
	plaintext = appPasswordPrefix + "_" + keyID + "_" + secret + checksum

	now := s.now().UTC()
	tok = &store.AppToken{
		KeyID:      keyID,
		UserID:     req.UserID,
		Name:       name,
		SecretHash: s.hashSecret(keyID, secret),
		ReadOnly:   req.ReadOnly,
		PathPrefix: normPrefix,
		ExpiresAt:  now.Add(time.Duration(req.ExpiryDays) * 24 * time.Hour),
		CreatedAt:  now,
	}
	if err := s.store.CreateAppToken(ctx, tok); err != nil {
		return "", nil, err
	}
	return plaintext, tok, nil
}

// Revoke revokes a token in SQLite and immediately evicts it from the in-memory cache.
func (s *AppPasswordService) Revoke(ctx context.Context, keyID string) error {
	if err := s.store.RevokeAppToken(ctx, keyID, s.now().UTC()); err != nil {
		return err
	}
	s.InvalidateToken(keyID)
	return nil
}

// InvalidateToken removes keyID from the 60 s verification cache immediately.
func (s *AppPasswordService) InvalidateToken(keyID string) {
	s.cache.Remove(keyID)
}

// ObserveAuthEpoch records the store's latest auth epoch; cached entries loaded under an
// older epoch are re-read from the store, picking up revocations made by other processes.
func (s *AppPasswordService) ObserveAuthEpoch(epoch int64) {
	s.authEpoch.Store(epoch)
}

// InvalidateUser removes all cached tokens belonging to userID immediately.
func (s *AppPasswordService) InvalidateUser(userID string) {
	for _, k := range s.cache.Keys() {
		if entry, ok := s.cache.Peek(k); ok && entry.user != nil && entry.user.ID == userID {
			s.cache.Remove(k)
		}
	}
}

// AuthenticateBasic verifies HTTP Basic Auth where password is an app password.
// The username is ignored for lookup (§2.2); key_id alone identifies the user.
func (s *AppPasswordService) AuthenticateBasic(ctx context.Context, _ string, password string) (*authz.Principal, error) {
	parsed, err := ParseAppPassword(password)
	if err != nil {
		return nil, ErrInvalidAppPassword
	}

	// Read the epoch before the store so a revocation racing this lookup still invalidates the entry.
	epoch := s.authEpoch.Load()
	entry, ok := s.cache.Get(parsed.KeyID)
	if !ok || entry.epoch != epoch {
		tok, err := s.store.GetAppToken(ctx, parsed.KeyID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrInvalidAppPassword
			}
			return nil, fmt.Errorf("lookup app token: %w", err)
		}
		u, err := s.store.GetUser(ctx, tok.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, ErrInvalidAppPassword
			}
			return nil, fmt.Errorf("lookup token owner: %w", err)
		}
		entry = cachedAppToken{token: tok, user: u, epoch: epoch}
		s.cache.Add(parsed.KeyID, entry)
	}

	// Verify HMAC-SHA256 digest in constant time.
	expectedHash := s.hashSecret(parsed.KeyID, parsed.Secret)
	if subtle.ConstantTimeCompare(expectedHash, entry.token.SecretHash) != 1 {
		return nil, ErrInvalidAppPassword
	}

	now := s.now().UTC()
	if entry.token.RevokedAt != nil || now.After(entry.token.ExpiresAt) {
		return nil, ErrInvalidAppPassword
	}
	if entry.user.Disabled || entry.user.DeletedAt != nil {
		return nil, ErrForbidden
	}
	// Fail closed on staleness if identity has not been revalidated within 24 hours (§2.4).
	if entry.user.IdentityValidatedAt == nil || now.Sub(*entry.user.IdentityValidatedAt) > IdentityStaleAfter {
		return nil, ErrIdentityStale
	}
	if s.requiredGroup != "" && !slices.Contains(entry.user.GroupsSnapshot, s.requiredGroup) {
		return nil, ErrForbidden
	}

	// Throttled hot-path usage tracking (coalesced in SQLiteStore, flushed <= 1/min).
	s.store.RecordTokenUsed(entry.token.KeyID, now)
	s.store.RecordUserSeen(entry.user.ID, now)

	return &authz.Principal{
		UserID:      entry.user.ID,
		Issuer:      entry.user.Issuer,
		Subject:     entry.user.Subject,
		DisplayName: entry.user.DisplayName,
		Email:       entry.user.Email,
		Groups:      slices.Clone(entry.user.GroupsSnapshot),
		AuthMethod:  "app_password",
		ReadOnly:    entry.token.ReadOnly,
		PathPrefix:  entry.token.PathPrefix,
	}, nil
}

func (s *AppPasswordService) hashSecret(keyID, secret string) []byte {
	mac := hmac.New(sha256.New, s.pepper)
	_, _ = mac.Write([]byte(keyID))
	_, _ = mac.Write([]byte{':'})
	_, _ = mac.Write([]byte(secret))
	return mac.Sum(nil)
}

func computeAppPasswordChecksum(keyID, secret string) string {
	sum := crc32.ChecksumIEEE([]byte(appPasswordPrefix + "_" + keyID + "_" + secret))
	return encodeBase62Uint64(uint64(sum), appPasswordChecksumLen)
}

func randomBase62(length int) (string, error) {
	out := make([]byte, length)
	// Rejection sampling: 248 = 62 * 4 eliminates modulo bias.
	const maxUnbiased = 248
	buf := make([]byte, length*2)
	i := 0
	for i < length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b < maxUnbiased {
				out[i] = base62Alphabet[b%62]
				i++
				if i == length {
					break
				}
			}
		}
	}
	return string(out), nil
}

func randomSecret256Base62() (string, error) {
	raw := make([]byte, 32) // 256 bits of CSPRNG entropy
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	n := new(big.Int).SetBytes(raw)
	base := big.NewInt(62)
	rem := new(big.Int)
	out := make([]byte, appPasswordSecretLen)
	for i := appPasswordSecretLen - 1; i >= 0; i-- {
		n.QuoRem(n, base, rem)
		out[i] = base62Alphabet[rem.Int64()]
	}
	return string(out), nil
}

func encodeBase62Uint64(v uint64, width int) string {
	out := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		out[i] = base62Alphabet[v%62]
		v /= 62
	}
	return string(out)
}

func isBase62(s string) bool {
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		if !isDigit && !isUpper && !isLower {
			return false
		}
	}
	return true
}
