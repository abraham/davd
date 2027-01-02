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
	oauthAccessPrefix      = "davd_oa"
	oauthRefreshPrefix     = "davd_or"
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

// ParsedAppPassword holds the validated components of a <prefix>_<key_id>_<secret><checksum> token.
type ParsedAppPassword struct {
	KeyID  string
	Secret string
}

// ParseAppPassword parses and checksum-verifies davd_<key_id>_<secret><checksum> without any DB lookup (§3.2).
func ParseAppPassword(raw string) (ParsedAppPassword, error) {
	return parseCredential(raw, appPasswordPrefix)
}

// ParseOAuthAccessToken parses and checksum-verifies davd_oa_<key_id>_<secret><checksum> (§2.5).
func ParseOAuthAccessToken(raw string) (ParsedAppPassword, error) {
	return parseCredential(raw, oauthAccessPrefix)
}

// ParseOAuthRefreshToken parses and checksum-verifies davd_or_<key_id>_<secret><checksum> (§2.5).
func ParseOAuthRefreshToken(raw string) (ParsedAppPassword, error) {
	return parseCredential(raw, oauthRefreshPrefix)
}

// parseCredential validates <prefix>_<key_id>_<secret><checksum>. Because key_id is a fixed
// 12 base62 characters, the app password prefix "davd" never matches "davd_oa_…" tokens.
func parseCredential(raw, prefix string) (ParsedAppPassword, error) {
	rest, ok := strings.CutPrefix(raw, prefix+"_")
	if !ok {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}
	keyID, tail, ok := strings.Cut(rest, "_")
	if !ok || len(keyID) != appPasswordKeyIDLen || len(tail) != appPasswordSecretLen+appPasswordChecksumLen {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}
	if !isBase62(keyID) || !isBase62(tail) {
		return ParsedAppPassword{}, ErrInvalidAppPassword
	}

	secret := tail[:appPasswordSecretLen]
	givenChecksum := tail[appPasswordSecretLen:]
	wantChecksum := computeCredentialChecksum(prefix, keyID, secret)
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
		if storage.IsStagingDirName(seg) {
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

// errUnscopedCredential is returned when a credential scope does not name exactly one vault or share.
var errUnscopedCredential = &appPasswordInputError{msg: "app passwords must be scoped to a single vault (/home/<vault>) or share (/shared/<share>)"}

// ValidateCredentialScope requires a normalized path_prefix to be exactly /home/<vault>
// (a non-hidden top-level vault) or /shared/<share>, so every new credential is bound to a
// unit whose lifecycle davd controls (§3.3, §5.1).
func ValidateCredentialScope(prefix string) error {
	if vault, ok := strings.CutPrefix(prefix, "/home/"); ok {
		if vault == "" || strings.Contains(vault, "/") || strings.HasPrefix(vault, ".") {
			return errUnscopedCredential
		}
		return nil
	}
	if share, ok := strings.CutPrefix(prefix, "/shared/"); ok {
		if share == "" || strings.Contains(share, "/") {
			return errUnscopedCredential
		}
		return nil
	}
	return errUnscopedCredential
}

// MintAppPasswordRequest describes parameters for minting a new per-device app password.
type MintAppPasswordRequest struct {
	UserID     string
	Name       string
	ExpiryDays int
	ReadOnly   bool
	PathPrefix string
	// AllowedOrigins are browser origins (CORS) the app password may be used from.
	AllowedOrigins []string
}

type cachedAppToken struct {
	token *store.AppToken
	user  *store.User
	epoch int64
}

// AppPasswordService mints, revokes, and verifies davd-issued scoped credentials (app
// passwords and OAuth broker tokens) with HMAC-SHA256 digests and 60 s caching.
type AppPasswordService struct {
	store         store.Store
	keys          *MasterKey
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

// NewAppPasswordService creates an AppPasswordService using the HKDF-derived pepper of mk
// (and of mk.Previous, for credentials hashed before a routine key rotation).
func NewAppPasswordService(st store.Store, mk *MasterKey, requiredGroup string, opts ...AppPasswordOption) *AppPasswordService {
	s := &AppPasswordService{
		store:         st,
		keys:          mk,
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
	if err := ValidateCredentialScope(normPrefix); err != nil {
		return "", nil, err
	}
	origins, err := normalizeAllowedOrigins(req.AllowedOrigins)
	if err != nil {
		return "", nil, err
	}

	plaintext, keyID, secretHash, err := s.newCredential(appPasswordPrefix)
	if err != nil {
		return "", nil, err
	}

	now := s.now().UTC()
	tok = &store.AppToken{
		KeyID:          keyID,
		UserID:         req.UserID,
		Name:           name,
		Kind:           store.TokenKindAppPassword,
		SecretHash:     secretHash,
		ReadOnly:       req.ReadOnly,
		PathPrefix:     normPrefix,
		ExpiresAt:      now.Add(time.Duration(req.ExpiryDays) * 24 * time.Hour),
		CreatedAt:      now,
		AllowedOrigins: origins,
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

// InvalidateTokens removes every key in keyIDs from the verification cache immediately.
func (s *AppPasswordService) InvalidateTokens(keyIDs []string) {
	for _, k := range keyIDs {
		s.cache.Remove(k)
	}
}

// hashOAuthCode returns the HMAC digest under which an authorization code is stored.
// The "oauth-code" domain cannot collide with 12-character base62 key IDs. Codes are looked
// up by digest and live 60 s, so they use only the active key and are never key-tagged.
func (s *AppPasswordService) hashOAuthCode(code string) []byte {
	return hmacSecret(s.keys.AppPasswordPepper, "oauth-code", code)
}

// newOAuthTokenPair builds (but does not persist) a grant's access token and, when
// withRefresh is set, a refresh token expiring at refreshExpiry. tmpl supplies the shared
// grant fields and CreatedAt.
func (s *AppPasswordService) newOAuthTokenPair(tmpl store.AppToken, withRefresh bool, refreshExpiry time.Time) (access string, accessTok *store.AppToken, refresh string, refreshTok *store.AppToken, err error) {
	access, keyID, hash, err := s.newCredential(oauthAccessPrefix)
	if err != nil {
		return "", nil, "", nil, err
	}
	at := tmpl
	at.KeyID, at.SecretHash, at.Kind = keyID, hash, store.TokenKindOAuthAccess
	at.ExpiresAt = tmpl.CreatedAt.Add(OAuthAccessTokenLifetime)
	if withRefresh && refreshExpiry.Before(at.ExpiresAt) {
		at.ExpiresAt = refreshExpiry
	}
	accessTok = &at
	if !withRefresh {
		return access, accessTok, "", nil, nil
	}
	refresh, keyID, hash, err = s.newCredential(oauthRefreshPrefix)
	if err != nil {
		return "", nil, "", nil, err
	}
	rt := tmpl
	rt.KeyID, rt.SecretHash, rt.Kind, rt.ExpiresAt = keyID, hash, store.TokenKindOAuthRefresh, refreshExpiry
	return access, accessTok, refresh, &rt, nil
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

// newCredential generates <prefix>_<key_id>_<secret><checksum> and the HMAC digest to store.
func (s *AppPasswordService) newCredential(prefix string) (plaintext, keyID string, secretHash []byte, err error) {
	keyID, err = randomBase62(appPasswordKeyIDLen)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate key_id: %w", err)
	}
	secret, err := randomSecret256Base62()
	if err != nil {
		return "", "", nil, fmt.Errorf("generate secret: %w", err)
	}
	plaintext = prefix + "_" + keyID + "_" + secret + computeCredentialChecksum(prefix, keyID, secret)
	return plaintext, keyID, s.hashSecret(keyID, secret), nil
}

// AuthenticateBasic verifies HTTP Basic Auth where password is an app password.
// The username is ignored for lookup (§3.2); key_id alone identifies the user.
func (s *AppPasswordService) AuthenticateBasic(ctx context.Context, _ string, password string) (*authz.Principal, error) {
	parsed, err := ParseAppPassword(password)
	if err != nil {
		return nil, ErrInvalidAppPassword
	}
	return s.authenticate(ctx, parsed, store.TokenKindAppPassword, MethodAppPassword)
}

// AuthenticateBearer verifies an OAuth broker access token (davd_oa_…) sent as
// Authorization: Bearer (§2.5). Any other value is rejected without a store lookup.
func (s *AppPasswordService) AuthenticateBearer(ctx context.Context, token string) (*authz.Principal, error) {
	parsed, err := ParseOAuthAccessToken(token)
	if err != nil {
		return nil, ErrInvalidAppPassword
	}
	return s.authenticate(ctx, parsed, store.TokenKindOAuthAccess, MethodOAuthBearer)
}

// lookupCredential verifies a parsed credential's digest and returns its token row (fresh
// from the store, bypassing the cache) when it matches kind. Used by the token endpoint.
func (s *AppPasswordService) lookupCredential(ctx context.Context, parsed ParsedAppPassword, kind string) (*store.AppToken, error) {
	tok, err := s.store.GetAppToken(ctx, parsed.KeyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidAppPassword
		}
		return nil, err
	}
	if ok, _ := s.verifySecret(parsed.KeyID, parsed.Secret, tok.SecretHash); !ok || tok.Kind != kind {
		return nil, ErrInvalidAppPassword
	}
	return tok, nil
}

func (s *AppPasswordService) authenticate(ctx context.Context, parsed ParsedAppPassword, kind, method string) (*authz.Principal, error) {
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

	// Verify HMAC-SHA256 digest in constant time, and that the credential is used only
	// through its own scheme (app passwords via Basic, access tokens via Bearer).
	ok, stale := s.verifySecret(parsed.KeyID, parsed.Secret, entry.token.SecretHash)
	if !ok || entry.token.Kind != kind {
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
	if stale {
		s.rekeySecretHash(ctx, parsed, entry)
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
		AuthMethod:  method,
		ReadOnly:    entry.token.ReadOnly,
		PathPrefix:  entry.token.PathPrefix,
		// OAuth broker tokens never carry origins, so they are native-client only.
		AllowedOrigins: slices.Clone(entry.token.AllowedOrigins),
	}, nil
}

// secretHashV2Tag starts every key-tagged digest: tag || master key ID || HMAC-SHA256.
// Untagged 32-byte digests predate key IDs and are verified against every retained key.
const (
	secretHashV2Tag = 0x02
	secretHashV2Len = 1 + KeyIDSize + sha256.Size
)

// hashSecret returns the key-tagged digest stored for a new credential under the active key.
func (s *AppPasswordService) hashSecret(keyID, secret string) []byte {
	out := make([]byte, 0, secretHashV2Len)
	out = append(out, secretHashV2Tag)
	out = append(out, s.keys.ID()...)
	return append(out, hmacSecret(s.keys.AppPasswordPepper, keyID, secret)...)
}

// verifySecret reports whether secret matches the stored digest, and whether that digest
// should be replaced by one under the active key (legacy untagged or previous-key digest).
func (s *AppPasswordService) verifySecret(keyID, secret string, stored []byte) (ok, stale bool) {
	if len(stored) == secretHashV2Len && stored[0] == secretHashV2Tag {
		k := s.keys.keyByID(stored[1 : 1+KeyIDSize])
		if k == nil {
			return false, false
		}
		if subtle.ConstantTimeCompare(hmacSecret(k.AppPasswordPepper, keyID, secret), stored[1+KeyIDSize:]) != 1 {
			return false, false
		}
		return true, k != s.keys
	}
	for _, k := range s.keys.keys() {
		if subtle.ConstantTimeCompare(hmacSecret(k.AppPasswordPepper, keyID, secret), stored) == 1 {
			return true, true
		}
	}
	return false, false
}

// rekeySecretHash replaces a verified credential's digest with one under the active key so
// it keeps working after the previous key is dropped. Failure only delays re-keying.
func (s *AppPasswordService) rekeySecretHash(ctx context.Context, parsed ParsedAppPassword, entry cachedAppToken) {
	newHash := s.hashSecret(parsed.KeyID, parsed.Secret)
	if err := s.store.UpdateAppTokenSecretHash(ctx, parsed.KeyID, entry.token.SecretHash, newHash); err != nil {
		return
	}
	tok := *entry.token
	tok.SecretHash = newHash
	entry.token = &tok
	s.cache.Add(parsed.KeyID, entry)
}

// SecretHashKeyID returns the master key ID a stored credential digest is tagged with, or
// nil for a legacy untagged digest.
func SecretHashKeyID(stored []byte) []byte {
	if len(stored) == secretHashV2Len && stored[0] == secretHashV2Tag {
		return stored[1 : 1+KeyIDSize]
	}
	return nil
}

func hmacSecret(pepper []byte, keyID, secret string) []byte {
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(keyID))
	_, _ = mac.Write([]byte{':'})
	_, _ = mac.Write([]byte(secret))
	return mac.Sum(nil)
}

func computeCredentialChecksum(prefix, keyID, secret string) string {
	sum := crc32.ChecksumIEEE([]byte(prefix + "_" + keyID + "_" + secret))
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
