package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

const (
	// MasterKeyFilename is the auto-generated 256-bit master key file inside data_dir (§7).
	MasterKeyFilename = "davd.key"
	masterKeySize     = 32

	hkdfLabelCookieHash        = "davd-v1-cookie-hash"
	hkdfLabelCookieBlock       = "davd-v1-cookie-block"
	hkdfLabelAppPasswordPepper = "davd-v1-app-password-pepper" //nolint:gosec // HKDF domain separation label, not a secret
	hkdfLabelRefreshTokenEnc   = "davd-v1-refresh-token-enc"   //nolint:gosec // HKDF domain separation label, not a secret
)

// MasterKey holds the derived cryptographic subkeys for davd.
type MasterKey struct {
	CookieHashKey     []byte
	CookieBlockKey    []byte
	AppPasswordPepper []byte
	RefreshTokenKey   []byte
}

// LogValue redacts all key material if a MasterKey is ever passed to log/slog.
func (*MasterKey) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

// DeriveMasterKey derives all purpose-specific 256-bit subkeys from a 32-byte raw master key using HKDF-SHA256.
func DeriveMasterKey(raw []byte) (*MasterKey, error) {
	if len(raw) != masterKeySize {
		return nil, fmt.Errorf("master key must be %d bytes (got %d)", masterKeySize, len(raw))
	}
	cookieHash, err := hkdf.Key(sha256.New, raw, nil, hkdfLabelCookieHash, 32)
	if err != nil {
		return nil, fmt.Errorf("derive cookie hash key: %w", err)
	}
	cookieBlock, err := hkdf.Key(sha256.New, raw, nil, hkdfLabelCookieBlock, 32)
	if err != nil {
		return nil, fmt.Errorf("derive cookie block key: %w", err)
	}
	pepper, err := hkdf.Key(sha256.New, raw, nil, hkdfLabelAppPasswordPepper, 32)
	if err != nil {
		return nil, fmt.Errorf("derive app-password pepper: %w", err)
	}
	refreshKey, err := hkdf.Key(sha256.New, raw, nil, hkdfLabelRefreshTokenEnc, 32)
	if err != nil {
		return nil, fmt.Errorf("derive refresh-token key: %w", err)
	}
	return &MasterKey{
		CookieHashKey:     cookieHash,
		CookieBlockKey:    cookieBlock,
		AppPasswordPepper: pepper,
		RefreshTokenKey:   refreshKey,
	}, nil
}

// LoadOrCreateMasterKey loads <dataDir>/davd.key, or atomically generates a fresh
// 256-bit key (mode 0600) on first start (§7).
func LoadOrCreateMasterKey(dataDir string) (*MasterKey, bool, error) {
	keyPath := filepath.Join(dataDir, MasterKeyFilename)
	//nolint:gosec // keyPath is joined from configured dataDir and fixed MasterKeyFilename
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		mk, err := DeriveMasterKey(raw)
		return mk, false, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read master key %q: %w", keyPath, err)
	}

	mk, err := writeNewMasterKey(dataDir, keyPath)
	if err != nil {
		return nil, false, err
	}
	return mk, true, nil
}

// RotateMasterKey atomically replaces <dataDir>/davd.key with a newly generated 256-bit key.
// Rotating invalidates all existing sessions, app passwords, and encrypted refresh tokens (§4.6, §7).
func RotateMasterKey(dataDir string) (*MasterKey, error) {
	keyPath := filepath.Join(dataDir, MasterKeyFilename)
	return writeNewMasterKey(dataDir, keyPath)
}

func writeNewMasterKey(dataDir, keyPath string) (*MasterKey, error) {
	raw := make([]byte, masterKeySize)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}

	tmpFile, err := os.CreateTemp(dataDir, ".davd-key-*")
	if err != nil {
		return nil, fmt.Errorf("create temp master key: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod master key: %w", err)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write master key: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("fsync master key: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close master key: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		return nil, fmt.Errorf("install master key: %w", err)
	}
	cleanup = false

	// Best-effort parent directory fsync.
	//nolint:gosec // dataDir is the configured storage root directory
	if dir, err := os.Open(dataDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}

	return DeriveMasterKey(raw)
}

// EncryptRefreshToken encrypts a refresh token string with AES-256-GCM under RefreshTokenKey.
func (m *MasterKey) EncryptRefreshToken(plaintext string) ([]byte, error) {
	block, err := aes.NewCipher(m.RefreshTokenKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

// DecryptRefreshToken decrypts an AES-256-GCM encrypted refresh token.
func (m *MasterKey) DecryptRefreshToken(ciphertext []byte) (string, error) {
	block, err := aes.NewCipher(m.RefreshTokenKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns+gcm.Overhead() {
		return "", errors.New("refresh token ciphertext too short")
	}
	plain, err := gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt refresh token: %w", err)
	}
	return string(plain), nil
}

// MasterKeyFingerprint returns a non-secret identifier for <dataDir>/davd.key: the first
// 16 hex characters of SHA-256("davd-key-fingerprint\x00" || key). It returns "" if the
// key file does not exist.
func MasterKeyFingerprint(dataDir string) (string, error) {
	//nolint:gosec // path is the configured data_dir joined with the fixed MasterKeyFilename
	raw, err := os.ReadFile(filepath.Join(dataDir, MasterKeyFilename))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read master key: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte("davd-key-fingerprint\x00"))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}
