package auth

import (
	"bytes"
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
	// PreviousMasterKeyFilename holds the retired master key after
	// "davd admin rotate-key --keep-previous" until "--drop-previous" removes it.
	PreviousMasterKeyFilename = "davd.key.previous"
	masterKeySize             = 32
	// KeyIDSize is the length of a master-key identifier: the leading bytes of the
	// non-secret fingerprint SHA-256("davd-key-fingerprint\x00" || key).
	KeyIDSize = 8

	hkdfLabelCookieHash        = "davd-v1-cookie-hash"
	hkdfLabelCookieBlock       = "davd-v1-cookie-block"
	hkdfLabelAppPasswordPepper = "davd-v1-app-password-pepper" //nolint:gosec // HKDF domain separation label, not a secret
	hkdfLabelRefreshTokenEnc   = "davd-v1-refresh-token-enc"   //nolint:gosec // HKDF domain separation label, not a secret

	keyFingerprintDomain = "davd-key-fingerprint\x00"
	refreshEnvelopeAAD   = "davd-refresh-token-v2\x00"
)

// refreshEnvelopeV2Magic starts every v2 refresh-token ciphertext:
// magic || key ID || nonce || AES-256-GCM(ciphertext || tag), AAD = domain || magic || key ID || user ID.
var refreshEnvelopeV2Magic = []byte("dv2\x00")

// ErrPreviousKeyExists is returned by RotateMasterKey(keepPrevious=true) while an earlier
// routine rotation is still unfinished.
var ErrPreviousKeyExists = errors.New("a previous master key is still retained; finish that rotation with --drop-previous first")

// MasterKey holds the derived cryptographic subkeys for davd.
type MasterKey struct {
	CookieHashKey     []byte
	CookieBlockKey    []byte
	AppPasswordPepper []byte
	RefreshTokenKey   []byte

	// Previous is the retired key kept by "rotate-key --keep-previous" so credentials,
	// cookies, and refresh tokens produced under it stay valid until they are re-keyed.
	// It is nil outside a routine rotation and is never used to produce new values.
	Previous *MasterKey

	id [KeyIDSize]byte
}

// LogValue redacts all key material if a MasterKey is ever passed to log/slog.
func (*MasterKey) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

// ID returns the key's non-secret identifier (the first KeyIDSize fingerprint bytes).
func (m *MasterKey) ID() []byte {
	return m.id[:]
}

// Fingerprint returns the key's non-secret 16-hex-character fingerprint.
func (m *MasterKey) Fingerprint() string {
	return hex.EncodeToString(m.id[:])
}

// keyByID returns the active or previous key whose identifier is id, or nil.
func (m *MasterKey) keyByID(id []byte) *MasterKey {
	for _, k := range m.keys() {
		if bytes.Equal(k.id[:], id) {
			return k
		}
	}
	return nil
}

// keys returns the active key followed by the previous key, if one is retained.
func (m *MasterKey) keys() []*MasterKey {
	if m.Previous == nil {
		return []*MasterKey{m}
	}
	return []*MasterKey{m, m.Previous}
}

func keyIDOf(raw []byte) [KeyIDSize]byte {
	sum := sha256.Sum256(append([]byte(keyFingerprintDomain), raw...))
	var id [KeyIDSize]byte
	copy(id[:], sum[:KeyIDSize])
	return id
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
		id:                keyIDOf(raw),
	}, nil
}

// LoadOrCreateMasterKey loads <dataDir>/davd.key, or atomically generates a fresh
// 256-bit key (mode 0600) on first start (§7). A retained <dataDir>/davd.key.previous
// is loaded as MasterKey.Previous.
func LoadOrCreateMasterKey(dataDir string) (*MasterKey, bool, error) {
	keyPath := filepath.Join(dataDir, MasterKeyFilename)
	//nolint:gosec // keyPath is joined from configured dataDir and fixed MasterKeyFilename
	raw, err := os.ReadFile(keyPath)
	generated := false
	var mk *MasterKey
	switch {
	case err == nil:
		mk, err = DeriveMasterKey(raw)
		if err != nil {
			return nil, false, err
		}
	case errors.Is(err, os.ErrNotExist):
		mk, err = writeNewMasterKey(dataDir, keyPath)
		if err != nil {
			return nil, false, err
		}
		generated = true
	default:
		return nil, false, fmt.Errorf("read master key %q: %w", keyPath, err)
	}

	prev, err := loadPreviousMasterKey(dataDir)
	if err != nil {
		return nil, false, err
	}
	if prev != nil && prev.id != mk.id {
		mk.Previous = prev
	}
	return mk, generated, nil
}

func loadPreviousMasterKey(dataDir string) (*MasterKey, error) {
	path := filepath.Join(dataDir, PreviousMasterKeyFilename)
	//nolint:gosec // path is joined from configured dataDir and fixed PreviousMasterKeyFilename
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read previous master key %q: %w", path, err)
	}
	prev, err := DeriveMasterKey(raw)
	if err != nil {
		return nil, fmt.Errorf("previous master key %q: %w", path, err)
	}
	return prev, nil
}

// RotateMasterKey replaces <dataDir>/davd.key with a newly generated 256-bit key.
//
// Without keepPrevious it is a compromise response: any retained previous key is deleted
// first, so every session, app password, OAuth token, and stored IdP refresh token is
// invalid once davd restarts (§4.6, §7). With keepPrevious it is a routine rotation: the
// current key is retained as davd.key.previous so existing credentials keep working and
// are re-keyed on use; it fails with ErrPreviousKeyExists while an older previous key is
// still retained.
func RotateMasterKey(dataDir string, keepPrevious bool) (*MasterKey, error) {
	keyPath := filepath.Join(dataDir, MasterKeyFilename)
	prevPath := filepath.Join(dataDir, PreviousMasterKeyFilename)
	if !keepPrevious {
		// Delete the previous key before replacing davd.key so a crash in between can
		// never leave a compromised key accepted next to the new one.
		if _, err := DropPreviousMasterKey(dataDir); err != nil {
			return nil, err
		}
		return writeNewMasterKey(dataDir, keyPath)
	}

	//nolint:gosec // keyPath is joined from configured dataDir and fixed MasterKeyFilename
	current, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read master key %q: %w", keyPath, err)
	}
	if _, err := DeriveMasterKey(current); err != nil {
		return nil, err
	}
	//nolint:gosec // prevPath is joined from configured dataDir and fixed PreviousMasterKeyFilename
	existing, err := os.ReadFile(prevPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read previous master key %q: %w", prevPath, err)
	case !bytes.Equal(existing, current):
		// Equal bytes mean an earlier --keep-previous run stopped before installing the new key.
		return nil, ErrPreviousKeyExists
	}
	if err := writeKeyFile(dataDir, prevPath, current); err != nil {
		return nil, fmt.Errorf("retain previous master key: %w", err)
	}
	mk, err := writeNewMasterKey(dataDir, keyPath)
	if err != nil {
		return nil, err
	}
	mk.Previous, err = DeriveMasterKey(current)
	if err != nil {
		return nil, err
	}
	return mk, nil
}

// DropPreviousMasterKey deletes <dataDir>/davd.key.previous, finishing a routine rotation.
// Credentials still hashed or encrypted under that key stop working once davd restarts.
// It reports whether a previous key existed.
func DropPreviousMasterKey(dataDir string) (bool, error) {
	prevPath := filepath.Join(dataDir, PreviousMasterKeyFilename)
	if err := os.Remove(prevPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("remove previous master key: %w", err)
	}
	if err := syncDir(dataDir); err != nil {
		return true, fmt.Errorf("fsync data dir after removing previous master key: %w", err)
	}
	return true, nil
}

// WriteMasterKeyFile durably installs a 32-byte key as <dataDir>/<name> (mode 0600),
// fsyncing the file and dataDir. Used by restore to install davd.key and davd.key.previous.
func WriteMasterKeyFile(dataDir, name string, raw []byte) error {
	if name != MasterKeyFilename && name != PreviousMasterKeyFilename {
		return fmt.Errorf("unknown master key file %q", name)
	}
	if _, err := DeriveMasterKey(raw); err != nil {
		return err
	}
	return writeKeyFile(dataDir, filepath.Join(dataDir, name), raw)
}

func writeNewMasterKey(dataDir, keyPath string) (*MasterKey, error) {
	raw := make([]byte, masterKeySize)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := writeKeyFile(dataDir, keyPath, raw); err != nil {
		return nil, err
	}
	return DeriveMasterKey(raw)
}

// writeKeyFile atomically installs raw at path (mode 0600): write + fsync a temp file,
// rename it into place, then fsync dataDir so the rename is durable.
func writeKeyFile(dataDir, path string, raw []byte) error {
	tmpFile, err := os.CreateTemp(dataDir, ".davd-key-*")
	if err != nil {
		return fmt.Errorf("create temp master key: %w", err)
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
		return fmt.Errorf("chmod master key: %w", err)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write master key: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("fsync master key: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close master key: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("install master key: %w", err)
	}
	cleanup = false
	if err := syncDir(dataDir); err != nil {
		return fmt.Errorf("fsync data dir after installing master key: %w", err)
	}
	return nil
}

func syncDir(dir string) error {
	//nolint:gosec // dir is the configured data_dir
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (m *MasterKey) refreshGCM() (cipher.AEAD, error) {
	block, err := aes.NewCipher(m.RefreshTokenKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func refreshAAD(header []byte, userID string) []byte {
	aad := make([]byte, 0, len(refreshEnvelopeAAD)+len(header)+len(userID))
	aad = append(aad, refreshEnvelopeAAD...)
	aad = append(aad, header...)
	return append(aad, userID...)
}

// EncryptRefreshToken encrypts an IdP refresh token for userID into a v2 envelope under
// the active key. userID is bound as AES-256-GCM additional data, so a ciphertext copied
// to another user's row fails to decrypt.
func (m *MasterKey) EncryptRefreshToken(userID, plaintext string) ([]byte, error) {
	gcm, err := m.refreshGCM()
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, len(refreshEnvelopeV2Magic)+KeyIDSize)
	header = append(header, refreshEnvelopeV2Magic...)
	header = append(header, m.id[:]...)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(header)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, header...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, []byte(plaintext), refreshAAD(header, userID)), nil
}

// DecryptRefreshToken decrypts userID's stored refresh token. It accepts v2 envelopes
// under the active or previous key and legacy v1 ciphertexts (nonce || ciphertext, no
// AAD). current is false when the ciphertext should be re-encrypted under the active key.
func (m *MasterKey) DecryptRefreshToken(userID string, ciphertext []byte) (plaintext string, current bool, err error) {
	headerLen := len(refreshEnvelopeV2Magic) + KeyIDSize
	if len(ciphertext) > headerLen && bytes.HasPrefix(ciphertext, refreshEnvelopeV2Magic) {
		header := ciphertext[:headerLen]
		if k := m.keyByID(header[len(refreshEnvelopeV2Magic):]); k != nil {
			if pt, err := k.openRefresh(ciphertext[headerLen:], refreshAAD(header, userID)); err == nil {
				return pt, k == m, nil
			}
		}
		// Fall through: a legacy ciphertext whose random nonce happens to start with the magic.
	}
	for _, k := range m.keys() {
		if pt, err := k.openRefresh(ciphertext, nil); err == nil {
			return pt, false, nil
		}
	}
	return "", false, errors.New("decrypt refresh token: no retained key opens it")
}

func (m *MasterKey) openRefresh(sealed, aad []byte) (string, error) {
	gcm, err := m.refreshGCM()
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns+gcm.Overhead() {
		return "", errors.New("refresh token ciphertext too short")
	}
	plain, err := gcm.Open(nil, sealed[:ns], sealed[ns:], aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// RefreshTokenKeyID returns the key ID of a v2 refresh-token envelope, or nil for a
// legacy v1 ciphertext. It does not authenticate the ciphertext.
func RefreshTokenKeyID(ciphertext []byte) []byte {
	headerLen := len(refreshEnvelopeV2Magic) + KeyIDSize
	if len(ciphertext) > headerLen && bytes.HasPrefix(ciphertext, refreshEnvelopeV2Magic) {
		return ciphertext[len(refreshEnvelopeV2Magic):headerLen]
	}
	return nil
}

// MasterKeyFingerprint returns a non-secret identifier for <dataDir>/davd.key: the first
// 16 hex characters of SHA-256("davd-key-fingerprint\x00" || key). It returns "" if the
// key file does not exist.
func MasterKeyFingerprint(dataDir string) (string, error) {
	return keyFileFingerprint(filepath.Join(dataDir, MasterKeyFilename))
}

// PreviousMasterKeyFingerprint is MasterKeyFingerprint for <dataDir>/davd.key.previous.
func PreviousMasterKeyFingerprint(dataDir string) (string, error) {
	return keyFileFingerprint(filepath.Join(dataDir, PreviousMasterKeyFilename))
}

func keyFileFingerprint(path string) (string, error) {
	//nolint:gosec // path is the configured data_dir joined with a fixed key filename
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read master key: %w", err)
	}
	id := keyIDOf(raw)
	return hex.EncodeToString(id[:]), nil
}
