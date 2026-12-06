package auth_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/auth"
)

func TestMasterKeyLifecycleDerivationAndRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	mk1, generated1, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateMasterKey: %v", err)
	}
	if !generated1 {
		t.Fatalf("expected generated=true on first start")
	}

	fi, err := os.Stat(filepath.Join(dir, auth.MasterKeyFilename))
	if err != nil {
		t.Fatalf("stat davd.key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("davd.key mode = %o, want 0600", fi.Mode().Perm())
	}
	if fp, _ := auth.MasterKeyFingerprint(dir); fp != mk1.Fingerprint() {
		t.Errorf("MasterKeyFingerprint = %q, want key ID %q", fp, mk1.Fingerprint())
	}

	// Reload reuses exact same key material.
	mk2, generated2, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateMasterKey: %v", err)
	}
	if generated2 {
		t.Fatalf("expected generated=false on restart")
	}
	if !bytes.Equal(mk1.AppPasswordPepper, mk2.AppPasswordPepper) || !bytes.Equal(mk1.CookieHashKey, mk2.CookieHashKey) {
		t.Fatalf("derived subkeys changed across restart")
	}
	// All 4 subkeys must be distinct.
	if bytes.Equal(mk1.CookieHashKey, mk1.CookieBlockKey) || bytes.Equal(mk1.AppPasswordPepper, mk1.RefreshTokenKey) {
		t.Fatalf("derived subkeys must be distinct")
	}

	// Refresh token v2 envelope round-trip, bound to its user.
	ct, err := mk1.EncryptRefreshToken("user-a", "rt-secret-value")
	if err != nil {
		t.Fatalf("EncryptRefreshToken: %v", err)
	}
	if !bytes.Equal(auth.RefreshTokenKeyID(ct), mk1.ID()) {
		t.Fatalf("envelope key ID = %x, want %x", auth.RefreshTokenKeyID(ct), mk1.ID())
	}
	pt, current, err := mk2.DecryptRefreshToken("user-a", ct)
	if err != nil || pt != "rt-secret-value" || !current {
		t.Fatalf("DecryptRefreshToken = (%q, %v, %v), want (rt-secret-value, true, nil)", pt, current, err)
	}
	if _, _, err := mk2.DecryptRefreshToken("user-b", ct); err == nil {
		t.Fatal("ciphertext moved to another user's row decrypted, want AAD failure")
	}

	// Compromise rotation invalidates old refresh tokens and changes the pepper.
	mk3, err := auth.RotateMasterKey(dir, false)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if bytes.Equal(mk1.AppPasswordPepper, mk3.AppPasswordPepper) {
		t.Fatalf("RotateMasterKey did not change pepper")
	}
	if _, _, err := mk3.DecryptRefreshToken("user-a", ct); err == nil {
		t.Fatalf("expected rotated key to reject old refresh token ciphertext")
	}

	// LogValue must redact key material.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("key", "mk", mk3)
	if !strings.Contains(logBuf.String(), "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log output: %s", logBuf.String())
	}
}

// sealLegacyRefreshToken builds a pre-v2 ciphertext: nonce || AES-256-GCM(token), no AAD.
func sealLegacyRefreshToken(t *testing.T, mk *auth.MasterKey, token string) []byte {
	t.Helper()
	block, err := aes.NewCipher(mk.RefreshTokenKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return gcm.Seal(nonce, nonce, []byte(token), nil)
}

func TestRefreshTokenLegacyCiphertextStillDecrypts(t *testing.T) {
	t.Parallel()
	mk, _, err := auth.LoadOrCreateMasterKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	legacy := sealLegacyRefreshToken(t, mk, "rt-legacy")
	if auth.RefreshTokenKeyID(legacy) != nil {
		t.Fatal("legacy ciphertext reported a v2 key ID")
	}
	pt, current, err := mk.DecryptRefreshToken("any-user", legacy)
	if err != nil || pt != "rt-legacy" || current {
		t.Fatalf("DecryptRefreshToken(legacy) = (%q, %v, %v), want (rt-legacy, false, nil)", pt, current, err)
	}
}

func TestRoutineKeyRotationRetainsPreviousKeyUntilDropped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	oldKey, _, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	oldCT, err := oldKey.EncryptRefreshToken("user-a", "rt-old")
	if err != nil {
		t.Fatal(err)
	}
	legacyCT := sealLegacyRefreshToken(t, oldKey, "rt-legacy")

	if _, err := auth.RotateMasterKey(dir, true); err != nil {
		t.Fatalf("RotateMasterKey(keepPrevious): %v", err)
	}
	if fp, _ := auth.PreviousMasterKeyFingerprint(dir); fp != oldKey.Fingerprint() {
		t.Fatalf("previous key fingerprint = %q, want %q", fp, oldKey.Fingerprint())
	}
	mk, _, err := auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mk.Previous == nil || !bytes.Equal(mk.Previous.ID(), oldKey.ID()) || bytes.Equal(mk.ID(), oldKey.ID()) {
		t.Fatal("reloaded key ring does not hold the new key with the old key as previous")
	}
	for name, ct := range map[string][]byte{"v2": oldCT, "legacy": legacyCT} {
		if pt, current, err := mk.DecryptRefreshToken("user-a", ct); err != nil || current || pt == "" {
			t.Fatalf("%s ciphertext under previous key = (%q, %v, %v), want plaintext, stale", name, pt, current, err)
		}
	}

	// A second routine rotation must not silently discard the still-retained previous key.
	if _, err := auth.RotateMasterKey(dir, true); !errors.Is(err, auth.ErrPreviousKeyExists) {
		t.Fatalf("second RotateMasterKey(keepPrevious) = %v, want ErrPreviousKeyExists", err)
	}

	if dropped, err := auth.DropPreviousMasterKey(dir); err != nil || !dropped {
		t.Fatalf("DropPreviousMasterKey = (%v, %v), want (true, nil)", dropped, err)
	}
	mk, _, err = auth.LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mk.Previous != nil {
		t.Fatal("previous key still loaded after drop")
	}
	if _, _, err := mk.DecryptRefreshToken("user-a", oldCT); err == nil {
		t.Fatal("ciphertext under dropped key still decrypts")
	}

	// A compromise rotation deletes any retained previous key as well.
	if _, err := auth.RotateMasterKey(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.RotateMasterKey(dir, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, auth.PreviousMasterKeyFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("previous key after compromise rotation: stat err = %v, want not exist", err)
	}
}
