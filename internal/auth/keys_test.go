package auth_test

import (
	"bytes"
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

	// Refresh token AES-256-GCM round-trip.
	ct, err := mk1.EncryptRefreshToken("rt-secret-value")
	if err != nil {
		t.Fatalf("EncryptRefreshToken: %v", err)
	}
	pt, err := mk2.DecryptRefreshToken(ct)
	if err != nil || pt != "rt-secret-value" {
		t.Fatalf("DecryptRefreshToken = (%q, %v), want rt-secret-value", pt, err)
	}

	// Rotate invalidates old encrypted refresh tokens and changes pepper.
	mk3, err := auth.RotateMasterKey(dir)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if bytes.Equal(mk1.AppPasswordPepper, mk3.AppPasswordPepper) {
		t.Fatalf("RotateMasterKey did not change pepper")
	}
	if _, err := mk3.DecryptRefreshToken(ct); err == nil {
		t.Fatalf("expected rotated key to reject old refresh token ciphertext")
	}

	// LogValue must redact key material.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("key", "mk", mk3)
	if !strings.Contains(logBuf.String(), "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log output: %s", logBuf.String())
	}
}
