package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/store"
)

func TestAdminUsersTokensAndRotateKey(t *testing.T) {
	cfgPath := writeMinimalConfig(t, "127.0.0.1:0")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	ctx := context.Background()
	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	origKeyBytes, _ := os.ReadFile(filepath.Join(dataDir, auth.MasterKeyFilename))

	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	u, err := db.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/application/o/davd/",
		Subject:     "sub-admin-test",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	appSvc := auth.NewAppPasswordService(db, mk, "")
	_, tok, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "Laptop",
		ExpiryDays: 30,
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	_ = db.Close()

	// 1. davd admin users list
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"admin", "--config", cfgPath, "users", "list"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users list exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), u.ID) || !strings.Contains(out.String(), "alice@example.com") {
		t.Errorf("users list output missing user: %s", out.String())
	}

	// 2. davd admin users show <id>
	out.Reset()
	if code := run(ctx, []string{"admin", "users", "show", "--config", cfgPath, u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users show exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "subject: sub-admin-test") {
		t.Errorf("users show output: %s", out.String())
	}

	// 3. davd admin users disable / enable (emits audit=true)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "users", "disable", u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users disable exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true log on disable: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "users", "enable", u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users enable exit=%d stderr=%s", code, errBuf.String())
	}

	// 4. davd admin tokens list + revoke
	out.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "tokens", "list", "--user", u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin tokens list exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), tok.KeyID) {
		t.Errorf("tokens list missing key_id %s: %s", tok.KeyID, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "tokens", "revoke", tok.KeyID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin tokens revoke exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true log on token revoke: %s", errBuf.String())
	}

	// Verify revoked in DB.
	db2, _ := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	gotTok, _ := db2.GetAppToken(ctx, tok.KeyID)
	_ = db2.Close()
	if gotTok.RevokedAt == nil || time.Since(*gotTok.RevokedAt) > time.Minute {
		t.Errorf("expected token to be revoked in DB, got %+v", gotTok)
	}

	// 5. davd admin quota set + davd admin reconcile
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "quota", "set", u.ID, "25GiB"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin quota set exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true log on quota set: %s", errBuf.String())
	}

	db3, _ := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	gotU, _ := db3.GetUser(ctx, u.ID)
	_ = db3.Close()
	if gotU.QuotaBytes == nil || *gotU.QuotaBytes != 25*(1<<30) {
		t.Errorf("QuotaBytes after admin quota set = %v, want 25GiB", gotU.QuotaBytes)
	}

	// Put a file in u's home and run davd admin reconcile.
	uHome := filepath.Join(dataDir, "users", u.ID)
	_ = os.MkdirAll(uHome, 0o700)
	_ = os.WriteFile(filepath.Join(uHome, "data.bin"), []byte("1234567890"), 0o600)

	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "reconcile"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin reconcile exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "10 total bytes") {
		t.Errorf("reconcile output = %q, want 10 total bytes", out.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true log on reconcile: %s", errBuf.String())
	}

	// 6. davd admin rotate-key
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "rotate-key"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin rotate-key exit=%d stderr=%s", code, errBuf.String())
	}
	newKeyBytes, _ := os.ReadFile(filepath.Join(dataDir, auth.MasterKeyFilename))
	if bytes.Equal(origKeyBytes, newKeyBytes) {
		t.Fatalf("rotate-key did not replace davd.key")
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true log on rotate-key: %s", errBuf.String())
	}
}
