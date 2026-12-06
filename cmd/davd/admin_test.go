package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestAdminUsersTokensAndRotateKey(t *testing.T) {
	t.Parallel()
	cfgPath := writeMinimalConfig(t, "127.0.0.1:18080")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	ctx := t.Context()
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
		PathPrefix: "/home/docs",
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

	// "unlimited" is not an alias for "default"; it is rejected and leaves the override intact.
	if code := run(ctx, []string{"admin", "--config", cfgPath, "quota", "set", u.ID, "unlimited"}, &out, &errBuf); code != 2 {
		t.Errorf("admin quota set unlimited exit=%d, want 2", code)
	}
	db3, _ = store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	gotU, _ = db3.GetUser(ctx, u.ID)
	_ = db3.Close()
	if gotU.QuotaBytes == nil || *gotU.QuotaBytes != 25*(1<<30) {
		t.Errorf("QuotaBytes after rejected quota set = %v, want 25GiB", gotU.QuotaBytes)
	}

	if code := run(ctx, []string{"admin", "--config", cfgPath, "quota", "set", u.ID, "default"}, &out, &errBuf); code != 0 {
		t.Fatalf("admin quota set default exit=%d stderr=%s", code, errBuf.String())
	}
	db3, _ = store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	gotU, _ = db3.GetUser(ctx, u.ID)
	_ = db3.Close()
	if gotU.QuotaBytes != nil {
		t.Errorf("QuotaBytes after quota set default = %v, want nil (default_quota)", *gotU.QuotaBytes)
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

	// Reconciliation is offline-only: it refuses to run while a server holds davd.lock.
	lock, err := storage.AcquireDataDirLock(dataDir, "serve", "test")
	if err != nil {
		t.Fatalf("AcquireDataDirLock: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "reconcile"}, &out, &errBuf); code == 0 {
		t.Errorf("admin reconcile succeeded while davd.lock was held")
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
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

func TestBackupRestoreDrillAndUserDeleteRestore(t *testing.T) {
	t.Parallel()
	cfgPath := writeMinimalConfig(t, "127.0.0.1:18080")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	ctx := t.Context()
	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}

	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	u, err := db.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/application/o/davd/",
		Subject:     "sub-backup",
		DisplayName: "Backup User",
		Email:       "backup@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	_ = db.UpdateUserIdentity(ctx, u.ID, []string{"dav-users"}, time.Now().UTC(), nil)

	appSvc := auth.NewAppPasswordService(db, mk, "dav-users")
	plaintext, _, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u.ID,
		Name:       "BackupDevice",
		ExpiryDays: 90,
		PathPrefix: "/home/docs",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	_ = db.Close()

	// Create a user file on disk.
	userFileDir := filepath.Join(dataDir, "users", u.ID)
	_ = os.MkdirAll(userFileDir, 0o700)
	_ = os.WriteFile(filepath.Join(userFileDir, "important.txt"), []byte("critical-payload"), 0o600)

	// 1. Run davd admin backup <dest>.
	backupDir := filepath.Join(t.TempDir(), "snap1")
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"admin", "--config", cfgPath, "backup", backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("admin backup exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true on backup: %s", errBuf.String())
	}

	// Verify backup artifacts (davd.db + davd.key with mode 0600).
	if _, err := os.Stat(filepath.Join(backupDir, "davd.db")); err != nil {
		t.Fatalf("backup missing davd.db: %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(backupDir, auth.MasterKeyFilename))
	if err != nil {
		t.Fatalf("backup missing davd.key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("backup davd.key mode = %o, want 0600", keyInfo.Mode().Perm())
	}

	// 2. Restore drill into a brand new data_dir (restoring davd.db + davd.key + files).
	restoreCfg := writeMinimalConfig(t, "127.0.0.1:18080")
	restoreDataDir := filepath.Join(filepath.Dir(restoreCfg), "data")
	_ = os.MkdirAll(filepath.Join(restoreDataDir, "users", u.ID), 0o700)

	dbBytes, _ := os.ReadFile(filepath.Join(backupDir, "davd.db"))
	keyBytes, _ := os.ReadFile(filepath.Join(backupDir, auth.MasterKeyFilename))
	_ = os.WriteFile(filepath.Join(restoreDataDir, "davd.db"), dbBytes, 0o600)
	_ = os.WriteFile(filepath.Join(restoreDataDir, auth.MasterKeyFilename), keyBytes, 0o600)
	_ = os.WriteFile(filepath.Join(restoreDataDir, "users", u.ID, "important.txt"), []byte("critical-payload"), 0o600)

	// Reconcile restored data_dir and verify quota healed + app password still verifies!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", restoreCfg, "reconcile"}, &out, &errBuf); code != 0 {
		t.Fatalf("restore reconcile exit=%d stderr=%s", code, errBuf.String())
	}

	restoredMK, _, err := auth.LoadOrCreateMasterKey(restoreDataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey restored: %v", err)
	}
	restoredDB, err := store.OpenSQLite(ctx, filepath.Join(restoreDataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite restored: %v", err)
	}
	defer restoredDB.Close()

	restoredUser, err := restoredDB.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser restored: %v", err)
	}
	if restoredUser.UsedBytes != int64(len("critical-payload")) {
		t.Errorf("restored used_bytes = %d, want %d", restoredUser.UsedBytes, len("critical-payload"))
	}
	restoredAppSvc := auth.NewAppPasswordService(restoredDB, restoredMK, "dav-users")
	if _, err := restoredAppSvc.AuthenticateBasic(ctx, "backup@example.com", plaintext); err != nil {
		t.Fatalf("app password failed after backup restore: %v", err)
	}

	// 3. davd admin users delete disables & revokes tokens immediately; users enable restores before 30 days.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", restoreCfg, "users", "delete", u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users delete exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"audit":true`) {
		t.Errorf("expected audit=true on users delete: %s", errBuf.String())
	}
	deletedUser, _ := restoredDB.GetUser(ctx, u.ID)
	if !deletedUser.Disabled || deletedUser.DeletedAt == nil {
		t.Fatalf("expected user disabled + deleted_at set, got %+v", deletedUser)
	}
	// Restore via users enable.
	if code := run(ctx, []string{"admin", "--config", restoreCfg, "users", "enable", u.ID}, &out, &errBuf); code != 0 {
		t.Fatalf("admin users enable restore exit=%d", code)
	}
	enabledUser, _ := restoredDB.GetUser(ctx, u.ID)
	if enabledUser.Disabled || enabledUser.DeletedAt != nil {
		t.Errorf("expected user restored (enabled + deleted_at nil), got %+v", enabledUser)
	}
}

func TestAdminRoutineKeyRotationKeepAndDropPrevious(t *testing.T) {
	t.Parallel()
	cfgPath := writeMinimalConfig(t, "127.0.0.1:18080")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	origKey, _ := os.ReadFile(filepath.Join(dataDir, auth.MasterKeyFilename))
	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "sub-rotate"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateUserIdentity(ctx, u.ID, nil, time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	svc := auth.NewAppPasswordService(db, mk, "")
	used, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "used", ExpiryDays: 30, PathPrefix: "/home/docs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Mint(ctx, auth.MintAppPasswordRequest{UserID: u.ID, Name: "idle", ExpiryDays: 30, PathPrefix: "/home/docs"}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	admin := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(ctx, append([]string{"admin", "--config", cfgPath, "rotate-key"}, args...), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}
	prevPath := filepath.Join(dataDir, auth.PreviousMasterKeyFilename)

	if code, _, _ := admin("--force"); code != 2 {
		t.Fatalf("--force without --drop-previous exit=%d, want 2", code)
	}
	if code, _, stderr := admin("--keep-previous"); code != 0 {
		t.Fatalf("--keep-previous exit=%d stderr=%s", code, stderr)
	}
	if prev, _ := os.ReadFile(prevPath); !bytes.Equal(prev, origKey) {
		t.Fatal("--keep-previous did not retain the old key as davd.key.previous")
	}
	if code, _, _ := admin("--keep-previous"); code != 1 {
		t.Fatalf("second --keep-previous exit=%d, want 1 while a previous key is retained", code)
	}

	backupDir := filepath.Join(t.TempDir(), "snap")
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"admin", "--config", cfgPath, "backup", backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("backup exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(backupDir, auth.PreviousMasterKeyFilename)); err != nil {
		t.Fatalf("backup is missing %s: %v", auth.PreviousMasterKeyFilename, err)
	}

	// Simulate the restarted server: the used credential re-keys, the idle one does not.
	ring, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	db, err = store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewAppPasswordService(db, ring, "").AuthenticateBasic(ctx, "", used); err != nil {
		t.Fatalf("credential after --keep-previous: %v", err)
	}
	_ = db.Close()

	code, _, stderr := admin("--drop-previous")
	if code != 1 || !strings.Contains(stderr, "1 live credential(s)") {
		t.Fatalf("--drop-previous with an idle credential exit=%d stderr=%s, want refusal naming 1 credential", code, stderr)
	}
	code, _, stderr = admin("--drop-previous", "--force")
	if code != 0 || !strings.Contains(stderr, `"mode":"drop_previous"`) || !strings.Contains(stderr, `"stale_credentials":1`) {
		t.Fatalf("--drop-previous --force exit=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(prevPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("davd.key.previous after drop: %v", err)
	}

	// Restoring the mid-rotation backup brings the previous key back with davd.key.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "--config", cfgPath, "restore", backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("restore exit=%d stderr=%s", code, errBuf.String())
	}
	if prev, _ := os.ReadFile(prevPath); !bytes.Equal(prev, origKey) {
		t.Fatal("restore did not reinstall davd.key.previous from the backup")
	}
}
