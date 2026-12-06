package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
	"github.com/abraham/davd/migrations"
)

func subsetMigrationsFS(t *testing.T, maxVersion int) fs.FS {
	t.Helper()
	mfs := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".sql" {
			continue
		}
		var ver int
		if _, err := fmt.Sscanf(e.Name(), "%d_", &ver); err != nil {
			t.Fatalf("parse %q: %v", e.Name(), err)
		}
		if ver <= maxVersion {
			data, err := fs.ReadFile(migrations.FS, e.Name())
			if err != nil {
				t.Fatalf("read %q: %v", e.Name(), err)
			}
			mfs[e.Name()] = &fstest.MapFile{Data: data}
		}
	}
	return mfs
}

func sha256File(t *testing.T, path string) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return sha256.Sum256(raw)
}

func writeConfigWithOptions(t *testing.T, listen string, autoMigrate bool) string {
	t.Helper()
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "oidc_secret")
	if err := os.WriteFile(secretPath, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	dataDir := filepath.Join(dir, "data")
	var extra strings.Builder
	if listen != "" {
		fmt.Fprintf(&extra, "listen: %s\n", listen)
	}
	if autoMigrate {
		extra.WriteString("auto_migrate: true\n")
	}
	content := fmt.Sprintf(`public_url: https://dav.example.com
data_dir: %s
%soidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: %s
`, dataDir, extra.String(), secretPath)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("davd version exit=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"davd ", "schema_version: ", "storage_format: 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("version output %q missing %q", out, want)
		}
	}

	stderr.Reset()
	if code := run(t.Context(), []string{"version", "extra"}, &stdout, &stderr); code != 2 {
		t.Errorf("davd version with extra arg exit=%d, want 2", code)
	}
}

func TestServerSingleInstanceLockAndOnlineAdminOps(t *testing.T) {
	t.Parallel()
	addr := pickFreePort(t)
	cfgPath := writeMinimalConfig(t, addr)
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")

	ctx, cancel := context.WithCancel(t.Context())
	var stdout1, stderr1 bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- run(ctx, []string{"--config", cfgPath}, &stdout1, &stderr1)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{}) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{}) != 0 {
		cancel()
		<-exitCh
		t.Fatalf("server 1 did not become healthy: %s", stdout1.String())
	}

	// Simulate an active staged upload inside .davd-tmp.
	stagingFile := filepath.Join(dataDir, "users", "u1", storage.StagingDirName, "inflight.part")
	if err := os.MkdirAll(filepath.Dir(stagingFile), 0o700); err != nil {
		t.Fatalf("mkdir staging: %v", err)
	}
	if err := os.WriteFile(stagingFile, []byte("uploading"), 0o600); err != nil {
		t.Fatalf("write staging file: %v", err)
	}

	// Second server instance must fail immediately without deleting server 1's staged upload.
	var stdout2, stderr2 bytes.Buffer
	if code := run(t.Context(), []string{"--config", cfgPath}, &stdout2, &stderr2); code != 1 {
		t.Errorf("second server exit=%d, want 1", code)
	}
	if _, err := os.Stat(stagingFile); err != nil {
		t.Errorf("second server touched active staging file: %v", err)
	}

	// davd admin migrate up must fail while server 1 holds davd.lock.
	var out, errBuf bytes.Buffer
	if code := run(t.Context(), []string{"admin", "migrate", "up", "--config", cfgPath}, &out, &errBuf); code != 1 {
		t.Errorf("migrate up while running exit=%d, want 1", code)
	}

	// davd admin migrate status and davd admin backup must succeed online without davd.lock.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"admin", "migrate", "status", "--check", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Errorf("online migrate status --check exit=%d stderr=%s", code, errBuf.String())
	}

	backupDir := filepath.Join(t.TempDir(), "online-snap")
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"admin", "backup", "--config", cfgPath, backupDir}, &out, &errBuf); code != 0 {
		t.Errorf("online backup exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(backupDir, storage.FormatFilename)); err != nil {
		t.Errorf("online backup missing davd.format: %v", err)
	}

	cancel()
	if code := <-exitCh; code != 0 {
		t.Fatalf("server 1 exit=%d stderr=%s", code, stderr1.String())
	}

	// After clean shutdown, migrate up acquires davd.lock cleanly and reports up to date.
	out.Reset()
	errBuf.Reset()
	if code := run(t.Context(), []string{"admin", "migrate", "up", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("migrate up after shutdown exit=%d stderr=%s", code, errBuf.String())
	}
}

func TestManualMigrateWorkflowAndFailClosedStartup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	addr := pickFreePort(t)
	cfgPath := writeMinimalConfig(t, addr)
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	dbPath := filepath.Join(dataDir, "davd.db")

	// Seed a v1 database.
	if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 1))); err != nil {
		t.Fatalf("seed v1 db: %v", err)
	}
	beforeHash := sha256File(t, dbPath)

	// 1. migrate status --check exits 3 (pending) and does not mutate davd.db or create davd.format.
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"admin", "migrate", "status", "--check", "--config", cfgPath}, &out, &errBuf); code != 3 {
		t.Fatalf("migrate status --check exit=%d, want 3 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if sha256File(t, dbPath) != beforeHash {
		t.Fatalf("migrate status mutated davd.db")
	}

	// 2. Starting server refuses with exit 1 and logs remediation with actual config path.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"--config", cfgPath}, &out, &errBuf); code != 1 {
		t.Fatalf("server start on outdated db exit=%d, want 1", code)
	}
	var logEntry map[string]any
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &logEntry); err != nil {
		t.Fatalf("expected JSON error log, got %q: %v", out.String(), err)
	}
	if logEntry["msg"] != "database schema migration required" {
		t.Errorf("log msg = %v, want database schema migration required", logEntry["msg"])
	}
	remediation, _ := logEntry["remediation"].(string)
	if !strings.Contains(remediation, "--config "+cfgPath) {
		t.Errorf("remediation %q does not interpolate actual config path %q", remediation, cfgPath)
	}
	if sha256File(t, dbPath) != beforeHash {
		t.Fatalf("refused server start mutated davd.db")
	}

	// 3. davd admin users list refuses on outdated schema without mutating davd.db.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "users", "list", "--config", cfgPath}, &out, &errBuf); code != 1 {
		t.Fatalf("admin users list on outdated db exit=%d, want 1", code)
	}
	if sha256File(t, dbPath) != beforeHash {
		t.Fatalf("admin users list mutated davd.db")
	}

	// 4. davd admin backup succeeds on outdated schema without mutating davd.db.
	preBackup := filepath.Join(t.TempDir(), "pre-migrate")
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "backup", "--config", cfgPath, preBackup}, &out, &errBuf); code != 0 {
		t.Fatalf("admin backup on outdated db exit=%d stderr=%s", code, errBuf.String())
	}
	if sha256File(t, dbPath) != beforeHash {
		t.Fatalf("admin backup mutated davd.db")
	}

	// 5. davd admin migrate up migrates v1 -> target, writes davd.format, emits admin_migrate_up.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "migrate", "up", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("admin migrate up exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"event":"admin_migrate_up"`) {
		t.Errorf("expected admin_migrate_up audit event, got %s", errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, storage.FormatFilename)); err != nil {
		t.Fatalf("migrate up did not write davd.format: %v", err)
	}

	// 6. migrate status --check now exits 0 and second migrate up is a no-op.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "migrate", "status", "--check", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("migrate status --check after up exit=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "migrate", "up", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("second migrate up exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "already up to date") {
		t.Errorf("expected already up to date message, got %q", out.String())
	}
}

func TestOptInAutoMigrateOnStartup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("config auto_migrate migrates without creating davd-managed snapshots", func(t *testing.T) {
		t.Parallel()
		addr := pickFreePort(t)
		cfgPath := writeConfigWithOptions(t, addr, true)
		dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatalf("mkdir dataDir: %v", err)
		}
		if _, err := store.MigrateUp(ctx, filepath.Join(dataDir, "davd.db"), store.WithMigrationsFS(subsetMigrationsFS(t, 1))); err != nil {
			t.Fatalf("seed v1 db: %v", err)
		}

		srvCtx, cancel := context.WithCancel(ctx)
		var stdout, stderr bytes.Buffer
		exitCh := make(chan int, 1)
		go func() {
			exitCh <- run(srvCtx, []string{"--config", cfgPath}, &stdout, &stderr)
		}()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if run(ctx, []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{}) == 0 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		healthy := run(ctx, []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{}) == 0
		cancel()
		code := <-exitCh
		if !healthy || code != 0 {
			t.Fatalf("auto_migrate server healthy=%t code=%d stdout=%s stderr=%s", healthy, code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `"event":"auto_migrate_up"`) {
			t.Errorf("expected auto_migrate_up audit event in stdout: %s", stdout.String())
		}
		if _, err := os.Stat(filepath.Join(dataDir, storage.FormatFilename)); err != nil {
			t.Errorf("auto_migrate did not write davd.format: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, ".davd-backups")); !os.IsNotExist(err) {
			t.Errorf("davd must not create automatic .davd-backups directory")
		}
	})

	t.Run("auto_migrate still fails closed on newer storage format", func(t *testing.T) {
		t.Parallel()
		cfgPath := writeConfigWithOptions(t, pickFreePort(t), true)
		dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
		if err := storage.WriteFormat(dataDir, storage.CurrentFormatVersion+1); err != nil {
			t.Fatalf("WriteFormat: %v", err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(ctx, []string{"--config", cfgPath}, &stdout, &stderr); code != 1 {
			t.Fatalf("auto_migrate on newer storage format exit=%d, want 1", code)
		}
	})
}

func TestAdminRestoreCLIAndKeyPairing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cfgPath := writeMinimalConfig(t, "127.0.0.1:18080")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}
	if err := storage.WriteFormat(dataDir, storage.CurrentFormatVersion); err != nil {
		t.Fatalf("WriteFormat: %v", err)
	}
	dbPath := filepath.Join(dataDir, "davd.db")
	db, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	u1, err := db.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/application/o/davd/",
		Subject:     "restore-u1",
		DisplayName: "Original",
		Email:       "orig@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	_ = db.UpdateUserIdentity(ctx, u1.ID, []string{"dav-users"}, time.Now().UTC(), nil)
	appSvc := auth.NewAppPasswordService(db, mk, "dav-users")
	plaintext, _, err := appSvc.Mint(ctx, auth.MintAppPasswordRequest{
		UserID:     u1.ID,
		Name:       "Device",
		ExpiryDays: 30,
		PathPrefix: "/home/Notes",
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	_ = db.Close()

	// Take backup (includes davd.db + davd.key + davd.format).
	backupDir := filepath.Join(t.TempDir(), "snap")
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"admin", "backup", "--config", cfgPath, backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("admin backup exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"format_backed_up":true`) {
		t.Errorf("expected format_backed_up:true in backup audit log: %s", errBuf.String())
	}

	// Mutate live DB (add second user), leave stale -wal file, and rotate davd.key.
	db2, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict))
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	u2, err := db2.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/application/o/davd/",
		Subject:     "restore-u2",
		DisplayName: "PostBackup",
		Email:       "post@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser u2: %v", err)
	}
	_ = db2.Close()
	if err := os.WriteFile(dbPath+"-wal", []byte("stale-wal-garbage"), 0o600); err != nil {
		t.Fatalf("write stale wal: %v", err)
	}
	if _, err := auth.RotateMasterKey(dataDir, false); err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}

	// Restore backup: must clean stale -wal, restore davd.db + davd.key + davd.format, and report key_changed=true.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "restore", "--config", cfgPath, backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("admin restore exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"event":"admin_restore"`) || !strings.Contains(errBuf.String(), `"key_changed":true`) {
		t.Errorf("unexpected restore audit log: %s", errBuf.String())
	}
	if _, err := os.Stat(dbPath + "-wal"); !os.IsNotExist(err) {
		t.Errorf("restore did not remove stale -wal file")
	}

	// Verify restored state: u2 gone, u1 present, original App Password verifies with restored key.
	restoredMK, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey after restore: %v", err)
	}
	restoredDB, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict))
	if err != nil {
		t.Fatalf("OpenSQLite after restore: %v", err)
	}
	defer restoredDB.Close()
	if _, err := restoredDB.GetUser(ctx, u2.ID); err == nil {
		t.Errorf("expected post-backup user u2 to be absent after restore")
	}
	if _, err := auth.NewAppPasswordService(restoredDB, restoredMK, "dav-users").AuthenticateBasic(ctx, "orig@example.com", plaintext); err != nil {
		t.Fatalf("original App Password failed after restore: %v", err)
	}
	_ = restoredDB.Close()

	// Missing davd.key in backup fails closed while data_dir has an existing key, unless --keep-existing-key is set.
	if err := os.Remove(filepath.Join(backupDir, auth.MasterKeyFilename)); err != nil {
		t.Fatalf("remove key from backup: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "restore", "--config", cfgPath, backupDir}, &out, &errBuf); code != 1 {
		t.Fatalf("restore without key exit=%d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"admin", "restore", "--keep-existing-key", "--config", cfgPath, backupDir}, &out, &errBuf); code != 0 {
		t.Fatalf("restore with --keep-existing-key exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `"key_restored":false`) {
		t.Errorf("expected key_restored:false in audit log: %s", errBuf.String())
	}
}
