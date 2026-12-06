package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestAdminAuditTrailIsAttributedPersistedAndRelayed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cfgPath := writeMinimalConfig(t, "127.0.0.1:18081")
	dataDir := filepath.Join(filepath.Dir(cfgPath), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.LoadOrCreateMasterKey(dataDir); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dataDir, "davd.db")
	db, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/application/o/davd/", Subject: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateOAuthClient(ctx, &store.OAuthClient{ClientID: "client-1", ClientName: "Sync", RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.CreateOAuthTokens(ctx,
		&store.AppToken{KeyID: "accesskey001", UserID: u.ID, Name: "Sync", SecretHash: []byte("h1"), Kind: store.TokenKindOAuthAccess, GrantID: "grant-1", ClientID: "client-1", PathPrefix: "/home/v", ExpiresAt: now.Add(time.Hour), CreatedAt: now},
		&store.AppToken{KeyID: "refreshkey01", UserID: u.ID, Name: "Sync", SecretHash: []byte("h2"), Kind: store.TokenKindOAuthRefresh, GrantID: "grant-1", ClientID: "client-1", PathPrefix: "/home/v", ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now},
	); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	admin := func(wantCode int, args ...string) (string, string) {
		t.Helper()
		var out, errBuf bytes.Buffer
		if code := run(ctx, append([]string{"admin", "--config", cfgPath}, args...), &out, &errBuf); code != wantCode {
			t.Fatalf("admin %v exit=%d, want %d; stderr=%s", args, code, wantCode, errBuf.String())
		}
		return out.String(), errBuf.String()
	}

	_, stderr := admin(0, "users", "disable", u.ID)
	if !strings.Contains(stderr, `"actor_uid"`) || !strings.Contains(stderr, `"event":"admin_user_disable"`) {
		t.Errorf("disable stderr lacks attributed audit record: %s", stderr)
	}
	admin(1, "users", "enable", "no-such-user")

	out, _ := admin(0, "tokens", "list")
	if !strings.Contains(out, "GRANT_ID") || !strings.Contains(out, "grant-1") {
		t.Errorf("tokens list lacks GRANT_ID column: %s", out)
	}
	out, _ = admin(0, "tokens", "revoke-grant", "grant-1")
	if !strings.Contains(out, "grant grant-1 revoked (2 tokens)") {
		t.Errorf("revoke-grant output = %q", out)
	}
	admin(1, "tokens", "revoke-grant", "grant-missing")

	admin(0, "users", "delete", u.ID)
	out, _ = admin(0, "users", "show", u.ID)
	if !strings.Contains(out, "deleted_at: ") || !strings.Contains(out, "purge_after: ") {
		t.Errorf("users show lacks deletion fields: %s", out)
	}

	// rotate-key is offline-only.
	lock, err := storage.AcquireDataDirLock(dataDir, "serve", "test")
	if err != nil {
		t.Fatal(err)
	}
	keyBefore, _ := os.ReadFile(filepath.Join(dataDir, auth.MasterKeyFilename))
	admin(1, "rotate-key")
	if keyAfter, _ := os.ReadFile(filepath.Join(dataDir, auth.MasterKeyFilename)); !bytes.Equal(keyBefore, keyAfter) {
		t.Fatalf("rotate-key replaced davd.key while davd.lock was held")
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	fpBefore, _ := auth.MasterKeyFingerprint(dataDir)
	admin(0, "rotate-key")
	fpAfter, _ := auth.MasterKeyFingerprint(dataDir)

	// The running server re-emits everything the CLI persisted.
	db, err = store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if toks, _ := db.ListUserAppTokens(ctx, u.ID); len(toks) != 2 || toks[0].RevokedAt == nil || toks[1].RevokedAt == nil {
		t.Errorf("grant tokens not revoked: %+v", toks)
	}
	var relayed bytes.Buffer
	if _, err := audit.Relay(ctx, db, slog.New(slog.NewJSONHandler(&relayed, nil)), time.Now); err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	dec := json.NewDecoder(&relayed)
	for dec.More() {
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			t.Fatal(err)
		}
		if rec["source"] != "admin_cli" || rec["actor_uid"] == nil || rec["hostname"] == nil {
			t.Errorf("relayed record lacks source/actor attribution: %v", rec)
		}
		events = append(events, rec)
	}
	byEvent := map[string][]map[string]any{}
	for _, e := range events {
		byEvent[e["event"].(string)] = append(byEvent[e["event"].(string)], e)
	}
	if e := byEvent[audit.EventAdminUserDisable]; len(e) != 1 || e[0]["user_id"] != u.ID {
		t.Errorf("admin_user_disable relayed = %v", e)
	}
	if e := byEvent[audit.EventOAuthGrantRevoked]; len(e) != 1 || e[0]["via"] != "admin_cli" || e[0]["client_id"] != "client-1" || e[0]["tokens_revoked"] != float64(2) {
		t.Errorf("oauth_grant_revoked relayed = %v", e)
	}
	failed := byEvent[audit.EventAdminCommandFailed]
	wantFailed := map[string]bool{"users enable": false, "tokens revoke-grant": false, "rotate-key": false}
	for _, f := range failed {
		cmd, _ := f["command"].(string)
		if _, ok := wantFailed[cmd]; !ok || f["level"] != "WARN" || f["error"] == "" {
			t.Errorf("unexpected admin_command_failed record: %v", f)
		}
		wantFailed[cmd] = true
	}
	for cmd, seen := range wantFailed {
		if !seen {
			t.Errorf("no admin_command_failed for %q (got %v)", cmd, failed)
		}
	}
	rk := byEvent[audit.EventAdminRotateKey]
	if len(rk) != 1 || rk[0]["old_key_fingerprint"] != fpBefore || rk[0]["new_key_fingerprint"] != fpAfter || fpBefore == fpAfter || len(fpAfter) != 16 {
		t.Errorf("admin_rotate_key = %v, want fingerprints %s -> %s", rk, fpBefore, fpAfter)
	}
}

func TestNewLoggerLevelNeverSuppressesAudit(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := newLogger(&buf, &config.Config{LogLevel: slog.LevelError, LogFormat: config.LogFormatJSON})
	logger.Info("dropped operational info")
	logger.Warn("dropped operational warning")
	audit.Log(t.Context(), logger, audit.EventVaultCreated)
	logger.Error("kept error")

	got := buf.String()
	if strings.Contains(got, "dropped") {
		t.Errorf("log_level=error emitted lower-level operational records: %s", got)
	}
	if !strings.Contains(got, `"event":"vault_created"`) || !strings.Contains(got, "kept error") {
		t.Errorf("expected audit and error records: %s", got)
	}

	buf.Reset()
	newLogger(&buf, &config.Config{LogLevel: slog.LevelInfo, LogFormat: config.LogFormatText}).Info("hello")
	if !strings.HasPrefix(buf.String(), "time=") {
		t.Errorf("log_format=text did not produce text output: %q", buf.String())
	}
}
