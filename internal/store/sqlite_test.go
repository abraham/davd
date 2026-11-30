package store_test

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/abraham/davd/internal/store"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func openTestDB(t *testing.T, opts ...store.Option) (*store.SQLiteStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "davd.db")
	st, err := store.OpenSQLite(t.Context(), dbPath, opts...)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func TestCanonicalUserID(t *testing.T) {
	t.Parallel()
	id1 := store.CanonicalUserID("https://auth.example.com/", "user-123")
	id2 := store.CanonicalUserID("https://auth.example.com/", "user-123")
	if id1 != id2 {
		t.Fatalf("CanonicalUserID not deterministic: %q != %q", id1, id2)
	}
	if len(id1) != 64 {
		t.Errorf("CanonicalUserID length = %d, want 64 hex chars", len(id1))
	}

	// NUL delimiter prevents concatenation collisions between issuer and subject.
	a := store.CanonicalUserID("https://a", "bc")
	b := store.CanonicalUserID("https://ab", "c")
	if a == b {
		t.Errorf("CanonicalUserID collision between (%q,%q) and (%q,%q)", "https://a", "bc", "https://ab", "c")
	}
}

func TestMigrationsIdempotentAndReopen(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "davd.db")

	st1, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("first OpenSQLite: %v", err)
	}
	if err := st1.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	u, err := st1.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/",
		Subject:     "sub-1",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}

	// Re-opening applies zero new migrations and preserves existing data.
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("second OpenSQLite: %v", err)
	}
	defer st2.Close()

	got, err := st2.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser after reopen: %v", err)
	}
	if got.DisplayName != "Alice" || got.Email != "alice@example.com" {
		t.Errorf("reopened user = %+v", got)
	}
}

func TestUserJITProvisioningAndLifecycle(t *testing.T) {
	t.Parallel()
	st, _ := openTestDB(t)
	ctx := t.Context()

	// JIT provision Alice.
	u1, err := st.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/",
		Subject:     "sub-alice",
		DisplayName: "Alice Old",
		Email:       "alice-old@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser create: %v", err)
	}
	if u1.ID != store.CanonicalUserID("https://auth.example.com/", "sub-alice") {
		t.Fatalf("unexpected canonical ID: %q", u1.ID)
	}
	if u1.QuotaBytes != nil || u1.UsedBytes != 0 || u1.Disabled || u1.DeletedAt != nil {
		t.Fatalf("unexpected initial user state: %+v", u1)
	}

	// Set quota override, identity snapshot, and disabled flag.
	q := int64(10 << 30)
	if err := st.SetUserQuota(ctx, u1.ID, &q); err != nil {
		t.Fatalf("SetUserQuota: %v", err)
	}
	valAt := time.Now().UTC().Truncate(time.Second)
	encRT := []byte("encrypted-refresh-token-v1")
	if err := st.UpdateUserIdentity(ctx, u1.ID, []string{"dav-users", "eng"}, valAt, encRT); err != nil {
		t.Fatalf("UpdateUserIdentity: %v", err)
	}
	if err := st.SetUserDisabled(ctx, u1.ID, true); err != nil {
		t.Fatalf("SetUserDisabled(true): %v", err)
	}

	// Subsequent EnsureUser refreshes profile fields without clobbering disabled, quota, or refresh token!
	u2, err := st.EnsureUser(ctx, store.UserIdentity{
		Issuer:      "https://auth.example.com/",
		Subject:     "sub-alice",
		DisplayName: "Alice New",
		Email:       "alice-new@example.com",
	})
	if err != nil {
		t.Fatalf("EnsureUser update: %v", err)
	}
	if u2.ID != u1.ID || u2.DisplayName != "Alice New" || u2.Email != "alice-new@example.com" {
		t.Errorf("updated profile mismatch: %+v", u2)
	}
	if !u2.Disabled {
		t.Errorf("EnsureUser must not clear disabled flag")
	}
	if u2.QuotaBytes == nil || *u2.QuotaBytes != q {
		t.Errorf("EnsureUser clobbered quota_bytes: %v", u2.QuotaBytes)
	}
	if !bytes.Equal(u2.RefreshTokenEnc, encRT) {
		t.Errorf("EnsureUser clobbered refresh_token_enc")
	}
	if !slices.Equal(u2.GroupsSnapshot, []string{"dav-users", "eng"}) {
		t.Errorf("GroupsSnapshot = %v", u2.GroupsSnapshot)
	}

	// UpdateUserIdentity with nil refreshTokenEnc preserves existing encrypted refresh token.
	valAt2 := valAt.Add(time.Hour)
	if err := st.UpdateUserIdentity(ctx, u1.ID, []string{"dav-users"}, valAt2, nil); err != nil {
		t.Fatalf("UpdateUserIdentity keep RT: %v", err)
	}
	u3, err := st.GetUser(ctx, u1.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !bytes.Equal(u3.RefreshTokenEnc, encRT) {
		t.Errorf("UpdateUserIdentity(nil RT) cleared existing refresh token")
	}
	if !slices.Equal(u3.GroupsSnapshot, []string{"dav-users"}) {
		t.Errorf("GroupsSnapshot after update = %v", u3.GroupsSnapshot)
	}

	// Re-enable user and clear quota override.
	if err := st.SetUserDisabled(ctx, u1.ID, false); err != nil {
		t.Fatalf("SetUserDisabled(false): %v", err)
	}
	if err := st.SetUserQuota(ctx, u1.ID, nil); err != nil {
		t.Fatalf("SetUserQuota(nil): %v", err)
	}
	u4, _ := st.GetUser(ctx, u1.ID)
	if u4.Disabled || u4.QuotaBytes != nil {
		t.Errorf("expected enabled user with nil quota, got %+v", u4)
	}
}

func TestAppTokensSoftDeleteAndForeignKeyCascade(t *testing.T) {
	t.Parallel()
	st, _ := openTestDB(t)
	ctx := t.Context()

	u, err := st.EnsureUser(ctx, store.UserIdentity{
		Issuer:  "https://auth.example.com/",
		Subject: "sub-tok",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}

	// Missing expires_at must be rejected.
	err = st.CreateAppToken(ctx, &store.AppToken{
		KeyID:      "key000000001",
		UserID:     u.ID,
		Name:       "MacBook",
		SecretHash: []byte("hash"),
	})
	if !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("CreateAppToken without expires_at = %v, want ErrInvalidInput", err)
	}

	exp := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	tok := &store.AppToken{
		KeyID:      "key000000001",
		UserID:     u.ID,
		Name:       "MacBook Finder",
		SecretHash: []byte("hmac-sha256-digest-32-bytes-long"),
		ReadOnly:   true,
		PathPrefix: "/docs",
		ExpiresAt:  exp,
	}
	if err := st.CreateAppToken(ctx, tok); err != nil {
		t.Fatalf("CreateAppToken: %v", err)
	}
	if err := st.CreateAppToken(ctx, tok); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateAppToken = %v, want ErrAlreadyExists", err)
	}

	got, err := st.GetAppToken(ctx, tok.KeyID)
	if err != nil {
		t.Fatalf("GetAppToken: %v", err)
	}
	if !got.ReadOnly || got.PathPrefix != "/docs" || !got.ExpiresAt.Equal(exp) || got.RevokedAt != nil {
		t.Errorf("GetAppToken mismatch: %+v", got)
	}

	// MarkUserDeleted disables user, sets deleted_at, and revokes all user app tokens atomically.
	delAt := time.Now().UTC().Truncate(time.Second)
	if err := st.MarkUserDeleted(ctx, u.ID, delAt); err != nil {
		t.Fatalf("MarkUserDeleted: %v", err)
	}
	uDel, _ := st.GetUser(ctx, u.ID)
	if !uDel.Disabled || uDel.DeletedAt == nil || !uDel.DeletedAt.Equal(delAt) {
		t.Errorf("MarkUserDeleted user = %+v", uDel)
	}
	tokAfterDel, _ := st.GetAppToken(ctx, tok.KeyID)
	if tokAfterDel.RevokedAt == nil {
		t.Errorf("expected app token to be revoked on MarkUserDeleted")
	}

	// Re-enabling restores the user (clears deleted_at).
	if err := st.SetUserDisabled(ctx, u.ID, false); err != nil {
		t.Fatalf("restore user: %v", err)
	}
	uRestored, _ := st.GetUser(ctx, u.ID)
	if uRestored.Disabled || uRestored.DeletedAt != nil {
		t.Errorf("restored user = %+v", uRestored)
	}

	// PurgeUser removes the user and cascades to app_tokens.
	if err := st.PurgeUser(ctx, u.ID); err != nil {
		t.Fatalf("PurgeUser: %v", err)
	}
	if _, err := st.GetUser(ctx, u.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetUser after purge = %v, want ErrNotFound", err)
	}
	if _, err := st.GetAppToken(ctx, tok.KeyID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetAppToken after user purge = %v, want ErrNotFound (cascade)", err)
	}
}

func TestAuthEpochBumpsOnlyOnAccessChanges(t *testing.T) {
	t.Parallel()
	st, _ := openTestDB(t)
	ctx := t.Context()

	epoch := func() int64 {
		t.Helper()
		e, err := st.AuthEpoch(ctx)
		if err != nil {
			t.Fatalf("AuthEpoch: %v", err)
		}
		return e
	}
	mustBump := func(desc string, fn func() error) {
		t.Helper()
		before := epoch()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
		if after := epoch(); after <= before {
			t.Errorf("%s: auth epoch %d -> %d, want increase", desc, before, after)
		}
	}
	mustNotBump := func(desc string, fn func() error) {
		t.Helper()
		before := epoch()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", desc, err)
		}
		if after := epoch(); after != before {
			t.Errorf("%s: auth epoch %d -> %d, want unchanged", desc, before, after)
		}
	}

	u, err := st.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "sub-epoch"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	now := time.Now().UTC()
	newToken := func(keyID string) error {
		return st.CreateAppToken(ctx, &store.AppToken{
			KeyID: keyID, UserID: u.ID, Name: keyID, SecretHash: []byte("h"), ExpiresAt: now.Add(time.Hour),
		})
	}

	mustNotBump("create token", func() error { return newToken("key000000001") })
	mustNotBump("update identity", func() error { return st.UpdateUserIdentity(ctx, u.ID, []string{"g"}, now, nil) })
	mustNotBump("set quota", func() error { q := int64(1); return st.SetUserQuota(ctx, u.ID, &q) })
	mustNotBump("enable already-enabled user", func() error { return st.SetUserDisabled(ctx, u.ID, false) })

	mustBump("revoke token", func() error { return st.RevokeAppToken(ctx, "key000000001", now) })
	mustNotBump("re-revoke token", func() error { return st.RevokeAppToken(ctx, "key000000001", now.Add(time.Minute)) })
	mustBump("disable user", func() error { return st.SetUserDisabled(ctx, u.ID, true) })
	mustBump("enable user", func() error { return st.SetUserDisabled(ctx, u.ID, false) })
	mustBump("mark user deleted", func() error { return st.MarkUserDeleted(ctx, u.ID, now) })
	mustBump("purge user", func() error { return st.PurgeUser(ctx, u.ID) })
}

func TestBatchedCounterCoalescingAndCloseFlush(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "davd.db")

	// Disable periodic flushing (1 hour) so we prove Close() flushes coalesced counters cleanly.
	st, err := store.OpenSQLite(ctx, dbPath, store.WithFlushInterval(time.Hour))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	u, err := st.EnsureUser(ctx, store.UserIdentity{
		Issuer:  "https://auth.example.com/",
		Subject: "sub-counters",
	})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	tok := &store.AppToken{
		KeyID:      "keycounter01",
		UserID:     u.ID,
		Name:       "iPad",
		SecretHash: []byte("hash-value"),
		ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
	}
	if err := st.CreateAppToken(ctx, tok); err != nil {
		t.Fatalf("CreateAppToken: %v", err)
	}
	if _, err := st.EnsureShare(ctx, "team"); err != nil {
		t.Fatalf("EnsureShare: %v", err)
	}

	t1 := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
	t2 := t1.Add(5 * time.Minute)
	// Record out-of-order timestamps; max timestamp must win.
	st.RecordUserSeen(u.ID, t2)
	st.RecordUserSeen(u.ID, t1)
	st.RecordTokenUsed(tok.KeyID, t1)
	st.RecordTokenUsed(tok.KeyID, t2)
	st.RecordUserUsedBytes(u.ID, 100)
	st.RecordUserUsedBytes(u.ID, 4096)
	st.RecordShareUsedBytes("team", 8192)

	// Closing must flush all pending coalesced counters.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open and verify persisted values.
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()

	gotU, err := st2.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !gotU.LastSeenAt.Equal(t2) || gotU.UsedBytes != 4096 {
		t.Errorf("user counters = (last_seen=%v, used=%d), want (%v, 4096)", gotU.LastSeenAt, gotU.UsedBytes, t2)
	}

	gotT, err := st2.GetAppToken(ctx, tok.KeyID)
	if err != nil {
		t.Fatalf("GetAppToken: %v", err)
	}
	if gotT.LastUsedAt == nil || !gotT.LastUsedAt.Equal(t2) {
		t.Errorf("token last_used_at = %v, want %v", gotT.LastUsedAt, t2)
	}

	gotS, err := st2.GetShare(ctx, "team")
	if err != nil {
		t.Fatalf("GetShare: %v", err)
	}
	if gotS.UsedBytes != 8192 {
		t.Errorf("share used_bytes = %d, want 8192", gotS.UsedBytes)
	}
}

func TestConcurrentStoreAccessUnderRace(t *testing.T) {
	t.Parallel()
	st, _ := openTestDB(t, store.WithFlushInterval(20*time.Millisecond))
	ctx := t.Context()

	const workers = 12
	const iters = 25

	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range iters {
				// Half collide on the same user (concurrent JIT upsert), half are distinct.
				sub := fmt.Sprintf("user-%d", w%4)
				if i%2 == 1 {
					sub = fmt.Sprintf("user-%d-%d", w, i)
				}
				u, err := st.EnsureUser(ctx, store.UserIdentity{
					Issuer:      "https://auth.example.com/",
					Subject:     sub,
					DisplayName: sub,
					Email:       sub + "@example.com",
				})
				if err != nil {
					t.Errorf("EnsureUser(%s): %v", sub, err)
					return
				}
				st.RecordUserSeen(u.ID, time.Now())
				st.RecordUserUsedBytes(u.ID, int64(i*1024))
				st.RecordShareUsedBytes("team", int64(w*100+i))

				if _, err := st.GetUser(ctx, u.ID); err != nil {
					t.Errorf("GetUser(%s): %v", u.ID, err)
					return
				}
				if i%5 == 0 {
					if _, err := st.ListUsers(ctx); err != nil {
						t.Errorf("ListUsers: %v", err)
						return
					}
				}
				if i == 0 {
					tok := &store.AppToken{
						KeyID:      fmt.Sprintf("keyw%02d%06d", w, i),
						UserID:     u.ID,
						Name:       "device",
						SecretHash: []byte("hash"),
						ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
					}
					if err := st.CreateAppToken(ctx, tok); err != nil {
						t.Errorf("CreateAppToken: %v", err)
						return
					}
					st.RecordTokenUsed(tok.KeyID, time.Now())
				}
			}
		})
	}
	wg.Wait()

	if err := st.FlushCounters(ctx); err != nil {
		t.Fatalf("final FlushCounters: %v", err)
	}
}

func TestListUsersWithActiveAppTokensAndListAppTokens(t *testing.T) {
	t.Parallel()
	st, _ := openTestDB(t)
	ctx := t.Context()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	mkUser := func(sub string) *store.User {
		t.Helper()
		u, err := st.EnsureUser(ctx, store.UserIdentity{
			Issuer:  "https://auth.example.com/",
			Subject: sub,
		})
		if err != nil {
			t.Fatalf("EnsureUser(%s): %v", sub, err)
		}
		return u
	}

	activeUser := mkUser("active")
	noTokenUser := mkUser("notoken")
	expiredUser := mkUser("expired")
	revokedUser := mkUser("revoked")
	disabledUser := mkUser("disabled")
	deletedUser := mkUser("deleted")
	_ = noTokenUser

	mustCreateTok := func(keyID, userID string, exp, created time.Time) {
		t.Helper()
		if err := st.CreateAppToken(ctx, &store.AppToken{
			KeyID:      keyID,
			UserID:     userID,
			Name:       keyID,
			SecretHash: []byte("hash"),
			ExpiresAt:  exp,
			CreatedAt:  created,
		}); err != nil {
			t.Fatalf("CreateAppToken(%s): %v", keyID, err)
		}
	}

	mustCreateTok("tok-active-1", activeUser.ID, now.Add(time.Hour), now.Add(-2*time.Minute))
	mustCreateTok("tok-active-2", activeUser.ID, now.Add(2*time.Hour), now.Add(-time.Minute))
	mustCreateTok("tok-expired", expiredUser.ID, now, now.Add(-3*time.Minute))
	mustCreateTok("tok-revoked", revokedUser.ID, now.Add(time.Hour), now.Add(-4*time.Minute))
	if err := st.RevokeAppToken(ctx, "tok-revoked", now); err != nil {
		t.Fatalf("RevokeAppToken: %v", err)
	}
	mustCreateTok("tok-disabled", disabledUser.ID, now.Add(time.Hour), now.Add(-5*time.Minute))
	if err := st.SetUserDisabled(ctx, disabledUser.ID, true); err != nil {
		t.Fatalf("SetUserDisabled: %v", err)
	}
	mustCreateTok("tok-deleted", deletedUser.ID, now.Add(time.Hour), now.Add(-6*time.Minute))
	if err := st.MarkUserDeleted(ctx, deletedUser.ID, now); err != nil {
		t.Fatalf("MarkUserDeleted: %v", err)
	}

	activeUsers, err := st.ListUsersWithActiveAppTokens(ctx, now)
	if err != nil {
		t.Fatalf("ListUsersWithActiveAppTokens: %v", err)
	}
	if len(activeUsers) != 1 || activeUsers[0].ID != activeUser.ID {
		t.Fatalf("ListUsersWithActiveAppTokens returned %d users (%+v), want only %s", len(activeUsers), activeUsers, activeUser.ID)
	}

	allTokens, err := st.ListAppTokens(ctx)
	if err != nil {
		t.Fatalf("ListAppTokens: %v", err)
	}
	if len(allTokens) != 6 {
		t.Fatalf("ListAppTokens returned %d tokens, want 6", len(allTokens))
	}
	if allTokens[0].KeyID != "tok-active-2" || allTokens[len(allTokens)-1].KeyID != "tok-deleted" {
		t.Errorf("ListAppTokens ordering unexpected: first=%s last=%s", allTokens[0].KeyID, allTokens[len(allTokens)-1].KeyID)
	}
}
