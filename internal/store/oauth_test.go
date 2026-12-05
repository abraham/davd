package store_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/abraham/davd/internal/store"
)

func newOAuthFixture(t *testing.T) (*store.SQLiteStore, *store.User, time.Time) {
	t.Helper()
	db, _ := openTestDB(t)
	u, err := db.EnsureUser(t.Context(), store.UserIdentity{Issuer: "https://idp.example.com", Subject: "alice"})
	if err != nil {
		t.Fatalf("EnsureUser: %v", err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := db.CreateOAuthClient(t.Context(), &store.OAuthClient{
		ClientID: "client-1", ClientName: "Sync App", RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	return db, u, now
}

func oauthToken(u *store.User, keyID, kind, grantID string, now time.Time) *store.AppToken {
	return &store.AppToken{
		KeyID: keyID, UserID: u.ID, Name: "Sync App", SecretHash: []byte("h-" + keyID),
		PathPrefix: "/home/Notes", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		Kind: kind, GrantID: grantID, ClientID: "client-1",
	}
}

func TestOAuthCodeIsSingleUse(t *testing.T) {
	t.Parallel()
	db, u, now := newOAuthFixture(t)
	ctx := t.Context()

	code := &store.OAuthCode{
		CodeHash: []byte("code-hash"), ClientID: "client-1", UserID: u.ID, RedirectURI: "http://127.0.0.1:5000/cb",
		CodeChallenge: "chal", Resource: "https://dav.example.com/dav/home/Notes", PathPrefix: "/home/Notes",
		ReadOnly: true, Scope: "dav:read", GrantID: "grant-1", ExpiresAt: now.Add(time.Minute),
	}
	if err := db.CreateOAuthCode(ctx, code); err != nil {
		t.Fatalf("CreateOAuthCode: %v", err)
	}
	got, err := db.RedeemOAuthCode(ctx, []byte("code-hash"), now,
		oauthToken(u, "access", store.TokenKindOAuthAccess, "grant-1", now))
	if err != nil {
		t.Fatalf("first RedeemOAuthCode: %v", err)
	}
	if tok, err := db.GetAppToken(ctx, "access"); err != nil || tok.GrantID != "grant-1" {
		t.Fatalf("redemption did not insert its tokens atomically: %+v, %v", tok, err)
	}
	if got.GrantID != "grant-1" || !got.ReadOnly || got.PathPrefix != "/home/Notes" || got.RedirectURI != code.RedirectURI {
		t.Fatalf("redeemed code = %+v", got)
	}
	replay, err := db.RedeemOAuthCode(ctx, []byte("code-hash"), now,
		oauthToken(u, "late-access", store.TokenKindOAuthAccess, "grant-1", now))
	if !errors.Is(err, store.ErrCodeRedeemed) || replay == nil || replay.GrantID != "grant-1" {
		t.Fatalf("second RedeemOAuthCode = (%+v, %v), want code with ErrCodeRedeemed", replay, err)
	}
	if _, err := db.GetAppToken(ctx, "late-access"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("losing redemption inserted its tokens: %v", err)
	}
	if _, err := db.RedeemOAuthCode(ctx, []byte("unknown"), now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown code = %v, want ErrNotFound", err)
	}
}

func TestRotateRefreshTokenGraceAndReuseDetection(t *testing.T) {
	t.Parallel()
	db, u, now := newOAuthFixture(t)
	ctx := t.Context()
	const grace = 30 * time.Second

	if err := db.CreateOAuthTokens(ctx,
		oauthToken(u, "access0", store.TokenKindOAuthAccess, "grant-1", now),
		oauthToken(u, "refresh0", store.TokenKindOAuthRefresh, "grant-1", now),
	); err != nil {
		t.Fatalf("CreateOAuthTokens: %v", err)
	}
	client, err := db.GetOAuthClient(ctx, "client-1")
	if err != nil || client.LastUsedAt == nil {
		t.Fatalf("client last_used_at not recorded: %+v, %v", client, err)
	}

	// First rotation.
	if _, err := db.RotateRefreshToken(ctx, "refresh0", now, grace,
		oauthToken(u, "access1", store.TokenKindOAuthAccess, "grant-1", now),
		oauthToken(u, "refresh1", store.TokenKindOAuthRefresh, "grant-1", now),
	); err != nil {
		t.Fatalf("rotate refresh0: %v", err)
	}
	if tok, _ := db.GetAppToken(ctx, "refresh1"); tok.ParentKeyID != "refresh0" || tok.Kind != store.TokenKindOAuthRefresh {
		t.Fatalf("successor lineage = %+v", tok)
	}

	// Retry within grace: unreceived successors are revoked and a fresh pair is issued.
	revoked, err := db.RotateRefreshToken(ctx, "refresh0", now.Add(10*time.Second), grace,
		oauthToken(u, "access2", store.TokenKindOAuthAccess, "grant-1", now),
		oauthToken(u, "refresh2", store.TokenKindOAuthRefresh, "grant-1", now),
	)
	if err != nil {
		t.Fatalf("grace retry: %v", err)
	}
	slices.Sort(revoked)
	if !slices.Equal(revoked, []string{"access1", "refresh1"}) {
		t.Fatalf("grace retry revoked %v, want [access1 refresh1]", revoked)
	}

	// A second retry of the same token is reuse: the whole grant is revoked.
	revoked, err = db.RotateRefreshToken(ctx, "refresh0", now.Add(15*time.Second), grace,
		oauthToken(u, "access3", store.TokenKindOAuthAccess, "grant-1", now),
		oauthToken(u, "refresh3", store.TokenKindOAuthRefresh, "grant-1", now),
	)
	if !errors.Is(err, store.ErrRefreshTokenReused) {
		t.Fatalf("second retry err = %v, want ErrRefreshTokenReused", err)
	}
	slices.Sort(revoked)
	if !slices.Equal(revoked, []string{"access0", "access2", "refresh0", "refresh2"}) {
		t.Fatalf("reuse revoked %v", revoked)
	}
	if _, err := db.GetAppToken(ctx, "refresh3"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("reuse must not insert successors, got %v", err)
	}
}

func TestRotateRefreshTokenReuseAfterSuccessorUsedRevokesGrant(t *testing.T) {
	t.Parallel()
	db, u, now := newOAuthFixture(t)
	ctx := t.Context()
	const grace = 30 * time.Second

	if err := db.CreateOAuthTokens(ctx, oauthToken(u, "r0", store.TokenKindOAuthRefresh, "g", now)); err != nil {
		t.Fatalf("CreateOAuthTokens: %v", err)
	}
	if _, err := db.RotateRefreshToken(ctx, "r0", now, grace, oauthToken(u, "r1", store.TokenKindOAuthRefresh, "g", now)); err != nil {
		t.Fatalf("rotate r0: %v", err)
	}
	if _, err := db.RotateRefreshToken(ctx, "r1", now.Add(time.Second), grace, oauthToken(u, "r2", store.TokenKindOAuthRefresh, "g", now)); err != nil {
		t.Fatalf("rotate r1: %v", err)
	}
	// r0 replayed within 30 s, but its successor r1 was already used: not a retry.
	if _, err := db.RotateRefreshToken(ctx, "r0", now.Add(2*time.Second), grace, oauthToken(u, "r3", store.TokenKindOAuthRefresh, "g", now)); !errors.Is(err, store.ErrRefreshTokenReused) {
		t.Fatalf("replay after successor use = %v, want ErrRefreshTokenReused", err)
	}
	if tok, _ := db.GetAppToken(ctx, "r2"); tok.RevokedAt == nil {
		t.Fatal("expected newest refresh token r2 to be revoked with the grant")
	}
}

func TestRevokeOAuthGrantAndStaleClientCleanup(t *testing.T) {
	t.Parallel()
	db, u, now := newOAuthFixture(t)
	ctx := t.Context()

	if err := db.CreateOAuthClient(ctx, &store.OAuthClient{
		ClientID: "never-used", ClientName: "Unused", RedirectURIs: []string{"com.example.app:/cb"}, CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	if err := db.CreateOAuthTokens(ctx,
		oauthToken(u, "a", store.TokenKindOAuthAccess, "grant-x", now),
		oauthToken(u, "r", store.TokenKindOAuthRefresh, "grant-x", now),
	); err != nil {
		t.Fatalf("CreateOAuthTokens: %v", err)
	}
	keys, err := db.RevokeOAuthGrant(ctx, "grant-x", now)
	if err != nil {
		t.Fatalf("RevokeOAuthGrant: %v", err)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"a", "r"}) {
		t.Fatalf("revoked %v, want [a r]", keys)
	}

	exists := func(id string) bool {
		_, err := db.GetOAuthClient(ctx, id)
		return err == nil
	}
	// After 25 h the never-used client is collected; the client with a recently ended grant stays.
	if err := db.DeleteStaleOAuthState(ctx, now.Add(25*time.Hour)); err != nil {
		t.Fatalf("DeleteStaleOAuthState: %v", err)
	}
	if exists("never-used") || !exists("client-1") {
		t.Fatalf("after 25h: never-used exists=%v client-1 exists=%v", exists("never-used"), exists("client-1"))
	}
	// 31 days after its last grant ended the client is collected too.
	if err := db.DeleteStaleOAuthState(ctx, now.Add(31*24*time.Hour)); err != nil {
		t.Fatalf("DeleteStaleOAuthState: %v", err)
	}
	if exists("client-1") {
		t.Fatal("expected long-inactive client-1 to be collected")
	}
}
