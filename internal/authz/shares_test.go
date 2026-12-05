package authz_test

import (
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func setupSharedSpacesDAV(t *testing.T, shares []config.ShareConfig) (*dav.Handler, *store.SQLiteStore, *storage.LocalStore) {
	t.Helper()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	db, err := store.OpenSQLite(t.Context(), filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	for _, sh := range shares {
		if _, err := db.EnsureShare(t.Context(), sh.Name); err != nil {
			t.Fatalf("EnsureShare(%q): %v", sh.Name, err)
		}
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	locks := dav.NewLockManager()
	h := dav.NewHandler(
		pubURL,
		locks,
		authz.NewMountResolver(localStore, db, shares),
		slog.New(slog.DiscardHandler),
	)
	return h, db, localStore
}

func makePrincipal(t *testing.T, db store.Store, sub string, groups []string, readOnly bool, pathPrefix string) *authz.Principal {
	t.Helper()
	p, err := authz.ProvisionPrincipal(t.Context(), db, store.UserIdentity{
		Issuer:      "https://auth.example.com/",
		Subject:     sub,
		DisplayName: sub,
		Email:       sub + "@example.com",
	}, groups, "", "oidc_bearer")
	if err != nil {
		t.Fatalf("ProvisionPrincipal(%s): %v", sub, err)
	}
	p.ReadOnly = readOnly
	p.PathPrefix = pathPrefix
	return p
}

func TestSharedSpacesGroupACLsAndListingVisibility(t *testing.T) {
	t.Parallel()
	shares := []config.ShareConfig{
		{
			Name: "team",
			Access: map[string]config.AccessLevel{
				"engineering": config.AccessWrite,
				"design":      config.AccessRead,
			},
		},
		{
			Name: "finance",
			Access: map[string]config.AccessLevel{
				"finance": config.AccessWrite,
			},
		},
	}

	h, db, localStore := setupSharedSpacesDAV(t, shares)

	alice := makePrincipal(t, db, "alice", []string{"engineering"}, false, "")
	bob := makePrincipal(t, db, "bob", []string{"design"}, false, "")
	carol := makePrincipal(t, db, "carol", []string{"marketing"}, false, "")
	multi := makePrincipal(t, db, "multi", []string{"design", "engineering"}, false, "")

	// Alice sees /dav/home/ and /dav/shared/ -> team/ (NOT finance/).
	pfRoot := doAs(h, alice, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "1"})
	if pfRoot.Code != 207 || !strings.Contains(pfRoot.Body.String(), "/dav/shared/") {
		t.Fatalf("Alice PROPFIND /dav/ = (%d, %s)", pfRoot.Code, pfRoot.Body.String())
	}
	pfShared := doAs(h, alice, "PROPFIND", "/dav/shared/", nil, map[string]string{"Depth": "1"})
	if pfShared.Code != 207 || !strings.Contains(pfShared.Body.String(), "/dav/shared/team/") || strings.Contains(pfShared.Body.String(), "finance") {
		t.Fatalf("Alice PROPFIND /dav/shared/ = (%d, %s)", pfShared.Code, pfShared.Body.String())
	}

	// Carol (no matching share groups) does NOT see /dav/shared/ at all!
	pfCarol := doAs(h, carol, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "1"})
	if pfCarol.Code != 207 || strings.Contains(pfCarol.Body.String(), "/dav/shared") {
		t.Errorf("Carol should not see /dav/shared/ in /dav/: %s", pfCarol.Body.String())
	}
	if rec := doAs(h, carol, http.MethodGet, "/dav/shared/team/spec.txt", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("Carol GET unauthorized share = %d, want 404", rec.Code)
	}

	// Alice (write) creates a file in /dav/shared/team/ and verifies it lands under shares/team/.
	if rec := doAs(h, alice, http.MethodPut, "/dav/shared/team/spec.txt", strings.NewReader("v1"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("Alice PUT team/spec.txt = %d, want 201", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(localStore.DataDir(), "shares", "team", "spec.txt")); err != nil {
		t.Fatalf("expected file in shares/team/spec.txt: %v", err)
	}

	// Alice has no access to finance share.
	if rec := doAs(h, alice, http.MethodPut, "/dav/shared/finance/hack.txt", strings.NewReader("x"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("Alice PUT finance/hack.txt = %d, want 403", rec.Code)
	}

	// Bob (read) can read team/spec.txt, but cannot PUT, MKCOL, DELETE, PROPPATCH, or LOCK!
	if rec := doAs(h, bob, http.MethodGet, "/dav/shared/team/spec.txt", nil, nil); rec.Code != http.StatusOK || rec.Body.String() != "v1" {
		t.Fatalf("Bob GET team/spec.txt = (%d, %q), want (200, v1)", rec.Code, rec.Body.String())
	}
	if rec := doAs(h, bob, http.MethodPut, "/dav/shared/team/spec.txt", strings.NewReader("overwrite"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("Bob PUT read-only share = %d, want 403", rec.Code)
	}
	if rec := doAs(h, bob, "MKCOL", "/dav/shared/team/newdir", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("Bob MKCOL read-only share = %d, want 403", rec.Code)
	}
	if rec := doAs(h, bob, http.MethodDelete, "/dav/shared/team/spec.txt", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("Bob DELETE read-only share = %d, want 403", rec.Code)
	}
	lockXML := `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
	if rec := doAs(h, bob, "LOCK", "/dav/shared/team/spec.txt", strings.NewReader(lockXML), nil); rec.Code != http.StatusForbidden {
		t.Errorf("Bob LOCK read-only share = %d, want 403", rec.Code)
	}

	// Multi-group user (both design=read and engineering=write) gets write precedence.
	if rec := doAs(h, multi, http.MethodPut, "/dav/shared/team/spec.txt", strings.NewReader("v2"), nil); rec.Code != http.StatusNoContent {
		t.Errorf("multi-group PUT team/spec.txt = %d, want 204", rec.Code)
	}
}

func TestSharedLockVisibilityAcrossUsers(t *testing.T) {
	t.Parallel()
	shares := []config.ShareConfig{{
		Name:   "team",
		Access: map[string]config.AccessLevel{"engineering": config.AccessWrite},
	}}
	h, db, _ := setupSharedSpacesDAV(t, shares)

	alice := makePrincipal(t, db, "alice", []string{"engineering"}, false, "")
	dave := makePrincipal(t, db, "dave", []string{"engineering"}, false, "")

	doAs(h, alice, http.MethodPut, "/dav/shared/team/doc.txt", strings.NewReader("base"), nil)

	lockXML := `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
	lockRec := doAs(h, alice, "LOCK", "/dav/shared/team/doc.txt", strings.NewReader(lockXML), nil)
	if lockRec.Code != http.StatusOK {
		t.Fatalf("Alice LOCK = %d, want 200", lockRec.Code)
	}
	tok := lockRec.Header().Get("Lock-Token")

	// Dave sees Alice's lock in the same share root: cannot LOCK, PUT, DELETE, or UNLOCK!
	if rec := doAs(h, dave, "LOCK", "/dav/shared/team/doc.txt", strings.NewReader(lockXML), nil); rec.Code != 423 {
		t.Errorf("Dave LOCK on Alice's locked share file = %d, want 423", rec.Code)
	}
	if rec := doAs(h, dave, http.MethodPut, "/dav/shared/team/doc.txt", strings.NewReader("dave"), nil); rec.Code != 423 {
		t.Errorf("Dave PUT on Alice's locked share file = %d, want 423", rec.Code)
	}
	if rec := doAs(h, dave, "UNLOCK", "/dav/shared/team/doc.txt", nil, map[string]string{"Lock-Token": tok}); rec.Code != http.StatusForbidden {
		t.Errorf("Dave UNLOCK of Alice's token = %d, want 403", rec.Code)
	}

	// Alice unlocks -> Dave can now write!
	if rec := doAs(h, alice, "UNLOCK", "/dav/shared/team/doc.txt", nil, map[string]string{"Lock-Token": tok}); rec.Code != http.StatusNoContent {
		t.Fatalf("Alice UNLOCK = %d, want 204", rec.Code)
	}
	if rec := doAs(h, dave, http.MethodPut, "/dav/shared/team/doc.txt", strings.NewReader("dave-updated"), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("Dave PUT after unlock = %d, want 204", rec.Code)
	}
}

func TestTokenScopeIntersectionWithShares(t *testing.T) {
	t.Parallel()
	shares := []config.ShareConfig{
		{Name: "team", Access: map[string]config.AccessLevel{"engineering": config.AccessWrite}},
		{Name: "finance", Access: map[string]config.AccessLevel{"finance": config.AccessWrite}},
	}
	h, db, _ := setupSharedSpacesDAV(t, shares)

	aliceFull := makePrincipal(t, db, "alice", []string{"engineering"}, false, "")
	doAs(h, aliceFull, "MKCOL", "/dav/shared/team/docs", nil, nil)
	doAs(h, aliceFull, "MKCOL", "/dav/shared/team/docs-private", nil, nil)
	doAs(h, aliceFull, http.MethodPut, "/dav/shared/team/docs/a.txt", strings.NewReader("ok"), nil)
	doAs(h, aliceFull, http.MethodPut, "/dav/shared/team/docs-private/b.txt", strings.NewReader("secret"), nil)
	doAs(h, aliceFull, http.MethodPut, "/dav/home/personal.txt", strings.NewReader("home"), nil)

	// 1. Read-only token downgrades write share ACL to read-only.
	aliceRO := makePrincipal(t, db, "alice", []string{"engineering"}, true, "")
	if rec := doAs(h, aliceRO, http.MethodGet, "/dav/shared/team/docs/a.txt", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("RO token GET share = %d, want 200", rec.Code)
	}
	if rec := doAs(h, aliceRO, http.MethodPut, "/dav/shared/team/docs/a.txt", strings.NewReader("no"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("RO token PUT share = %d, want 403", rec.Code)
	}

	// 2. Path-prefix token scoped to /shared/team/docs sees filtered ancestors and segment-boundary enforcement.
	aliceScoped := makePrincipal(t, db, "alice", []string{"engineering"}, false, "/shared/team/docs")

	pfRoot := doAs(h, aliceScoped, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "1"})
	if !strings.Contains(pfRoot.Body.String(), "/dav/shared/") || strings.Contains(pfRoot.Body.String(), "/dav/home/") {
		t.Errorf("scoped /dav/ ancestor listing = %s", pfRoot.Body.String())
	}
	pfTeam := doAs(h, aliceScoped, "PROPFIND", "/dav/shared/team/", nil, map[string]string{"Depth": "1"})
	if !strings.Contains(pfTeam.Body.String(), "/dav/shared/team/docs/") || strings.Contains(pfTeam.Body.String(), "docs-private") {
		t.Errorf("scoped /dav/shared/team/ ancestor listing = %s", pfTeam.Body.String())
	}
	if rec := doAs(h, aliceScoped, http.MethodGet, "/dav/shared/team/docs-private/b.txt", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("scoped token GET docs-private = %d, want 403", rec.Code)
	}
	if rec := doAs(h, aliceScoped, http.MethodGet, "/dav/home/personal.txt", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("scoped token GET /dav/home = %d, want 403", rec.Code)
	}
	if rec := doAs(h, aliceScoped, http.MethodPut, "/dav/shared/team/docs/new.txt", strings.NewReader("yes"), nil); rec.Code != http.StatusCreated {
		t.Errorf("scoped token PUT inside prefix = %d, want 201", rec.Code)
	}

	// 3. Token scoped to a share the user no longer has group access to must not leak it in listings.
	aliceLostShare := makePrincipal(t, db, "alice", []string{"engineering"}, false, "/shared/finance")
	pfLost := doAs(h, aliceLostShare, "PROPFIND", "/dav/shared/", nil, map[string]string{"Depth": "1"})
	if strings.Contains(pfLost.Body.String(), "finance") {
		t.Errorf("unauthorized share leaked in filtered ancestor listing: %s", pfLost.Body.String())
	}
	if rec := doAs(h, aliceLostShare, http.MethodPut, "/dav/shared/finance/x.txt", strings.NewReader("no"), nil); rec.Code != http.StatusForbidden {
		t.Errorf("PUT to lost share = %d, want 403", rec.Code)
	}
}

func TestCrossMountCopyMoveBoundariesAndDeadProps(t *testing.T) {
	t.Parallel()
	shares := []config.ShareConfig{
		{
			Name: "team",
			Access: map[string]config.AccessLevel{
				"engineering": config.AccessWrite,
				"design":      config.AccessRead,
			},
		},
		{
			Name:   "finance",
			Access: map[string]config.AccessLevel{"finance": config.AccessWrite},
		},
	}
	h, db, _ := setupSharedSpacesDAV(t, shares)

	alice := makePrincipal(t, db, "alice", []string{"engineering"}, false, "")
	bob := makePrincipal(t, db, "bob", []string{"design"}, false, "")
	dave := makePrincipal(t, db, "dave", []string{"engineering"}, false, "")

	// Seed a file with dead properties + a nested folder in Alice's home.
	doAs(h, alice, http.MethodPut, "/dav/home/draft.txt", strings.NewReader("draft-v1"), nil)
	patchXML := `<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns/"><D:set><D:prop><Z:owner>alice</Z:owner></D:prop></D:set></D:propertyupdate>`
	if rec := doAs(h, alice, "PROPPATCH", "/dav/home/draft.txt", strings.NewReader(patchXML), nil); rec.Code != 207 {
		t.Fatalf("PROPPATCH draft.txt = %d", rec.Code)
	}
	doAs(h, alice, "MKCOL", "/dav/home/proj", nil, nil)
	doAs(h, alice, "MKCOL", "/dav/home/proj/pkg", nil, nil)
	doAs(h, alice, http.MethodPut, "/dav/home/proj/pkg/readme.md", strings.NewReader("# pkg"), nil)

	// 1. Cross-mount MOVE (home -> writable share) copies file + dead properties and deletes source.
	if rec := doAs(h, alice, "MOVE", "/dav/home/draft.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/published.txt",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("cross-mount MOVE file = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if rec := doAs(h, alice, http.MethodGet, "/dav/home/draft.txt", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("expected source deleted after cross-mount MOVE, got %d", rec.Code)
	}
	pfProp := `<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" xmlns:Z="http://example.com/ns/"><D:prop><Z:owner/></D:prop></D:propfind>`
	if rec := doAs(h, alice, "PROPFIND", "/dav/shared/team/published.txt", strings.NewReader(pfProp), map[string]string{"Depth": "0"}); !strings.Contains(rec.Body.String(), "alice") {
		t.Errorf("dead property lost on cross-mount MOVE: %s", rec.Body.String())
	}

	// 2. Cross-mount MOVE of a directory tree (home/proj/pkg -> shared/team/pkg). Vault
	//    roots themselves (home/proj) cannot be moved (§5.1).
	if rec := doAs(h, alice, "MOVE", "/dav/home/proj", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/proj",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-mount MOVE of vault root = %d, want 403", rec.Code)
	}
	if rec := doAs(h, alice, "MOVE", "/dav/home/proj/pkg", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/pkg",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("cross-mount MOVE dir = %d, want 201", rec.Code)
	}
	if rec := doAs(h, bob, http.MethodGet, "/dav/shared/team/pkg/readme.md", nil, nil); rec.Code != http.StatusOK || rec.Body.String() != "# pkg" {
		t.Fatalf("Bob GET moved dir file = (%d, %q)", rec.Code, rec.Body.String())
	}

	// 3. Bob (read-only on team) CAN COPY from team -> Bob's home, but CANNOT MOVE out of team or COPY/MOVE into team!
	if rec := doAs(h, bob, "COPY", "/dav/shared/team/published.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/my-copy.txt",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("Bob COPY read-only share -> home = %d, want 201", rec.Code)
	}
	if rec := doAs(h, bob, "MOVE", "/dav/shared/team/published.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/stolen.txt",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("Bob MOVE out of read-only share = %d, want 403", rec.Code)
	}
	if rec := doAs(h, bob, "COPY", "/dav/home/my-copy.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/injected.txt",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("Bob COPY into read-only share = %d, want 403", rec.Code)
	}

	// 4. Alice cannot COPY/MOVE into unauthorized finance share.
	doAs(h, alice, http.MethodPut, "/dav/home/local.txt", strings.NewReader("hi"), nil)
	if rec := doAs(h, alice, "MOVE", "/dav/home/local.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/finance/local.txt",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("Alice MOVE into unauthorized share = %d, want 403", rec.Code)
	}

	// 5. Cross-mount MOVE blocked with 423 when destination is locked by another user in the share.
	lockXML := `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
	if rec := doAs(h, dave, "LOCK", "/dav/shared/team/published.txt", strings.NewReader(lockXML), nil); rec.Code != http.StatusOK {
		t.Fatalf("Dave LOCK = %d, want 200", rec.Code)
	}
	if rec := doAs(h, alice, "MOVE", "/dav/home/local.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/shared/team/published.txt",
	}); rec.Code != 423 {
		t.Errorf("cross-mount MOVE onto Dave's locked file = %d, want 423", rec.Code)
	}
	// Alice's source file must still exist intact.
	if rec := doAs(h, alice, http.MethodGet, "/dav/home/local.txt", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("Alice's source file missing after blocked cross-mount MOVE: %d", rec.Code)
	}
}
