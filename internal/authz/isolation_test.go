package authz_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/authz"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func setupMultiUserDAV(t *testing.T) (*dav.Handler, *store.SQLiteStore, *storage.LocalStore) {
	t.Helper()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	db, err := store.OpenSQLite(context.Background(), filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	pubURL, _ := url.Parse("https://dav.example.com")
	locks := dav.NewLockManager()
	h := dav.NewHandler(
		pubURL,
		locks,
		authz.NewHomeMountResolver(localStore, db),
		slog.New(slog.NewJSONHandler(io.Discard, nil)),
	)
	return h, db, localStore
}

func doAs(h http.Handler, p *authz.Principal, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:8080"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if p != nil {
		req = req.WithContext(authz.WithPrincipal(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMultiUserIsolationAndCrossRootCopyMoveBlocked(t *testing.T) {
	h, db, localStore := setupMultiUserDAV(t)
	ctx := context.Background()

	const issuer = "https://auth.example.com/application/o/davd/"
	alice, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:      issuer,
		Subject:     "sub-alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer")
	if err != nil {
		t.Fatalf("ProvisionPrincipal alice: %v", err)
	}

	bob, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:      issuer,
		Subject:     "sub-bob",
		DisplayName: "Bob",
		Email:       "bob@example.com",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer")
	if err != nil {
		t.Fatalf("ProvisionPrincipal bob: %v", err)
	}

	if alice.UserID == bob.UserID {
		t.Fatalf("expected distinct canonical IDs for Alice and Bob")
	}

	// Alice uploads a private file.
	rec := doAs(h, alice, http.MethodPut, "/dav/home/secret.txt", strings.NewReader("alice-only"), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("Alice PUT status = %d, want 201", rec.Code)
	}

	// Verify on-disk home root is keyed by immutable canonical user ID, not email or subject.
	if _, err := os.Stat(filepath.Join(localStore.DataDir(), "users", alice.UserID, "secret.txt")); err != nil {
		t.Fatalf("expected file under users/%s/secret.txt: %v", alice.UserID, err)
	}

	// Bob's /dav/home/ must NOT see Alice's file.
	if rec := doAs(h, bob, http.MethodGet, "/dav/home/secret.txt", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("Bob GET /dav/home/secret.txt = %d, want 404", rec.Code)
	}
	pfRec := doAs(h, bob, "PROPFIND", "/dav/home/", nil, map[string]string{"Depth": "1"})
	if pfRec.Code != 207 || strings.Contains(pfRec.Body.String(), "secret.txt") {
		t.Errorf("Bob PROPFIND /dav/home/ leaked Alice's file: status=%d body=%s", pfRec.Code, pfRec.Body.String())
	}

	// Bob uploads his own /dav/home/secret.txt -> isolated from Alice's!
	if rec := doAs(h, bob, http.MethodPut, "/dav/home/secret.txt", strings.NewReader("bob-only"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("Bob PUT status = %d, want 201", rec.Code)
	}
	if got := doAs(h, alice, http.MethodGet, "/dav/home/secret.txt", nil, nil).Body.String(); got != "alice-only" {
		t.Fatalf("Alice's file was overwritten by Bob! got %q", got)
	}

	// Bob cannot reach Alice's storage directory via traversal or canonical ID paths.
	attackPaths := []string{
		"/dav/home/../" + alice.UserID + "/secret.txt",
		"/dav/home/../../users/" + alice.UserID + "/secret.txt",
		"/dav/users/" + alice.UserID + "/secret.txt",
		"/dav/" + alice.UserID + "/secret.txt",
	}
	for _, p := range attackPaths {
		if r := doAs(h, bob, http.MethodGet, p, nil, nil); r.Code != http.StatusForbidden && r.Code != http.StatusNotFound {
			t.Errorf("Bob GET %q = %d, want 403 or 404", p, r.Code)
		}
		for _, method := range []string{"COPY", "MOVE"} {
			r := doAs(h, bob, method, "/dav/home/secret.txt", nil, map[string]string{
				"Destination": "https://dav.example.com" + p,
			})
			if r.Code != http.StatusForbidden && r.Code != http.StatusConflict && r.Code != http.StatusBadGateway {
				t.Errorf("Bob %s to %q = %d, want 403/409/502", method, p, r.Code)
			}
		}
	}

	// Alice's file must remain untouched after all Bob's attacks.
	if got := doAs(h, alice, http.MethodGet, "/dav/home/secret.txt", nil, nil).Body.String(); got != "alice-only" {
		t.Fatalf("Alice's file altered after cross-user COPY/MOVE attempts: %q", got)
	}

	// Email reassignment cannot cause account takeover:
	// Bob gets Alice's old email; Alice gets a new email. Each keeps their own canonical root.
	aliceMovedEmail, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:      issuer,
		Subject:     "sub-alice",
		DisplayName: "Alice Renamed",
		Email:       "alice-new@example.com",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer")
	if err != nil {
		t.Fatalf("re-provision alice: %v", err)
	}
	bobTookEmail, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:      issuer,
		Subject:     "sub-bob",
		DisplayName: "Bob",
		Email:       "alice@example.com",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer")
	if err != nil {
		t.Fatalf("re-provision bob: %v", err)
	}

	if got := doAs(h, aliceMovedEmail, http.MethodGet, "/dav/home/secret.txt", nil, nil).Body.String(); got != "alice-only" {
		t.Errorf("Alice lost access after email change: got %q", got)
	}
	if got := doAs(h, bobTookEmail, http.MethodGet, "/dav/home/secret.txt", nil, nil).Body.String(); got != "bob-only" {
		t.Errorf("Bob accessed Alice's files after email reassignment: got %q", got)
	}
}

func TestProvisionPrincipalRequiredGroupAndDisabledAndUnauthenticated(t *testing.T) {
	h, db, _ := setupMultiUserDAV(t)
	ctx := context.Background()

	// Missing required_group fails closed without provisioning.
	_, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:  "https://auth.example.com/",
		Subject: "outsider",
	}, []string{"other-group"}, "dav-users", "oidc_bearer")
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("missing required_group = %v, want ErrForbidden", err)
	}
	if _, getErr := db.GetUser(ctx, store.CanonicalUserID("https://auth.example.com/", "outsider")); !errors.Is(getErr, store.ErrNotFound) {
		t.Errorf("outsider should not have been provisioned, GetUser err = %v", getErr)
	}

	// Disabled user is rejected.
	p, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:  "https://auth.example.com/",
		Subject: "sub-dis",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer")
	if err != nil {
		t.Fatalf("provision sub-dis: %v", err)
	}
	if err := db.SetUserDisabled(ctx, p.UserID, true); err != nil {
		t.Fatalf("SetUserDisabled: %v", err)
	}
	if _, err := authz.ProvisionPrincipal(ctx, db, store.UserIdentity{
		Issuer:  "https://auth.example.com/",
		Subject: "sub-dis",
	}, []string{"dav-users"}, "dav-users", "oidc_bearer"); !errors.Is(err, authz.ErrUserDisabled) {
		t.Errorf("disabled user ProvisionPrincipal = %v, want ErrUserDisabled", err)
	}

	// Request with no Principal in context fails closed (500 from mount resolver, never grants access).
	rec := doAs(h, nil, http.MethodGet, "/dav/home/", nil, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("unauthenticated request unexpectedly returned 200")
	}
}
