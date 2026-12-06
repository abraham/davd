package devidp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	testClientID     = "davd-dev"
	testClientSecret = "s3cret+/="
	testRedirect     = "https://localhost:8443/_/callback"
)

type testEnv struct {
	srv      *httptest.Server
	provider *oidc.Provider
	oauth    *oauth2.Config
	client   *http.Client
}

// ctx carries the test server's TLS client for go-oidc and oauth2.
func (e *testEnv) ctx(t *testing.T) context.Context {
	t.Helper()
	return oidc.ClientContext(t.Context(), e.client)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	p, err := New(Config{
		Issuer:        srv.URL,
		ClientID:      testClientID,
		ClientSecret:  testClientSecret,
		RedirectURIs:  []string{testRedirect},
		Key:           key,
		DefaultGroups: []string{"davd-users"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler = p

	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := oidc.ClientContext(t.Context(), client)
	provider, err := oidc.NewProvider(ctx, srv.URL)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	return &testEnv{
		srv:      srv,
		provider: provider,
		client:   client,
		oauth: &oauth2.Config{
			ClientID:     testClientID,
			ClientSecret: testClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  testRedirect,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "groups", oidc.ScopeOfflineAccess},
		},
	}
}

// authorize runs the browser half of the flow and returns the redirect back to the client.
func (e *testEnv) authorize(t *testing.T, verifier string, form url.Values) *url.URL {
	t.Helper()
	authURL := e.oauth.AuthCodeURL("st", oidc.Nonce("n0nce"), oauth2.S256ChallengeOption(verifier))
	resp, err := e.client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET authorize: %d", resp.StatusCode)
	}
	u, _ := url.Parse(authURL)
	post := u.Query()
	maps.Copy(post, form)
	resp, err = e.client.PostForm(e.provider.Endpoint().AuthURL, post)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("POST authorize: %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != testRedirect {
		t.Fatalf("redirected to %q", got)
	}
	return loc
}

type idClaims struct {
	Nonce    string   `json:"nonce"`
	Name     string   `json:"name"`
	Username string   `json:"preferred_username"`
	Email    string   `json:"email"`
	Groups   []string `json:"groups"`
	AuthTime int64    `json:"auth_time"`
}

func TestCodeFlowRefreshAndUserInfo(t *testing.T) {
	e := newTestEnv(t)
	verifier := oauth2.GenerateVerifier()
	loc := e.authorize(t, verifier, url.Values{
		"decision": {"approve"}, "sub": {"bob"}, "name": {"Bob"}, "email": {"bob@example.com"},
		"groups": {" admins, davd-users ,admins,"},
	})
	if loc.Query().Get("state") != "st" || loc.Query().Get("iss") != e.srv.URL {
		t.Fatalf("callback params: %v", loc.Query())
	}
	code := loc.Query().Get("code")

	if _, err := e.oauth.Exchange(e.ctx(t), code, oauth2.VerifierOption("wrong-verifier-wrong-verifier-wrong-verifier")); err == nil {
		t.Fatal("exchange with a wrong PKCE verifier succeeded")
	}
	// The failed attempt consumed the single-use code.
	if _, err := e.oauth.Exchange(e.ctx(t), code, oauth2.VerifierOption(verifier)); err == nil {
		t.Fatal("code was reusable after a failed exchange")
	}

	loc = e.authorize(t, verifier, url.Values{"decision": {"approve"}, "sub": {"bob"}, "groups": {"admins"}})
	tok, err := e.oauth.Exchange(e.ctx(t), loc.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := e.oauth.Exchange(e.ctx(t), loc.Query().Get("code"), oauth2.VerifierOption(verifier)); err == nil {
		t.Fatal("code was reusable")
	}

	verifierID := e.provider.Verifier(&oidc.Config{ClientID: testClientID})
	raw, _ := tok.Extra("id_token").(string)
	idTok, err := verifierID.Verify(e.ctx(t), raw)
	if err != nil {
		t.Fatalf("verify id_token: %v", err)
	}
	var c idClaims
	if err := idTok.Claims(&c); err != nil {
		t.Fatal(err)
	}
	if idTok.Subject != "bob" || c.Nonce != "n0nce" || c.Username != "bob" || len(c.Groups) != 1 || c.Groups[0] != "admins" {
		t.Fatalf("id token: sub=%q %+v", idTok.Subject, c)
	}
	if time.Since(time.Unix(c.AuthTime, 0)) > time.Minute {
		t.Fatalf("auth_time not fresh: %d", c.AuthTime)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token despite offline_access")
	}
	for _, other := range []string{tok.AccessToken, tok.RefreshToken} {
		if _, err := verifierID.Verify(e.ctx(t), other); err == nil {
			t.Fatal("access/refresh token verified as an ID token")
		}
	}

	ui, err := e.provider.UserInfo(e.ctx(t), oauth2.StaticTokenSource(tok))
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	if ui.Subject != "bob" {
		t.Fatalf("userinfo sub %q", ui.Subject)
	}
	if _, err := e.provider.UserInfo(e.ctx(t), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok.RefreshToken})); err == nil {
		t.Fatal("userinfo accepted a refresh token")
	}

	refreshed, err := e.oauth.TokenSource(e.ctx(t), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	idTok, err = verifierID.Verify(e.ctx(t), refreshed.Extra("id_token").(string))
	if err != nil || idTok.Subject != "bob" {
		t.Fatalf("refreshed id_token: %v sub=%v", err, idTok)
	}
	if _, err := e.oauth.TokenSource(e.ctx(t), &oauth2.Token{RefreshToken: tok.AccessToken}).Token(); err == nil {
		t.Fatal("access token accepted as a refresh token")
	}
}

func TestDenyAndBadRequests(t *testing.T) {
	e := newTestEnv(t)
	loc := e.authorize(t, oauth2.GenerateVerifier(), url.Values{"decision": {"deny"}})
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
		t.Fatalf("deny callback: %v", loc.Query())
	}

	authURL := e.oauth.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()))
	for name, mutate := range map[string]func(url.Values){
		"redirect": func(v url.Values) { v.Set("redirect_uri", "https://evil.example/cb") },
		"client":   func(v url.Values) { v.Set("client_id", "other") },
		"pkce":     func(v url.Values) { v.Del("code_challenge") },
		"plain":    func(v url.Values) { v.Set("code_challenge_method", "plain") },
	} {
		u, _ := url.Parse(authURL)
		q := u.Query()
		mutate(q)
		u.RawQuery = q.Encode()
		resp, err := e.client.Get(u.String())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, resp.StatusCode)
		}
	}

	bad := *e.oauth
	bad.ClientSecret = "nope"
	_, err := bad.Exchange(e.ctx(t), "x", oauth2.VerifierOption(oauth2.GenerateVerifier()))
	if err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("bad client secret: %v", err)
	}
}
