package dav_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

func setupDAVEnv(t *testing.T, opts ...dav.HandlerOption) (*dav.Handler, *storage.LocalStore, *dav.LockManager) {
	t.Helper()
	dataDir := t.TempDir()
	store := storage.NewLocalStore(dataDir)
	if _, err := store.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	locks := dav.NewLockManager()
	pubURL, _ := url.Parse("https://dav.example.com")

	resolver := func(r *http.Request) (*dav.RequestMounts, error) {
		user := r.Header.Get("X-Test-User")
		if user == "" {
			user = "alice"
		}
		homeFS, err := store.OpenUser(user)
		if err != nil {
			return nil, err
		}
		mounts := []dav.Mount{{
			Prefix:  "/home",
			RootKey: "user:" + user,
			FS:      homeFS,
		}}
		closers := []io.Closer{homeFS}
		if r.Header.Get("X-Test-Share") == "team" {
			shFS, err := store.OpenShare("team")
			if err != nil {
				_ = homeFS.Close()
				return nil, err
			}
			mounts = append(mounts, dav.Mount{
				Prefix:   "/shared/team",
				RootKey:  "share:team",
				FS:       shFS,
				ReadOnly: r.Header.Get("X-Test-ReadOnly") != "",
			})
			closers = append(closers, shFS)
		}
		return &dav.RequestMounts{
			PrincipalID: user,
			Mounts:      mounts,
			PathPrefix:  r.Header.Get("X-Test-Prefix"),
			Close: func() error {
				var errs []error
				for _, c := range closers {
					errs = append(errs, c.Close())
				}
				return errors.Join(errs...)
			},
		}, nil
	}

	h := dav.NewHandler(pubURL, locks, resolver, slog.New(slog.DiscardHandler), opts...)
	return h, store, locks
}

func doReq(h http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.Host = "127.0.0.1:8080" // Simulate proxy-rewritten Host header.
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestVirtualRootAndOptionsAndPostRejected(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	// POST rejected with 405.
	rec := doReq(h, http.MethodPost, "/dav/home/a.txt", strings.NewReader("x"), nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rec.Code)
	}

	// Every 405 lists the target's allowed methods (RFC 9110 §15.5.6).
	for _, tc := range []struct {
		method, target, want string
	}{
		{http.MethodPost, "/dav/home/a.txt", "OPTIONS, LOCK, PUT, MKCOL"},
		{http.MethodGet, "/dav/home/", "OPTIONS, LOCK, PROPPATCH, COPY, UNLOCK, PROPFIND"},
		{"MKCOL", "/dav/home/", "OPTIONS, LOCK, PROPPATCH, COPY, UNLOCK, PROPFIND"},
	} {
		rec := doReq(h, tc.method, tc.target, nil, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s status = %d, want 405", tc.method, tc.target, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != tc.want {
			t.Errorf("%s %s Allow = %q, want %q", tc.method, tc.target, got, tc.want)
		}
	}

	// Methods davd does not implement get 501, not 405 (RFC 9110 §9.1).
	for _, method := range []string{"BREW", "REPORT", "SEARCH", http.MethodPatch} {
		if rec := doReq(h, method, "/dav/home/a.txt", nil, nil); rec.Code != http.StatusNotImplemented {
			t.Errorf("%s status = %d, want 501", method, rec.Code)
		}
	}

	// OPTIONS advertises DAV: 1, 2 and MS-Author-Via: DAV and never lists POST.
	rec = doReq(h, http.MethodOptions, "/dav/home/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("OPTIONS status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("DAV") != "1, 2" {
		t.Errorf("DAV = %q, want 1, 2", rec.Header().Get("DAV"))
	}
	if rec.Header().Get("MS-Author-Via") != "DAV" {
		t.Errorf("MS-Author-Via = %q, want DAV", rec.Header().Get("MS-Author-Via"))
	}
	if strings.Contains(rec.Header().Get("Allow"), "POST") {
		t.Errorf("Allow header should not include POST: %q", rec.Header().Get("Allow"))
	}

	// Virtual /dav/ lists home/ (and shared/ when shares mounted).
	rec = doReq(h, "PROPFIND", "/dav/", nil, map[string]string{"Depth": "1", "X-Test-Share": "team"})
	if rec.Code != 207 {
		t.Fatalf("PROPFIND /dav/ status = %d, want 207: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "/dav/home/") || !strings.Contains(body, "/dav/shared/") {
		t.Errorf("expected /dav/home/ and /dav/shared/ in listing: %s", body)
	}

	// Cannot DELETE or PUT on virtual root or home mount root.
	if rec := doReq(h, http.MethodDelete, "/dav/home", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("DELETE /dav/home status = %d, want 403", rec.Code)
	}
	if rec := doReq(h, http.MethodPut, "/dav/", strings.NewReader("x"), nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT /dav/ status = %d, want 405", rec.Code)
	}
}

func TestGetBrowserSafetyHeadersAndNoSniff(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	// Active MIME types (.html, .svg) get Content-Disposition: attachment.
	for _, tc := range []struct {
		path       string
		content    string
		wantAttach bool
	}{
		{"/dav/home/xss.html", "<script>alert(1)</script>", true},
		{"/dav/home/icon.svg", "<svg onload=alert(1)/>", true},
		{"/dav/home/data.xml", "<a/>", true},
		{"/dav/home/script.js", "alert(1)", true},
		{"/dav/home/note.txt", "plain text", false},
		{"/dav/home/disguised.bin", "<html><script>alert(1)</script></html>", false},
	} {
		rec := doReq(h, http.MethodPut, tc.path, strings.NewReader(tc.content), nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("PUT %s status = %d, want 201", tc.path, rec.Code)
		}

		getRec := doReq(h, http.MethodGet, tc.path, nil, map[string]string{"Accept-Encoding": "gzip"})
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, getRec.Code)
		}
		if got := getRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s nosniff = %q", tc.path, got)
		}
		if got := getRec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("GET %s Cross-Origin-Resource-Policy = %q, want same-origin", tc.path, got)
		}
		if got := getRec.Header().Get("Content-Security-Policy"); got != "sandbox; default-src 'none'" {
			t.Errorf("GET %s CSP = %q", tc.path, got)
		}
		// GET must never gzip bodies.
		if got := getRec.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("GET %s Content-Encoding = %q, want empty", tc.path, got)
		}
		disp := getRec.Header().Get("Content-Disposition")
		if tc.wantAttach && disp != "attachment" {
			t.Errorf("GET %s Content-Disposition = %q, want attachment", tc.path, disp)
		}
		if !tc.wantAttach && disp != "" {
			t.Errorf("GET %s Content-Disposition = %q, want empty", tc.path, disp)
		}
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, errors.New("connection reset by peer")
}

func TestAtomicPutPreconditionsAndAbortSafety(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	// New file -> 201 + ETag.
	rec := doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("v1"), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT v1 status = %d, want 201", rec.Code)
	}
	etag1 := rec.Header().Get("ETag")
	if etag1 == "" {
		t.Fatalf("expected ETag on PUT response")
	}

	// If-None-Match: * on existing -> 412.
	rec = doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("v2"), map[string]string{
		"If-None-Match": "*",
	})
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("If-None-Match:* status = %d, want 412", rec.Code)
	}

	// If-Match wrong ETag -> 412.
	rec = doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("v2"), map[string]string{
		"If-Match": `"wrong"`,
	})
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("If-Match wrong status = %d, want 412", rec.Code)
	}

	// Aborted PUT mid-stream leaves v1 intact!
	abortReq := httptest.NewRequest(http.MethodPut, "/dav/home/file.txt", &failingReader{prefix: []byte("partial")})
	abortRec := httptest.NewRecorder()
	h.ServeHTTP(abortRec, abortReq)
	if abortRec.Code == http.StatusOK || abortRec.Code == http.StatusCreated || abortRec.Code == http.StatusNoContent {
		t.Fatalf("aborted PUT unexpectedly succeeded with %d", abortRec.Code)
	}

	getRec := doReq(h, http.MethodGet, "/dav/home/file.txt", nil, nil)
	if getRec.Body.String() != "v1" {
		t.Fatalf("after aborted PUT, file body = %q, want v1", getRec.Body.String())
	}

	// Partial PUT (Content-Range) is rejected without touching or creating the target.
	rec = doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("X"), map[string]string{
		"Content-Range": "bytes 0-0/2",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Content-Range PUT status = %d, want 400", rec.Code)
	}
	if body := doReq(h, http.MethodGet, "/dav/home/file.txt", nil, nil).Body.String(); body != "v1" {
		t.Fatalf("after Content-Range PUT, file body = %q, want v1", body)
	}
	rec = doReq(h, http.MethodPut, "/dav/home/new.txt", strings.NewReader("X"), map[string]string{
		"Content-Range": "bytes 0-0/2",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Content-Range PUT on new path status = %d, want 400", rec.Code)
	}
	if code := doReq(h, http.MethodGet, "/dav/home/new.txt", nil, nil).Code; code != http.StatusNotFound {
		t.Fatalf("Content-Range PUT created new.txt (GET = %d)", code)
	}

	// If-Match current ETag -> 204 No Content + new ETag.
	rec = doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("v2"), map[string]string{
		"If-Match": etag1,
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT overwrite status = %d, want 204", rec.Code)
	}
	if etag2 := rec.Header().Get("ETag"); etag2 == "" || etag2 == etag1 {
		t.Errorf("expected new distinct ETag on overwrite, got %q (old %q)", etag2, etag1)
	}
}

func TestMkcolRejectsRequestBodies(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	mkcol := func(target string, body io.Reader, length int64) int {
		req := httptest.NewRequest("MKCOL", target, body)
		req.ContentLength = length
		if length < 0 {
			req.TransferEncoding = []string{"chunked"}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	exists := func(target string) bool {
		return doReq(h, "PROPFIND", target, nil, map[string]string{"Depth": "0"}).Code == http.StatusMultiStatus
	}

	if code := mkcol("/dav/home/sized", strings.NewReader("<x/>"), 4); code != http.StatusUnsupportedMediaType {
		t.Errorf("MKCOL with Content-Length body = %d, want 415", code)
	}
	if code := mkcol("/dav/home/chunked", io.NopCloser(strings.NewReader("<x/>")), -1); code != http.StatusUnsupportedMediaType {
		t.Errorf("MKCOL with chunked body = %d, want 415", code)
	}
	if exists("/dav/home/sized") || exists("/dav/home/chunked") {
		t.Errorf("MKCOL with a body created the collection")
	}
	if code := mkcol("/dav/home/empty-chunked", io.NopCloser(strings.NewReader("")), -1); code != http.StatusCreated {
		t.Errorf("MKCOL with empty chunked body = %d, want 201", code)
	}
}

func TestPropfindDepthGuardsGzipAndXMLBodyLimit(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)
	doReq(h, http.MethodPut, "/dav/home/hello.txt", strings.NewReader("world"), nil)

	// Depth: infinity and missing Depth rejected with 403 <D:propfind-finite-depth/>.
	for _, depth := range []string{"", "infinity"} {
		hdrs := map[string]string{}
		if depth != "" {
			hdrs["Depth"] = depth
		}
		rec := doReq(h, "PROPFIND", "/dav/home/", nil, hdrs)
		if rec.Code != http.StatusForbidden {
			t.Errorf("PROPFIND Depth=%q status = %d, want 403", depth, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "propfind-finite-depth") {
			t.Errorf("PROPFIND Depth=%q body = %q, want propfind-finite-depth", depth, rec.Body.String())
		}
	}

	// Gzipped PROPFIND Depth: 1.
	rec := doReq(h, "PROPFIND", "/dav/home/", nil, map[string]string{
		"Depth":           "1",
		"Accept-Encoding": "gzip, deflate",
	})
	if rec.Code != 207 {
		t.Fatalf("gzip PROPFIND status = %d, want 207", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rec.Header().Get("Content-Encoding"))
	}
	// Every XML response, including 207 multistatus, uses application/xml (RFC 7303).
	if ct := rec.Header().Get("Content-Type"); ct != "application/xml; charset=utf-8" {
		t.Errorf("multistatus Content-Type = %q, want application/xml; charset=utf-8", ct)
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	unzipped, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("read gzipped PROPFIND: %v", err)
	}
	if !strings.Contains(string(unzipped), "/dav/home/hello.txt") {
		t.Errorf("unzipped PROPFIND missing file: %s", string(unzipped))
	}

	// >1 MiB XML body rejected with 413 on PROPFIND, PROPPATCH, LOCK.
	oversized := bytes.Repeat([]byte(" "), (1<<20)+1024)
	for _, method := range []string{"PROPFIND", "PROPPATCH", "LOCK"} {
		rec := doReq(h, method, "/dav/home/hello.txt", bytes.NewReader(oversized), map[string]string{"Depth": "0"})
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s oversized body status = %d, want 413", method, rec.Code)
		}
	}
}

func TestProppatchDeadPropsAnd507Limit(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)
	doReq(h, http.MethodPut, "/dav/home/doc.txt", strings.NewReader("hi"), nil)

	patchXML := `<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
  <D:set><D:prop><Z:Win32LastModifiedTime>Mon, 01 Jun 2026 12:00:00 GMT</Z:Win32LastModifiedTime></D:prop></D:set>
</D:propertyupdate>`

	rec := doReq(h, "PROPPATCH", "/dav/home/doc.txt", strings.NewReader(patchXML), nil)
	if rec.Code != 207 {
		t.Fatalf("PROPPATCH status = %d, want 207: %s", rec.Code, rec.Body.String())
	}

	pfXML := `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
  <D:prop><Z:Win32LastModifiedTime/></D:prop>
</D:propfind>`
	rec = doReq(h, "PROPFIND", "/dav/home/doc.txt", strings.NewReader(pfXML), map[string]string{"Depth": "0"})
	if rec.Code != 207 || !strings.Contains(rec.Body.String(), "Mon, 01 Jun 2026 12:00:00 GMT") {
		t.Fatalf("PROPFIND dead prop = (%d, %s)", rec.Code, rec.Body.String())
	}

	// Overflowing 3 KiB dead properties fails atomically: 207 with 507 for the set
	// property and 424 for the rest (RFC 4918 §9.2.1), and nothing is applied.
	hugePatch := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns/" xmlns:W="urn:schemas-microsoft-com:">
  <D:set><D:prop><Z:big>%s</Z:big></D:prop></D:set>
  <D:remove><D:prop><W:Win32LastModifiedTime/></D:prop></D:remove>
</D:propertyupdate>`, strings.Repeat("A", 3500))
	rec = doReq(h, "PROPPATCH", "/dav/home/doc.txt", strings.NewReader(hugePatch), nil)
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("oversized PROPPATCH status = %d, want 207", rec.Code)
	}
	body := rec.Body.String()
	big507 := regexp.MustCompile(`(?s)<D:propstat><D:prop><big xmlns="http://example.com/ns/"></big></D:prop><D:status>HTTP/1.1 507 `)
	win424 := regexp.MustCompile(`(?s)<D:propstat><D:prop><Win32LastModifiedTime xmlns="urn:schemas-microsoft-com:"></Win32LastModifiedTime></D:prop><D:status>HTTP/1.1 424 `)
	if !big507.MatchString(body) || !win424.MatchString(body) {
		t.Errorf("oversized PROPPATCH propstats want 507 for the set and 424 for the remove: %s", body)
	}
	rec = doReq(h, "PROPFIND", "/dav/home/doc.txt", strings.NewReader(pfXML), map[string]string{"Depth": "0"})
	if !strings.Contains(rec.Body.String(), "Mon, 01 Jun 2026 12:00:00 GMT") {
		t.Errorf("failed PROPPATCH partially applied: %s", rec.Body.String())
	}
}

func TestDestinationValidationOverwriteAndCopyMove(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t, dav.WithMaxCopyEntries(3))

	doReq(h, http.MethodPut, "/dav/home/src.txt", strings.NewReader("alpha"), nil)
	doReq(h, http.MethodPut, "/dav/home/dst.txt", strings.NewReader("beta"), nil)

	// Cross-host Destination rejected (502).
	rec := doReq(h, "MOVE", "/dav/home/src.txt", nil, map[string]string{
		"Destination": "https://evil.example.com/dav/home/out.txt",
	})
	if rec.Code != http.StatusBadGateway {
		t.Errorf("cross-host MOVE status = %d, want 502", rec.Code)
	}
	// Non-HTTPS Destination rejected (502).
	rec = doReq(h, "MOVE", "/dav/home/src.txt", nil, map[string]string{
		"Destination": "http://dav.example.com/dav/home/out.txt",
	})
	if rec.Code != http.StatusBadGateway {
		t.Errorf("http Destination status = %d, want 502", rec.Code)
	}

	// Userinfo, queries, and fragments are malformed Destinations (400), while
	// percent-encoded '?' and '#' are ordinary path characters.
	for _, bad := range []string{
		"https://user:pass@dav.example.com/dav/home/out.txt",
		"https://dav.example.com/dav/home/out.txt?x=1",
		"https://dav.example.com/dav/home/out.txt?",
		"https://dav.example.com/dav/home/out.txt#frag",
	} {
		if rec := doReq(h, "COPY", "/dav/home/src.txt", nil, map[string]string{"Destination": bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("COPY to %q status = %d, want 400", bad, rec.Code)
		}
	}
	rec = doReq(h, "COPY", "/dav/home/src.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/q%3Fh%23.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Errorf("COPY to encoded ?/# name status = %d, want 201", rec.Code)
	}
	if got := doReq(h, http.MethodGet, "/dav/home/q%3Fh%23.txt", nil, nil).Body.String(); got != "alpha" {
		t.Errorf("COPY with encoded ?/# wrote %q, want alpha", got)
	}

	// MOVE with Overwrite: F fails with 412.
	rec = doReq(h, "MOVE", "/dav/home/src.txt", nil, map[string]string{
		"Destination": "https://dav.example.com:443/dav/home/dst.txt",
		"Overwrite":   "F",
	})
	if rec.Code != http.StatusPreconditionFailed {
		t.Errorf("MOVE Overwrite:F status = %d, want 412", rec.Code)
	}

	// MOVE with omitted Overwrite defaults to T per RFC 4918 §9.9 -> 204!
	rec = doReq(h, "MOVE", "/dav/home/src.txt", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/dst.txt",
	})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("MOVE omitted Overwrite status = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	if got := doReq(h, http.MethodGet, "/dav/home/dst.txt", nil, nil).Body.String(); got != "alpha" {
		t.Errorf("dst.txt after MOVE = %q, want alpha", got)
	}

	// Moving parent into child rejected with 403.
	doReq(h, "MKCOL", "/dav/home/dir", nil, nil)
	rec = doReq(h, "MOVE", "/dav/home/dir", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/dir/sub",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("MOVE parent into child status = %d, want 403", rec.Code)
	}

	// Recursive COPY exceeding MaxCopyEntries (3) returns 507 and cleans up partial destination.
	doReq(h, "MKCOL", "/dav/home/big", nil, nil)
	for i := range 4 {
		doReq(h, http.MethodPut, fmt.Sprintf("/dav/home/big/f%d.txt", i), strings.NewReader("x"), nil)
	}
	rec = doReq(h, "COPY", "/dav/home/big", nil, map[string]string{
		"Destination": "https://dav.example.com/dav/home/big-copy",
	})
	if rec.Code != 507 {
		t.Fatalf("COPY over entry limit status = %d, want 507", rec.Code)
	}
	if check := doReq(h, "PROPFIND", "/dav/home/big-copy", nil, map[string]string{"Depth": "0"}); check.Code != http.StatusNotFound {
		t.Errorf("expected failed COPY destination to be cleaned up, PROPFIND status = %d", check.Code)
	}

	// Cross-mount MOVE (/dav/home/dst.txt -> /dav/shared/team/moved.txt) copies + deletes.
	rec = doReq(h, "MOVE", "/dav/home/dst.txt", nil, map[string]string{
		"Destination":  "https://dav.example.com/dav/shared/team/moved.txt",
		"X-Test-Share": "team",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("cross-mount MOVE status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if got := doReq(h, http.MethodGet, "/dav/shared/team/moved.txt", nil, map[string]string{"X-Test-Share": "team"}).Body.String(); got != "alpha" {
		t.Errorf("cross-mount moved content = %q, want alpha", got)
	}
	if check := doReq(h, http.MethodGet, "/dav/home/dst.txt", nil, nil); check.Code != http.StatusNotFound {
		t.Errorf("expected cross-mount MOVE source to be deleted, status = %d", check.Code)
	}
}

func TestPerRootLocksIsolationCapAndTTLClamp(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>mailto:alice@example.com</D:href></D:owner>
</D:lockinfo>`

	// Alice locks a file in shared/team with Timeout: Infinite -> clamped to Second-3600.
	rec := doReq(h, "LOCK", "/dav/shared/team/locked.txt", strings.NewReader(lockBody), map[string]string{
		"Timeout":      "Infinite",
		"X-Test-User":  "alice",
		"X-Test-Share": "team",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("Alice LOCK status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "<D:timeout>Second-3600</D:timeout>") {
		t.Errorf("expected clamped 1h timeout in lock response: %s", rec.Body.String())
	}
	aliceToken := rec.Header().Get("Lock-Token")

	// Bob cannot lock or overwrite Alice's locked file in the same share (423).
	rec = doReq(h, "LOCK", "/dav/shared/team/locked.txt", strings.NewReader(lockBody), map[string]string{
		"X-Test-User":  "bob",
		"X-Test-Share": "team",
	})
	if rec.Code != 423 {
		t.Errorf("Bob LOCK on Alice's share file = %d, want 423", rec.Code)
	}
	rec = doReq(h, http.MethodPut, "/dav/shared/team/locked.txt", strings.NewReader("bob"), map[string]string{
		"X-Test-User":  "bob",
		"X-Test-Share": "team",
	})
	if rec.Code != 423 {
		t.Errorf("Bob PUT on Alice's share file = %d, want 423", rec.Code)
	}
	// Bob cannot unlock Alice's lock (403).
	rec = doReq(h, "UNLOCK", "/dav/shared/team/locked.txt", nil, map[string]string{
		"Lock-Token":   aliceToken,
		"X-Test-User":  "bob",
		"X-Test-Share": "team",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("Bob UNLOCK of Alice's token = %d, want 403", rec.Code)
	}

	// Locks in Alice's home are invisible to Bob's home (same relative path /home/same.txt).
	rec = doReq(h, "LOCK", "/dav/home/same.txt", strings.NewReader(lockBody), map[string]string{"X-Test-User": "alice"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("Alice home LOCK = %d, want 201", rec.Code)
	}
	rec = doReq(h, "LOCK", "/dav/home/same.txt", strings.NewReader(lockBody), map[string]string{"X-Test-User": "bob"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("Bob home LOCK = %d, want 201 (Alice's home lock leaked!)", rec.Code)
	}

	// Per-principal lock cap (256) blocks the 257th lock for carol.
	var firstToken string
	for i := range dav.MaxLocksPerPrincipal {
		r := doReq(h, "LOCK", fmt.Sprintf("/dav/home/l%d.txt", i), strings.NewReader(lockBody), map[string]string{"X-Test-User": "carol"})
		if r.Code != http.StatusCreated {
			t.Fatalf("carol lock #%d failed with %d", i, r.Code)
		}
		if i == 0 {
			firstToken = r.Header().Get("Lock-Token")
		}
	}
	over := doReq(h, "LOCK", "/dav/home/over.txt", strings.NewReader(lockBody), map[string]string{"X-Test-User": "carol"})
	if over.Code != http.StatusServiceUnavailable || over.Header().Get("Retry-After") != "60" {
		t.Fatalf("257th lock = %d (Retry-After %q), want 503 with Retry-After: 60", over.Code, over.Header().Get("Retry-After"))
	}
	// Request-scoped temporary locks do not count toward the cap.
	if code := doReq(h, http.MethodPut, "/dav/home/at-cap.txt", strings.NewReader("x"), map[string]string{"X-Test-User": "carol"}).Code; code != http.StatusCreated {
		t.Fatalf("PUT at the lock cap = %d, want 201", code)
	}
	// Unlocking one frees a slot.
	un := doReq(h, "UNLOCK", "/dav/home/l0.txt", nil, map[string]string{
		"X-Test-User": "carol",
		"Lock-Token":  firstToken,
	})
	if un.Code != http.StatusNoContent {
		t.Fatalf("UNLOCK status = %d, want 204", un.Code)
	}
	okAgain := doReq(h, "LOCK", "/dav/home/over.txt", strings.NewReader(lockBody), map[string]string{"X-Test-User": "carol"})
	if okAgain.Code != http.StatusCreated {
		t.Fatalf("lock after unlock status = %d, want 201", okAgain.Code)
	}
}

func TestTaggedIfListDoesNotBypassLocksOnRequestTargets(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>`
	lock := func(user, target string) string {
		t.Helper()
		rec := doReq(h, "LOCK", target, strings.NewReader(lockBody), map[string]string{
			"X-Test-User":  user,
			"X-Test-Share": "team",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s LOCK %s = %d, want 201", user, target, rec.Code)
		}
		return rec.Header().Get("Lock-Token")
	}
	headers := func(user, ifHdr string, extra ...string) map[string]string {
		m := map[string]string{"X-Test-User": user, "X-Test-Share": "team", "If": ifHdr}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}

	lock("alice", "/dav/shared/team/alice.txt")
	bobToken := lock("bob", "/dav/shared/team/bob.txt")
	// Lock-Token values are Coded-URLs ("<urn:uuid:...>"), the same form the If header uses.
	bobTagged := "<https://dav.example.com/dav/shared/team/bob.txt> (" + bobToken + ")"

	// Bob's valid tagged list for his own file must not unlock Alice's file.
	for _, tc := range []struct {
		method, target string
		extra          []string
	}{
		{http.MethodPut, "/dav/shared/team/alice.txt", nil},
		{http.MethodDelete, "/dav/shared/team/alice.txt", nil},
		{"PROPPATCH", "/dav/shared/team/alice.txt", nil},
		{"MOVE", "/dav/shared/team/alice.txt", []string{"Destination", "/dav/shared/team/moved.txt"}},
		{"COPY", "/dav/shared/team/bob.txt", []string{"Destination", "/dav/shared/team/alice.txt"}},
	} {
		var body io.Reader
		switch tc.method {
		case http.MethodPut:
			body = strings.NewReader("bob")
		case "PROPPATCH":
			body = strings.NewReader(`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:p>x</Z:p></D:prop></D:set></D:propertyupdate>`)
		}
		rec := doReq(h, tc.method, tc.target, body, headers("bob", bobTagged, tc.extra...))
		if rec.Code != http.StatusLocked {
			t.Errorf("Bob %s %s with tagged If for his own lock = %d, want 423", tc.method, tc.target, rec.Code)
		}
	}

	// A tagged list naming the Request-URI itself still authorizes the write.
	rec := doReq(h, http.MethodPut, "/dav/shared/team/bob.txt", strings.NewReader("bob v2"), headers("bob", bobTagged))
	if rec.Code != http.StatusNoContent {
		t.Errorf("Bob PUT own locked file with self-tagged If = %d, want 204", rec.Code)
	}

	// Tokens submitted in any list count: MOVE with source and destination tokens in
	// separate tagged lists succeeds when both are owned by the caller.
	srcToken := lock("bob", "/dav/shared/team/src.txt")
	dstToken := lock("bob", "/dav/shared/team/dst.txt")
	ifHdr := "<https://dav.example.com/dav/shared/team/src.txt> (" + srcToken + ") " +
		"<https://dav.example.com/dav/shared/team/dst.txt> (" + dstToken + ")"
	rec = doReq(h, "MOVE", "/dav/shared/team/src.txt", nil, headers("bob", ifHdr, "Destination", "/dav/shared/team/dst.txt"))
	if rec.Code != http.StatusNoContent {
		t.Errorf("Bob MOVE with src+dst tokens across lists = %d, want 204: %s", rec.Code, rec.Body.String())
	}

	// A tagged list that does not evaluate true fails the If header with 412.
	rec = doReq(h, http.MethodPut, "/dav/shared/team/bob.txt", strings.NewReader("x"),
		headers("bob", "<https://dav.example.com/dav/shared/team/alice.txt> ("+bobToken+")"))
	if rec.Code != http.StatusPreconditionFailed {
		t.Errorf("tagged list with non-matching token = %d, want 412", rec.Code)
	}
}

func TestLocksProtectCollectionMembersAndMembership(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>`
	req := func(user, method, target string, body string, extra ...string) int {
		t.Helper()
		hdrs := map[string]string{"X-Test-User": user, "X-Test-Share": "team"}
		for i := 0; i+1 < len(extra); i += 2 {
			hdrs[extra[i]] = extra[i+1]
		}
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		return doReq(h, method, target, rd, hdrs).Code
	}
	lock := func(user, target, depth string) string {
		t.Helper()
		rec := doReq(h, "LOCK", target, strings.NewReader(lockBody), map[string]string{
			"X-Test-User": user, "X-Test-Share": "team", "Depth": depth,
		})
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("%s LOCK %s = %d", user, target, rec.Code)
		}
		return rec.Header().Get("Lock-Token")
	}
	mustCode := func(got, want int, what string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}

	for _, p := range []string{"/dav/shared/team/dir", "/dav/shared/team/pdir", "/dav/shared/team/other"} {
		mustCode(req("alice", "MKCOL", p, ""), http.StatusCreated, "MKCOL "+p)
	}
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/dir/f.txt", "a"), http.StatusCreated, "PUT dir/f.txt")
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/pdir/existing.txt", "a"), http.StatusCreated, "PUT pdir/existing.txt")

	// A lock on a member blocks DELETE/MOVE of its collection and overwriting it.
	lock("alice", "/dav/shared/team/dir/f.txt", "0")
	mustCode(req("bob", http.MethodDelete, "/dav/shared/team/dir", ""), http.StatusLocked, "Bob DELETE dir with locked member")
	mustCode(req("bob", "MOVE", "/dav/shared/team/dir", "", "Destination", "/dav/shared/team/dir2"), http.StatusLocked, "Bob MOVE dir with locked member")
	mustCode(req("bob", "COPY", "/dav/shared/team/other", "", "Destination", "/dav/shared/team/dir", "Overwrite", "T"), http.StatusLocked, "Bob COPY over dir with locked member")
	mustCode(req("bob", "MOVE", "/dav/shared/team/other", "", "Destination", "/dav/shared/team/dir", "Overwrite", "T"), http.StatusLocked, "Bob MOVE over dir with locked member")

	// Holding a lock on the collection itself does not cover another principal's member lock.
	bobDir := lock("bob", "/dav/shared/team/dir", "0")
	mustCode(req("bob", http.MethodDelete, "/dav/shared/team/dir", "", "If", "("+bobDir+")"), http.StatusLocked, "Bob DELETE dir with own collection token")
	mustCode(req("alice", http.MethodGet, "/dav/shared/team/dir/f.txt", ""), http.StatusOK, "locked member survives")

	// A depth-0 lock on a collection protects its membership, not its members' content.
	aliceP := lock("alice", "/dav/shared/team/pdir", "0")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/pdir/new.txt", "b"), http.StatusLocked, "Bob PUT new member")
	mustCode(req("bob", "MKCOL", "/dav/shared/team/pdir/sub", ""), http.StatusLocked, "Bob MKCOL new member")
	mustCode(req("bob", "LOCK", "/dav/shared/team/pdir/unmapped.txt", lockBody), http.StatusLocked, "Bob LOCK unmapped member")
	mustCode(req("bob", http.MethodDelete, "/dav/shared/team/pdir/existing.txt", ""), http.StatusLocked, "Bob DELETE member")
	mustCode(req("bob", "COPY", "/dav/shared/team/other", "", "Destination", "/dav/shared/team/pdir/copy"), http.StatusLocked, "Bob COPY into locked collection")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/pdir/existing.txt", "b"), http.StatusNoContent, "Bob PUT existing member")

	// The lock owner adds members by submitting the collection's token.
	aliceTagged := "<https://dav.example.com/dav/shared/team/pdir> (" + aliceP + ")"
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/pdir/new.txt", "a"), http.StatusLocked, "Alice PUT new member without token")
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/pdir/new.txt", "a", "If", aliceTagged), http.StatusCreated, "Alice PUT new member with token")
	mustCode(req("alice", http.MethodDelete, "/dav/shared/team/pdir/new.txt", "", "If", aliceTagged), http.StatusNoContent, "Alice DELETE member with token")

	// Parent/child COPY and MOVE are still rejected with 403, not a temporary-lock 423.
	mustCode(req("bob", "MKCOL", "/dav/shared/team/other/child", ""), http.StatusCreated, "MKCOL other/child")
	mustCode(req("bob", "MOVE", "/dav/shared/team/other", "", "Destination", "/dav/shared/team/other/child/x"), http.StatusForbidden, "MOVE into own child")
	mustCode(req("bob", "MOVE", "/dav/shared/team/other/child", "", "Destination", "/dav/shared/team/other", "Overwrite", "T"), http.StatusForbidden, "MOVE over own ancestor")
	mustCode(req("bob", "COPY", "/dav/shared/team/other/child", "", "Destination", "/dav/shared/team/other", "Overwrite", "T"), http.StatusForbidden, "COPY over own ancestor")

	// Unlocked collections are unaffected.
	mustCode(req("bob", http.MethodDelete, "/dav/shared/team/other", ""), http.StatusNoContent, "Bob DELETE unlocked collection")
}

func TestRemovedResourcesReleaseTheirLocks(t *testing.T) {
	t.Parallel()
	h, _, locks := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>`
	req := func(user, method, target, body string, extra ...string) int {
		t.Helper()
		hdrs := map[string]string{"X-Test-User": user, "X-Test-Share": "team"}
		for i := 0; i+1 < len(extra); i += 2 {
			hdrs[extra[i]] = extra[i+1]
		}
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		return doReq(h, method, target, rd, hdrs).Code
	}
	lock := func(target string) string {
		t.Helper()
		rec := doReq(h, "LOCK", target, strings.NewReader(lockBody), map[string]string{
			"X-Test-User": "alice", "X-Test-Share": "team", "Depth": "0",
		})
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("LOCK %s = %d", target, rec.Code)
		}
		return rec.Header().Get("Lock-Token")
	}
	tagged := func(target, token string) string {
		return "<https://dav.example.com" + target + "> (" + token + ")"
	}
	mustCode := func(got, want int, what string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}
	mustActive := func(want int, what string) {
		t.Helper()
		if got := locks.ActiveLocks(); got != want {
			t.Errorf("active locks after %s = %d, want %d", what, got, want)
		}
	}

	// DELETE destroys the lock, so the path can be recreated by anyone.
	tok := lock("/dav/shared/team/a.txt")
	mustCode(req("alice", http.MethodDelete, "/dav/shared/team/a.txt", "", "If", "("+tok+")"), http.StatusNoContent, "DELETE locked file with token")
	mustActive(0, "DELETE")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/a.txt", "b"), http.StatusCreated, "Bob PUT deleted path")
	mustCode(req("alice", "UNLOCK", "/dav/shared/team/a.txt", "", "Lock-Token", tok), http.StatusConflict, "UNLOCK destroyed lock")

	// Deleting a collection destroys locks on its members once their tokens are submitted.
	mustCode(req("alice", "MKCOL", "/dav/shared/team/dir", ""), http.StatusCreated, "MKCOL dir")
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/dir/f.txt", "a"), http.StatusCreated, "PUT dir/f.txt")
	tok = lock("/dav/shared/team/dir/f.txt")
	mustCode(req("alice", http.MethodDelete, "/dav/shared/team/dir", "", "If", tagged("/dav/shared/team/dir/f.txt", tok)), http.StatusNoContent, "DELETE dir with member token")
	mustActive(0, "collection DELETE")
	mustCode(req("bob", "MKCOL", "/dav/shared/team/dir", ""), http.StatusCreated, "Bob MKCOL deleted dir")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/dir/f.txt", "b"), http.StatusCreated, "Bob PUT deleted member")

	// MOVE leaves the lock behind and destroys it; neither URL stays locked.
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/m.txt", "a"), http.StatusCreated, "PUT m.txt")
	tok = lock("/dav/shared/team/m.txt")
	mustCode(req("alice", "MOVE", "/dav/shared/team/m.txt", "", "Destination", "/dav/shared/team/m2.txt", "If", tagged("/dav/shared/team/m.txt", tok)), http.StatusCreated, "MOVE locked file")
	mustActive(0, "MOVE")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/m.txt", "b"), http.StatusCreated, "Bob PUT moved-from path")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/m2.txt", "b"), http.StatusNoContent, "Bob PUT moved-to path")

	// Save-by-rename: a lock rooted at the overwritten destination survives (RFC 4918 §7.5).
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/doc.txt", "v1"), http.StatusCreated, "PUT doc.txt")
	tok = lock("/dav/shared/team/doc.txt")
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/tmp.txt", "v2"), http.StatusCreated, "PUT tmp.txt")
	mustCode(req("alice", "MOVE", "/dav/shared/team/tmp.txt", "", "Destination", "/dav/shared/team/doc.txt", "If", tagged("/dav/shared/team/doc.txt", tok)), http.StatusNoContent, "MOVE over locked doc.txt")
	mustActive(1, "save-by-rename")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/doc.txt", "b"), http.StatusLocked, "Bob PUT doc.txt still locked")
	mustCode(req("alice", "UNLOCK", "/dav/shared/team/doc.txt", "", "Lock-Token", tok), http.StatusNoContent, "UNLOCK surviving lock")
}

func TestPropfindReportsLockDiscovery(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>mailto:alice@example.com</D:href></D:owner>
</D:lockinfo>`
	propfind := func(user, target, depth, body string) string {
		t.Helper()
		rec := doReq(h, "PROPFIND", target, strings.NewReader(body), map[string]string{
			"X-Test-User": user, "X-Test-Share": "team", "Depth": depth,
		})
		if rec.Code != http.StatusMultiStatus {
			t.Fatalf("PROPFIND %s = %d", target, rec.Code)
		}
		return rec.Body.String()
	}
	const lockdiscoveryBody = `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>`

	rec := doReq(h, "LOCK", "/dav/shared/team/my%20doc.txt", strings.NewReader(lockBody), map[string]string{
		"X-Test-User": "alice", "X-Test-Share": "team", "Depth": "0",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("LOCK = %d", rec.Code)
	}
	token := strings.Trim(rec.Header().Get("Lock-Token"), "<>")
	const wantRoot = "<D:lockroot><D:href>/dav/shared/team/my%20doc.txt</D:href></D:lockroot>"
	if !strings.Contains(rec.Body.String(), wantRoot) {
		t.Errorf("LOCK response lockroot not a prefixed, escaped href: %s", rec.Body.String())
	}

	own := propfind("alice", "/dav/shared/team/my%20doc.txt", "0", lockdiscoveryBody)
	for _, want := range []string{
		"<D:lockscope><D:exclusive/></D:lockscope>",
		"<D:depth>0</D:depth>",
		"mailto:alice@example.com",
		"<D:timeout>Second-",
		"<D:locktoken><D:href>" + token + "</D:href></D:locktoken>",
		wantRoot,
		"HTTP/1.1 200 OK",
	} {
		if !strings.Contains(own, want) {
			t.Errorf("owner lockdiscovery missing %q: %s", want, own)
		}
	}

	other := propfind("bob", "/dav/shared/team/my%20doc.txt", "0", lockdiscoveryBody)
	if !strings.Contains(other, "<D:activelock>") || strings.Contains(other, token) {
		t.Errorf("other principal should see the lock without its token: %s", other)
	}

	// A depth-infinity collection lock is reported on its members.
	if code := doReq(h, "MKCOL", "/dav/shared/team/coll", nil, map[string]string{"X-Test-User": "alice", "X-Test-Share": "team"}).Code; code != http.StatusCreated {
		t.Fatalf("MKCOL = %d", code)
	}
	if code := doReq(h, http.MethodPut, "/dav/shared/team/coll/f.txt", strings.NewReader("x"), map[string]string{"X-Test-User": "alice", "X-Test-Share": "team"}).Code; code != http.StatusCreated {
		t.Fatalf("PUT = %d", code)
	}
	if code := doReq(h, "LOCK", "/dav/shared/team/coll", strings.NewReader(lockBody), map[string]string{"X-Test-User": "alice", "X-Test-Share": "team"}).Code; code != http.StatusOK {
		t.Fatalf("collection LOCK = %d", code)
	}
	members := propfind("bob", "/dav/shared/team/coll/", "1", lockdiscoveryBody)
	if got := strings.Count(members, "<D:lockroot><D:href>/dav/shared/team/coll</D:href></D:lockroot>"); got != 2 {
		t.Errorf("collection lock reported on %d entries, want 2 (collection + member): %s", got, members)
	}
	if !strings.Contains(members, "<D:depth>infinity</D:depth>") {
		t.Errorf("collection lock depth not reported: %s", members)
	}

	// Unlocked resources report an empty lockdiscovery, and allprop includes it.
	if code := doReq(h, http.MethodPut, "/dav/shared/team/free.txt", strings.NewReader("x"), map[string]string{"X-Test-User": "alice", "X-Test-Share": "team"}).Code; code != http.StatusCreated {
		t.Fatalf("PUT = %d", code)
	}
	free := propfind("alice", "/dav/shared/team/free.txt", "0", lockdiscoveryBody)
	if strings.Contains(free, "<D:activelock>") || strings.Contains(free, "404 Not Found") {
		t.Errorf("unlocked resource lockdiscovery should be empty and 200: %s", free)
	}
	all := propfind("alice", "/dav/shared/team/my%20doc.txt", "0", `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`)
	if !strings.Contains(all, "<D:locktoken><D:href>"+token+"</D:href></D:locktoken>") {
		t.Errorf("allprop missing lockdiscovery: %s", all)
	}
}

func TestUntaggedIfListsConfirmOnlyLockedTargets(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>`
	req := func(user, method, target, body string, extra ...string) int {
		t.Helper()
		hdrs := map[string]string{"X-Test-User": user, "X-Test-Share": "team"}
		for i := 0; i+1 < len(extra); i += 2 {
			hdrs[extra[i]] = extra[i+1]
		}
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		return doReq(h, method, target, rd, hdrs).Code
	}
	lock := func(user, target string) string {
		t.Helper()
		rec := doReq(h, "LOCK", target, strings.NewReader(lockBody), map[string]string{
			"X-Test-User": user, "X-Test-Share": "team", "Depth": "0",
		})
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("%s LOCK %s = %d", user, target, rec.Code)
		}
		return rec.Header().Get("Lock-Token")
	}
	mustCode := func(got, want int, what string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}

	// MOVE of a locked source to an unlocked destination needs only the source token.
	src := lock("alice", "/dav/shared/team/src.txt")
	mustCode(req("alice", "MOVE", "/dav/shared/team/src.txt", "", "Destination", "/dav/shared/team/dst.txt", "If", "("+src+")"), http.StatusCreated, "MOVE with source token only")

	// Both tokens in one untagged list still work when both ends are locked.
	a := lock("alice", "/dav/shared/team/a.txt")
	b := lock("alice", "/dav/shared/team/b.txt")
	mustCode(req("alice", "MOVE", "/dav/shared/team/a.txt", "", "Destination", "/dav/shared/team/b.txt", "If", "("+a+" "+b+")"), http.StatusNoContent, "MOVE with both tokens in one list")

	// COPY onto a locked destination with an untagged destination token.
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/c.txt", "c"), http.StatusCreated, "PUT c.txt")
	mustCode(req("alice", "COPY", "/dav/shared/team/c.txt", "", "Destination", "/dav/shared/team/b.txt", "If", "("+b+")"), http.StatusNoContent, "COPY onto locked destination")

	// Untagged tokens that cover neither target still fail the If header.
	mustCode(req("alice", http.MethodPut, "/dav/shared/team/c.txt", "x", "If", "("+b+")"), http.StatusPreconditionFailed, "PUT with unrelated token")

	// Another principal's lock is still enforced on the target the token does not cover.
	bob := lock("bob", "/dav/shared/team/bob.txt")
	mustCode(req("bob", "MOVE", "/dav/shared/team/bob.txt", "", "Destination", "/dav/shared/team/b.txt", "If", "("+bob+")"), http.StatusLocked, "Bob MOVE onto Alice's locked file")
	mustCode(req("bob", http.MethodPut, "/dav/shared/team/b.txt", "x", "If", "("+b+")"), http.StatusPreconditionFailed, "Bob PUT with Alice's token")
}

func TestLockErrorsCarryDAVErrorBodies(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	lockBody := `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>`
	do := func(user, method, target, body string, extra ...string) *httptest.ResponseRecorder {
		t.Helper()
		hdrs := map[string]string{"X-Test-User": user, "X-Test-Share": "team"}
		for i := 0; i+1 < len(extra); i += 2 {
			hdrs[extra[i]] = extra[i+1]
		}
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		return doReq(h, method, target, rd, hdrs)
	}
	ok := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code >= 300 {
			t.Fatalf("%s = %d", what, rec.Code)
		}
	}
	wantError := func(rec *httptest.ResponseRecorder, status int, element, what string) {
		t.Helper()
		if rec.Code != status {
			t.Errorf("%s = %d, want %d", what, rec.Code, status)
			return
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/xml") {
			t.Errorf("%s Content-Type = %q, want application/xml", what, ct)
		}
		if body := rec.Body.String(); !strings.Contains(body, `<D:error xmlns:D="DAV:">`) || !strings.Contains(body, element) {
			t.Errorf("%s body missing %s: %s", what, element, body)
		}
	}

	ok(do("alice", "MKCOL", "/dav/shared/team/d", ""), "MKCOL d")
	ok(do("alice", "MKCOL", "/dav/shared/team/p", ""), "MKCOL p")
	ok(do("alice", http.MethodPut, "/dav/shared/team/d/m.txt", "m"), "PUT d/m.txt")
	fileLock := do("alice", "LOCK", "/dav/shared/team/my%20file.txt", lockBody, "Depth", "0")
	ok(fileLock, "LOCK my file.txt")
	token := fileLock.Header().Get("Lock-Token")
	ok(do("alice", "LOCK", "/dav/shared/team/d/m.txt", lockBody, "Depth", "0"), "LOCK d/m.txt")
	ok(do("alice", "LOCK", "/dav/shared/team/p", lockBody, "Depth", "0"), "LOCK p")

	wantError(do("bob", http.MethodPut, "/dav/shared/team/my%20file.txt", "b"), http.StatusLocked,
		"<D:lock-token-submitted><D:href>/dav/shared/team/my%20file.txt</D:href></D:lock-token-submitted>", "Bob PUT locked file")
	wantError(do("bob", http.MethodDelete, "/dav/shared/team/d", ""), http.StatusLocked,
		"<D:lock-token-submitted><D:href>/dav/shared/team/d/m.txt</D:href></D:lock-token-submitted>", "Bob DELETE collection with locked member")
	wantError(do("bob", http.MethodPut, "/dav/shared/team/p/new.txt", "b"), http.StatusLocked,
		"<D:lock-token-submitted><D:href>/dav/shared/team/p</D:href></D:lock-token-submitted>", "Bob PUT into locked collection")
	wantError(do("bob", "LOCK", "/dav/shared/team/my%20file.txt", lockBody), http.StatusLocked,
		"<D:no-conflicting-lock><D:href>/dav/shared/team/my%20file.txt</D:href></D:no-conflicting-lock>", "Bob conflicting LOCK")

	// UNLOCK must name a resource within the lock's scope; the lock survives a mismatch.
	wantError(do("alice", "UNLOCK", "/dav/shared/team/d/m.txt", "", "Lock-Token", token), http.StatusConflict,
		"<D:lock-token-matches-request-uri/>", "UNLOCK outside lock scope")
	if code := do("bob", http.MethodPut, "/dav/shared/team/my%20file.txt", "b").Code; code != http.StatusLocked {
		t.Errorf("lock released by mismatched UNLOCK (Bob PUT = %d)", code)
	}
	if code := do("bob", "UNLOCK", "/dav/shared/team/my%20file.txt", "", "Lock-Token", token).Code; code != http.StatusForbidden {
		t.Errorf("Bob UNLOCK of Alice's lock = %d, want 403", code)
	}
	if code := do("alice", "UNLOCK", "/dav/shared/team/my%20file.txt", "", "Lock-Token", token).Code; code != http.StatusNoContent {
		t.Errorf("Alice UNLOCK = %d, want 204", code)
	}
}

func TestConditionalHeadersApplyToAllMutatingMethods(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	req := func(method, target string, body string, extra ...string) *httptest.ResponseRecorder {
		t.Helper()
		hdrs := map[string]string{}
		for i := 0; i+1 < len(extra); i += 2 {
			hdrs[extra[i]] = extra[i+1]
		}
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		return doReq(h, method, target, rd, hdrs)
	}
	mustCode := func(rec *httptest.ResponseRecorder, want int, what string) {
		t.Helper()
		if rec.Code != want {
			t.Errorf("%s = %d, want %d", what, rec.Code, want)
		}
	}
	put := func(target string) string {
		t.Helper()
		rec := req(http.MethodPut, target, "x")
		if rec.Code != http.StatusCreated && rec.Code != http.StatusNoContent {
			t.Fatalf("PUT %s = %d", target, rec.Code)
		}
		return rec.Header().Get("ETag")
	}
	const past = "Mon, 01 Jan 1990 00:00:00 GMT"
	const future = "Fri, 01 Jan 2100 00:00:00 GMT"
	const proppatch = `<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:p>v</Z:p></D:prop></D:set></D:propertyupdate>`
	const lockBody = `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`

	// PUT: If-Unmodified-Since, which If-Match overrides.
	put("/dav/home/a.txt")
	mustCode(req(http.MethodPut, "/dav/home/a.txt", "y", "If-Unmodified-Since", past), http.StatusPreconditionFailed, "PUT If-Unmodified-Since past")
	mustCode(req(http.MethodPut, "/dav/home/a.txt", "y", "If-Unmodified-Since", "not a date"), http.StatusNoContent, "PUT unparsable If-Unmodified-Since")
	etag := req(http.MethodHead, "/dav/home/a.txt", "").Header().Get("ETag")
	mustCode(req(http.MethodPut, "/dav/home/a.txt", "z", "If-Match", etag, "If-Unmodified-Since", past), http.StatusNoContent, "PUT If-Match overrides If-Unmodified-Since")

	// DELETE and PROPPATCH evaluate the Request-URI.
	etag = put("/dav/home/b.txt")
	mustCode(req(http.MethodDelete, "/dav/home/b.txt", "", "If-Match", `"stale"`), http.StatusPreconditionFailed, "DELETE stale If-Match")
	mustCode(req("PROPPATCH", "/dav/home/b.txt", proppatch, "If-None-Match", "*"), http.StatusPreconditionFailed, "PROPPATCH If-None-Match *")
	mustCode(req("PROPPATCH", "/dav/home/b.txt", proppatch, "If-Unmodified-Since", future), http.StatusMultiStatus, "PROPPATCH If-Unmodified-Since future")
	mustCode(req(http.MethodDelete, "/dav/home/b.txt", "", "If-Match", etag), http.StatusNoContent, "DELETE current If-Match")
	mustCode(req(http.MethodDelete, "/dav/home/b.txt", "", "If-Match", etag), http.StatusNotFound, "DELETE missing resource ignores If-Match")

	// COPY and MOVE evaluate the source.
	etag = put("/dav/home/c.txt")
	mustCode(req("COPY", "/dav/home/c.txt", "", "Destination", "/dav/home/c2.txt", "If-Unmodified-Since", past), http.StatusPreconditionFailed, "COPY If-Unmodified-Since past")
	mustCode(req("COPY", "/dav/home/c.txt", "", "Destination", "/dav/home/c2.txt", "If-Unmodified-Since", future), http.StatusCreated, "COPY If-Unmodified-Since future")
	mustCode(req("MOVE", "/dav/home/c.txt", "", "Destination", "/dav/home/c3.txt", "If-Match", `"stale"`), http.StatusPreconditionFailed, "MOVE stale If-Match")
	mustCode(req("MOVE", "/dav/home/c.txt", "", "Destination", "/dav/home/c3.txt", "If-Match", etag), http.StatusCreated, "MOVE current If-Match")

	// Collections have no entity tag: only "*" matches.
	// (Nested under a vault: top-level /home collections cannot be deleted over WebDAV.)
	mustCode(req("MKCOL", "/dav/home/v", ""), http.StatusCreated, "MKCOL vault")
	mustCode(req("MKCOL", "/dav/home/v/dir", ""), http.StatusCreated, "MKCOL dir")
	mustCode(req(http.MethodDelete, "/dav/home/v/dir", "", "If-Match", `"anything"`), http.StatusPreconditionFailed, "DELETE collection with entity tag")
	mustCode(req(http.MethodDelete, "/dav/home/v/dir", "", "If-Match", "*"), http.StatusNoContent, "DELETE collection with If-Match *")

	// LOCK evaluates the Request-URI, including unmapped ones it would create.
	mustCode(req("LOCK", "/dav/home/new.txt", lockBody, "If-Match", "*"), http.StatusPreconditionFailed, "LOCK unmapped with If-Match *")
	mustCode(req("LOCK", "/dav/home/c3.txt", lockBody, "If-None-Match", "*"), http.StatusPreconditionFailed, "LOCK existing with If-None-Match *")
}

func TestAllowAndSupportedLockReflectPermissions(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	const (
		fullFile     = "OPTIONS, LOCK, GET, HEAD, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND, PUT"
		fullDir      = "OPTIONS, LOCK, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND"
		pinnedDir    = "OPTIONS, LOCK, PROPPATCH, COPY, UNLOCK, PROPFIND"
		readOnlyDir  = "OPTIONS, COPY, PROPFIND"
		readOnlyFile = "OPTIONS, GET, HEAD, COPY, PROPFIND"
	)
	headers := func(extra ...string) map[string]string {
		m := map[string]string{"X-Test-Share": "team"}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	setup := func(method, target, body string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		if rec := doReq(h, method, target, rd, headers()); rec.Code != http.StatusCreated {
			t.Fatalf("%s %s = %d", method, target, rec.Code)
		}
	}
	setup("MKCOL", "/dav/home/v", "")
	setup("MKCOL", "/dav/home/v/sub", "")
	setup(http.MethodPut, "/dav/home/v/f.txt", "x")
	setup(http.MethodPut, "/dav/shared/team/s.txt", "x")

	for _, tc := range []struct {
		desc, target string
		extra        []string
		want         string
	}{
		{"virtual root", "/dav/", nil, readOnlyDir},
		{"virtual /shared", "/dav/shared/", nil, readOnlyDir},
		{"mount root", "/dav/home/", nil, pinnedDir},
		{"share mount root", "/dav/shared/team/", nil, pinnedDir},
		{"vault root", "/dav/home/v", nil, pinnedDir},
		{"ordinary collection", "/dav/home/v/sub", nil, fullDir},
		{"ordinary file", "/dav/home/v/f.txt", nil, fullFile},
		{"missing resource", "/dav/home/v/new.txt", nil, "OPTIONS, LOCK, PUT, MKCOL"},
		{"read-only share file", "/dav/shared/team/s.txt", []string{"X-Test-ReadOnly", "1"}, readOnlyFile},
		{"read-only share missing", "/dav/shared/team/new.txt", []string{"X-Test-ReadOnly", "1"}, "OPTIONS"},
		{"path_prefix ancestor", "/dav/home/", []string{"X-Test-Prefix", "/home/v/sub"}, readOnlyDir},
		{"path_prefix root", "/dav/home/v/sub", []string{"X-Test-Prefix", "/home/v/sub"}, pinnedDir},
		{"outside path_prefix", "/dav/home/v/f.txt", []string{"X-Test-Prefix", "/home/v/sub"}, "OPTIONS"},
	} {
		rec := doReq(h, http.MethodOptions, tc.target, nil, headers(tc.extra...))
		if got := rec.Header().Get("Allow"); got != tc.want {
			t.Errorf("%s: Allow = %q, want %q", tc.desc, got, tc.want)
		}
	}

	const supportedlockBody = `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:supportedlock/></D:prop></D:propfind>`
	for _, tc := range []struct {
		desc, target string
		extra        []string
		wantLocks    bool
	}{
		{"writable file", "/dav/home/v/f.txt", nil, true},
		{"virtual root", "/dav/", nil, false},
		{"read-only share file", "/dav/shared/team/s.txt", []string{"X-Test-ReadOnly", "1"}, false},
	} {
		for _, body := range []string{supportedlockBody, `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`} {
			rec := doReq(h, "PROPFIND", tc.target, strings.NewReader(body), headers(append(tc.extra, "Depth", "0")...))
			if rec.Code != http.StatusMultiStatus {
				t.Fatalf("%s: PROPFIND = %d", tc.desc, rec.Code)
			}
			if got := strings.Contains(rec.Body.String(), "<D:lockentry"); got != tc.wantLocks {
				t.Errorf("%s: supportedlock lists lock entries = %v, want %v: %s", tc.desc, got, tc.wantLocks, rec.Body.String())
			}
		}
	}
}

func TestStagingDirUnreachableInAnyCase(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	if code := doReq(h, "MKCOL", "/dav/home/v", nil, nil).Code; code != http.StatusCreated {
		t.Fatalf("MKCOL vault = %d", code)
	}
	if code := doReq(h, http.MethodPut, "/dav/home/v/f.txt", strings.NewReader("x"), nil).Code; code != http.StatusCreated {
		t.Fatalf("PUT = %d", code)
	}
	for _, name := range []string{".davd-tmp", ".DAVD-TMP", ".Davd-Tmp"} {
		for _, tc := range []struct {
			method, target string
			headers        map[string]string
		}{
			{http.MethodPut, "/dav/home/" + name + "/x", nil},
			{"PROPFIND", "/dav/home/" + name, map[string]string{"Depth": "0"}},
			{"MKCOL", "/dav/home/v/" + name, nil},
			{"COPY", "/dav/home/v/f.txt", map[string]string{"Destination": "https://dav.example.com/dav/home/v/" + name}},
		} {
			if code := doReq(h, tc.method, tc.target, strings.NewReader(""), tc.headers).Code; code != http.StatusForbidden {
				t.Errorf("%s %s (Destination %q) = %d, want 403", tc.method, tc.target, tc.headers["Destination"], code)
			}
		}
	}
	listing := doReq(h, "PROPFIND", "/dav/home/", nil, map[string]string{"Depth": "1"}).Body.String()
	if strings.Contains(strings.ToLower(listing), ".davd-tmp") {
		t.Errorf("staging directory listed: %s", listing)
	}
}

func TestTaggedIfURLsAreCanonicalized(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)

	const nfc = "/dav/shared/team/caf%C3%A9.txt"  // "café" precomposed
	const nfd = "/dav/shared/team/cafe%CC%81.txt" // "café" decomposed, as macOS sends it
	lockBody := `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`
	rec := doReq(h, "LOCK", nfc, strings.NewReader(lockBody), map[string]string{"X-Test-Share": "team"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("LOCK = %d", rec.Code)
	}
	token := rec.Header().Get("Lock-Token")
	put := func(tag string) int {
		return doReq(h, http.MethodPut, nfd, strings.NewReader("x"), map[string]string{
			"X-Test-Share": "team",
			"If":           "<https://dav.example.com" + tag + "> (" + token + ")",
		}).Code
	}

	if code := put(nfd); code != http.StatusNoContent {
		t.Errorf("PUT with NFD-tagged If = %d, want 204", code)
	}
	for _, tag := range []string{
		"/dav/shared/team/x/../caf%C3%A9.txt",
		"/dav/shared/team/.DAVD-TMP/caf%C3%A9.txt",
		"/other/shared/team/caf%C3%A9.txt",
	} {
		if code := put(tag); code != http.StatusPreconditionFailed {
			t.Errorf("PUT with tag %q = %d, want 412", tag, code)
		}
	}
}

func TestQuotaPropertiesRFC4331(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	store := storage.NewLocalStore(dataDir)
	if _, err := store.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	qm := storage.NewQuotaManager(dataDir, nil, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		return 1 << 40, 1 << 41, nil
	}))
	pubURL, _ := url.Parse("https://dav.example.com")
	h := dav.NewHandler(pubURL, dav.NewLockManager(), func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := store.OpenUser("alice")
		if err != nil {
			return nil, err
		}
		qm.SetLimit("user:alice", 1000)
		return &dav.RequestMounts{
			PrincipalID:  "alice",
			Mounts:       []dav.Mount{{Prefix: "/home", RootKey: "user:alice", FS: storage.NewQuotaFS(homeFS, qm, "user:alice")}},
			QuotaManager: qm,
			Close:        homeFS.Close,
		}, nil
	}, slog.New(slog.DiscardHandler))

	if code := doReq(h, "MKCOL", "/dav/home/v", nil, nil).Code; code != http.StatusCreated {
		t.Fatalf("MKCOL = %d", code)
	}
	if code := doReq(h, http.MethodPut, "/dav/home/v/f.txt", strings.NewReader(strings.Repeat("x", 100)), nil).Code; code != http.StatusCreated {
		t.Fatalf("PUT = %d", code)
	}
	propfind := func(target, body string) string {
		t.Helper()
		rec := doReq(h, "PROPFIND", target, strings.NewReader(body), map[string]string{"Depth": "0"})
		if rec.Code != http.StatusMultiStatus {
			t.Fatalf("PROPFIND %s = %d", target, rec.Code)
		}
		return rec.Body.String()
	}
	const quotaProps = `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:quota-available-bytes/><D:quota-used-bytes/></D:prop></D:propfind>`
	const want = "<D:quota-available-bytes>900</D:quota-available-bytes><D:quota-used-bytes>100</D:quota-used-bytes>"

	for _, target := range []string{"/dav/home/v", "/dav/home/v/f.txt"} {
		if body := propfind(target, quotaProps); !strings.Contains(body, want) {
			t.Errorf("%s quota properties missing %q: %s", target, want, body)
		}
	}

	// Virtual collections have no account: 404, through both PROPFIND code paths.
	for _, body := range []string{quotaProps, `<?xml version="1.0"?><D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><D:quota-used-bytes/><Z:dead/></D:prop></D:propfind>`} {
		got := propfind("/dav/", body)
		if !strings.Contains(got, "404 Not Found") || strings.Contains(got, "200 OK") {
			t.Errorf("virtual root quota should be 404: %s", got)
		}
	}

	// RFC 4331: not part of allprop, but honored via include.
	if body := propfind("/dav/home/v", `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`); strings.Contains(body, "quota-") {
		t.Errorf("allprop returned quota properties: %s", body)
	}
	if body := propfind("/dav/home/v", `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:quota-used-bytes/></D:include></D:propfind>`); !strings.Contains(body, "<D:quota-used-bytes>100</D:quota-used-bytes>") {
		t.Errorf("allprop include missing quota-used-bytes: %s", body)
	}
}

func TestDeadPropertyValuesRoundTripWithNamespaces(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)
	doReq(h, http.MethodPut, "/dav/home/doc.txt", strings.NewReader("x"), nil)

	// Values rely on namespace bindings declared on ancestor elements, and p2
	// nests an element with its own name.
	for _, body := range []string{
		`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z" xmlns:Y="urn:y"><D:set><D:prop><Z:p1><Y:child Y:attr="1">v</Y:child></Z:p1></D:prop></D:set></D:propertyupdate>`,
		`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:p2><Z:p2>inner</Z:p2>tail</Z:p2></D:prop></D:set></D:propertyupdate>`,
		`<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns="urn:dflt"><D:set><D:prop><p3><kid>k</kid></p3></D:prop></D:set></D:propertyupdate>`,
	} {
		if rec := doReq(h, "PROPPATCH", "/dav/home/doc.txt", strings.NewReader(body), nil); rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "200 OK") {
			t.Fatalf("PROPPATCH = %d: %s", rec.Code, rec.Body.String())
		}
	}

	rec := doReq(h, "PROPFIND", "/dav/home/doc.txt", strings.NewReader(`<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><p1 xmlns="urn:z"/><p2 xmlns="urn:z"/><p3 xmlns="urn:dflt"/></D:prop></D:propfind>`), map[string]string{"Depth": "0"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("PROPFIND = %d", rec.Code)
	}

	// Decode with the standard library, which resolves every prefix to its
	// namespace, and flatten the property values into a comparable trace.
	var trace []string
	dec := xml.NewDecoder(strings.NewReader(rec.Body.String()))
	inProp := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("PROPFIND response is not namespace-well-formed: %v\n%s", err, rec.Body.String())
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			if tok.Name.Space == "DAV:" {
				inProp = tok.Name.Local == "prop"
				continue
			}
			el := "<" + tok.Name.Space + " " + tok.Name.Local
			for _, a := range tok.Attr {
				if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
					el += " " + a.Name.Space + " " + a.Name.Local + "=" + a.Value
				}
			}
			trace = append(trace, el+">")
		case xml.EndElement:
			if tok.Name.Space != "DAV:" {
				trace = append(trace, "</"+tok.Name.Local+">")
			}
		case xml.CharData:
			if inProp && strings.TrimSpace(string(tok)) != "" {
				trace = append(trace, string(tok))
			}
		}
	}
	got := strings.Join(trace, "")
	want := "<urn:z p1><urn:y child urn:y attr=1>v</child></p1>" +
		"<urn:z p2><urn:z p2>inner</p2>tail</p2>" +
		"<urn:dflt p3><urn:dflt kid>k</kid></p3>"
	if got != want {
		t.Errorf("round-tripped dead properties\n got  %s\n want %s\nbody: %s", got, want, rec.Body.String())
	}
}

type sendfileSpyRecorder struct {
	*httptest.ResponseRecorder
	sawOSFileInReadFrom bool
}

func (s *sendfileSpyRecorder) ReadFrom(src io.Reader) (int64, error) {
	// net/http's TCPConn.ReadFrom enables kernel sendfile iff src is *os.File
	// or a single *io.LimitedReader wrapping *os.File.
	r := src
	if lr, ok := r.(*io.LimitedReader); ok {
		r = lr.R
	}
	if _, ok := r.(*os.File); ok {
		s.sawOSFileInReadFrom = true
	}
	return io.Copy(s.ResponseRecorder, src)
}

// Early performance spike verification: confirms GET delivers bare *os.File through
// the full server middleware chain (RequestID -> TrustedProxy -> AccessLog -> Recoverer
// -> RequireHTTPS -> dav.Handler -> webdav.Handler -> CompositeFS) so net/http uses sendfile.
func TestGetPreservesSendfileThroughFullServerMiddleware(t *testing.T) {
	t.Parallel()
	davHandler, _, _ := setupDAVEnv(t)

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	cfg := &config.Config{
		PublicURL:     pubURL,
		Listen:        "127.0.0.1:0",
		ListenNetwork: "tcp",
		ListenAddress: "127.0.0.1:0",
		DataDir:       t.TempDir(),
		TrustedProxies: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
		},
		OIDC: config.OIDCConfig{
			Issuer:       issURL,
			ClientID:     "davd",
			ClientSecret: "secret",
		},
	}

	srv := server.New(cfg, slog.New(slog.DiscardHandler),
		server.WithDAVHandler(davHandler),
	)

	// Upload a file through the full server stack.
	payload := bytes.Repeat([]byte("S"), 64*1024)
	putReq := httptest.NewRequest(http.MethodPut, "/dav/home/blob.bin", bytes.NewReader(payload))
	putReq.RemoteAddr = "127.0.0.1:12345"
	putReq.Header.Set("X-Forwarded-Proto", "https")
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT status = %d, want 201", putRec.Code)
	}

	// Download via GET with sendfileSpyRecorder as the underlying ResponseWriter.
	getReq := httptest.NewRequest(http.MethodGet, "/dav/home/blob.bin", nil)
	getReq.RemoteAddr = "127.0.0.1:12345"
	getReq.Header.Set("X-Forwarded-Proto", "https")
	spy := &sendfileSpyRecorder{ResponseRecorder: httptest.NewRecorder()}
	srv.Handler().ServeHTTP(spy, getReq)

	if spy.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", spy.Code)
	}
	if !bytes.Equal(spy.Body.Bytes(), payload) {
		t.Fatalf("GET payload mismatch: got %d bytes, want %d", spy.Body.Len(), len(payload))
	}
	if !spy.sawOSFileInReadFrom {
		t.Fatalf("GET did not preserve bare *os.File in io.ReaderFrom through middleware chain (sendfile would be disabled!)")
	}
}

// Early performance spike benchmark: 10,000-entry PROPFIND Depth: 1.
// §6 target: < 100 ms p99, < 2 MiB heap allocation per request.
func BenchmarkPropfind10kDepth1(b *testing.B) {
	dataDir := b.TempDir()
	store := storage.NewLocalStore(dataDir)
	if _, err := store.Init(); err != nil {
		b.Fatalf("Init: %v", err)
	}

	// Populate 10,000 files directly in alice's home root.
	homeDir := filepath.Join(dataDir, "users", "alice", "bigdir")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		b.Fatalf("MkdirAll: %v", err)
	}
	for i := range 10_000 {
		p := filepath.Join(homeDir, fmt.Sprintf("file-%05d.txt", i))
		if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
			b.Fatalf("WriteFile: %v", err)
		}
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	locks := dav.NewLockManager()
	resolver := func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := store.OpenUser("alice")
		if err != nil {
			return nil, err
		}
		return &dav.RequestMounts{
			PrincipalID: "alice",
			Mounts:      []dav.Mount{{Prefix: "/home", RootKey: "user:alice", FS: homeFS}},
			Close:       homeFS.Close,
		}, nil
	}
	h := dav.NewHandler(pubURL, locks, resolver, slog.New(slog.DiscardHandler))

	livePropBody := `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
  <D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/><D:getcontenttype/>
</D:prop></D:propfind>`

	// Discard ResponseWriter so we measure streaming PROPFIND heap without httptest.ResponseRecorder buffering the whole response.
	for _, tc := range []struct {
		name string
		gzip bool
	}{
		{"LiveProps_Plain", false},
		{"LiveProps_Gzip", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest("PROPFIND", "/dav/home/bigdir/", strings.NewReader(livePropBody))
				req.Header.Set("Depth", "1")
				if tc.gzip {
					req.Header.Set("Accept-Encoding", "gzip")
				}
				dw := &discardResponseWriter{hdr: make(http.Header)}
				h.ServeHTTP(dw, req)
				if dw.code != 207 {
					b.Fatalf("PROPFIND status = %d, want 207", dw.code)
				}
			}
		})
	}
}

type discardResponseWriter struct {
	hdr  http.Header
	code int
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) WriteHeader(code int)        { d.code = code }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }

// Keep context import used cleanly for future extensions.
var _ = context.Background

func TestVaultRootsCannotBeDeletedOrReplacedOverWebDAV(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)
	dst := func(p string) map[string]string {
		return map[string]string{"Destination": "https://dav.example.com" + p}
	}

	for _, p := range []string{"/dav/home/Notes", "/dav/home/Other", "/dav/home/.hidden", "/dav/home/Notes/sub"} {
		if rec := doReq(h, "MKCOL", p, nil, nil); rec.Code != http.StatusCreated {
			t.Fatalf("MKCOL %s = %d, want 201", p, rec.Code)
		}
	}
	doReq(h, http.MethodPut, "/dav/home/file.txt", strings.NewReader("x"), nil)
	doReq(h, http.MethodPut, "/dav/home/Notes/a.txt", strings.NewReader("a"), nil)

	forbidden := []struct {
		name    string
		method  string
		target  string
		headers map[string]string
	}{
		{"DELETE vault root", http.MethodDelete, "/dav/home/Notes", nil},
		{"DELETE vault root with trailing slash", http.MethodDelete, "/dav/home/Notes/", nil},
		{"MOVE vault root", "MOVE", "/dav/home/Notes", dst("/dav/home/Renamed")},
		{"MOVE onto existing vault root", "MOVE", "/dav/home/file.txt", dst("/dav/home/Other")},
		{"COPY onto existing vault root", "COPY", "/dav/home/Notes", dst("/dav/home/Other")},
		{"MOVE vault root across mounts", "MOVE", "/dav/home/Notes", map[string]string{
			"Destination":  "https://dav.example.com/dav/shared/team/Notes",
			"X-Test-Share": "team",
		}},
	}
	for _, tc := range forbidden {
		if rec := doReq(h, tc.method, tc.target, nil, tc.headers); rec.Code != http.StatusForbidden {
			t.Errorf("%s = %d, want 403", tc.name, rec.Code)
		}
	}
	if got := doReq(h, http.MethodGet, "/dav/home/Notes/a.txt", nil, nil).Body.String(); got != "a" {
		t.Fatalf("vault content changed after rejected operations: %q", got)
	}
	if rec := doReq(h, "PROPFIND", "/dav/shared/team/Notes", nil, map[string]string{"Depth": "0", "X-Test-Share": "team"}); rec.Code != http.StatusNotFound {
		t.Errorf("rejected cross-mount MOVE left a partial copy (PROPFIND = %d)", rec.Code)
	}

	allowed := []struct {
		name   string
		method string
		target string
		header map[string]string
		want   int
	}{
		{"DELETE inside a vault", http.MethodDelete, "/dav/home/Notes/sub", nil, http.StatusNoContent},
		{"DELETE hidden top-level dir", http.MethodDelete, "/dav/home/.hidden", nil, http.StatusNoContent},
		{"DELETE top-level file", http.MethodDelete, "/dav/home/file.txt", nil, http.StatusNoContent},
		{"COPY vault to new vault name", "COPY", "/dav/home/Notes", dst("/dav/home/Copy"), http.StatusCreated},
		{"MOVE file into vault", "MOVE", "/dav/home/Copy/a.txt", dst("/dav/home/Notes/b.txt"), http.StatusCreated},
	}
	for _, tc := range allowed {
		if rec := doReq(h, tc.method, tc.target, nil, tc.header); rec.Code != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}

func TestOverwriteDeadPropsSemanticsAndLongNames(t *testing.T) {
	t.Parallel()
	h, _, _ := setupDAVEnv(t)
	patch := func(target, inner string) {
		t.Helper()
		body := `<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns/"><D:set><D:prop>` + inner + `</D:prop></D:set></D:propertyupdate>`
		if rec := doReq(h, "PROPPATCH", target, strings.NewReader(body), nil); rec.Code != http.StatusMultiStatus {
			t.Fatalf("PROPPATCH %s = %d: %s", target, rec.Code, rec.Body.String())
		}
	}
	allprops := func(target string) string {
		t.Helper()
		rec := doReq(h, "PROPFIND", target, strings.NewReader(`<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`), map[string]string{"Depth": "0"})
		if rec.Code != http.StatusMultiStatus {
			t.Fatalf("PROPFIND %s = %d", target, rec.Code)
		}
		return rec.Body.String()
	}

	doReq(h, http.MethodPut, "/dav/home/src.txt", strings.NewReader("src"), nil)
	patch("/dav/home/src.txt", `<Z:color>red</Z:color>`)
	doReq(h, http.MethodPut, "/dav/home/dst.txt", strings.NewReader("dst"), nil)
	patch("/dav/home/dst.txt", `<Z:color>blue</Z:color><Z:shape>square</Z:shape>`)

	// COPY over an existing file replaces content and dead properties together.
	rec := doReq(h, "COPY", "/dav/home/src.txt", nil, map[string]string{"Destination": "https://dav.example.com/dav/home/dst.txt"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("COPY = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	if body := allprops("/dav/home/dst.txt"); !strings.Contains(body, ">red<") || strings.Contains(body, "blue") || strings.Contains(body, "square") {
		t.Errorf("COPY destination props should equal the source's: %s", body)
	}

	// PUT over an existing file keeps its dead properties (RFC 4918 §9.7.1).
	if rec := doReq(h, http.MethodPut, "/dav/home/dst.txt", strings.NewReader("new"), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("overwrite PUT = %d", rec.Code)
	}
	if body := allprops("/dav/home/dst.txt"); !strings.Contains(body, ">red<") {
		t.Errorf("PUT overwrite dropped dead properties: %s", body)
	}

	if rec := doReq(h, http.MethodPut, "/dav/home/"+strings.Repeat("n", 300), strings.NewReader("x"), nil); rec.Code != http.StatusBadRequest {
		t.Errorf("PUT with a name longer than NAME_MAX = %d, want 400", rec.Code)
	}
}
