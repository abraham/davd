//go:build linux

package dav_test

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

// These tests re-run this test binary under `strace -f -c` to assert the §6 syscall
// design: PROPFIND Depth: 1 never re-opens entries, and GET is served with sendfile.
// They skip when strace is unavailable unless DAVD_REQUIRE_STRACE=1 (set in CI).
const (
	syscallHelperEnv     = "DAVD_SYSCALL_HELPER"
	syscallDataDirEnv    = "DAVD_SYSCALL_DATA_DIR"
	syscallTargetEnv     = "DAVD_SYSCALL_TARGET"
	syscallHelperOKToken = "DAVD_SYSCALL_HELPER_OK"
	syscallUserID        = "alice"
)

func requireStrace(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("strace")
	if err != nil {
		if os.Getenv("DAVD_REQUIRE_STRACE") == "1" {
			t.Fatalf("strace is required (DAVD_REQUIRE_STRACE=1) but not found: %v", err)
		}
		t.Skip("strace not installed")
	}
	return path
}

// straceCounts runs helper in a child process under strace and returns calls per syscall.
func straceCounts(t *testing.T, strace, helper string, env ...string) map[string]int {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "strace.txt")
	cmd := exec.CommandContext(t.Context(), strace, "-f", "-qq", "-c", "-o", outPath,
		os.Args[0], "-test.run=^"+helper+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), append([]string{syscallHelperEnv + "=1"}, env...)...)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), syscallHelperOKToken) {
		t.Fatalf("helper %s under strace failed: %v\n%s", helper, err, out)
	}

	f, err := os.Open(outPath)
	if err != nil {
		t.Fatalf("open strace output: %v", err)
	}
	defer f.Close()

	// Rows look like: "% time  seconds  usecs/call  calls  [errors]  syscall".
	counts := make(map[string]int)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		calls, err := strconv.Atoi(fields[3])
		if err != nil {
			continue
		}
		if name := fields[len(fields)-1]; name != "total" {
			counts[name] += calls
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read strace output: %v", err)
	}
	return counts
}

func sumSyscalls(counts map[string]int, match func(string) bool) int {
	n := 0
	for name, c := range counts {
		if match(name) {
			n += c
		}
	}
	return n
}

func newSyscallTestHandler(t *testing.T, localStore *storage.LocalStore) http.Handler {
	t.Helper()
	pubURL, _ := url.Parse("https://dav.example.com")
	return dav.NewHandler(pubURL, dav.NewLockManager(), func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := localStore.OpenUser(syscallUserID)
		if err != nil {
			return nil, err
		}
		return &dav.RequestMounts{
			PrincipalID: syscallUserID,
			Mounts:      []dav.Mount{{Prefix: "/home", RootKey: "user:" + syscallUserID, FS: homeFS}},
			Close:       homeFS.Close,
		}, nil
	}, slog.New(slog.DiscardHandler))
}

// TestPropfindDepth1SyscallsPerEntry compares a large and a tiny directory listing so the
// constant process and request overhead cancels out, leaving only per-entry syscalls.
func TestPropfindDepth1SyscallsPerEntry(t *testing.T) {
	t.Parallel()
	strace := requireStrace(t)

	const entries = 4000
	dataDir := t.TempDir()
	if _, err := storage.NewLocalStore(dataDir).Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	home := filepath.Join(dataDir, storage.UsersDirName, syscallUserID)
	for dir, n := range map[string]int{"small": 1, "big": entries + 1} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		for i := range n {
			if err := os.WriteFile(filepath.Join(home, dir, fmt.Sprintf("f-%05d.txt", i)), []byte("x"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}
	}

	run := func(dir string) map[string]int {
		return straceCounts(t, strace, "TestSyscallHelperPropfind",
			syscallDataDirEnv+"="+dataDir, syscallTargetEnv+"=/dav/home/"+dir+"/")
	}
	small, big := run("small"), run("big")
	delta := func(match func(string) bool) int {
		return sumSyscalls(big, match) - sumSyscalls(small, match)
	}

	opens := delta(func(n string) bool { return strings.Contains(n, "open") })
	xattrs := delta(func(n string) bool { return strings.Contains(n, "xattr") })
	fileOps := delta(func(n string) bool {
		return strings.Contains(n, "open") || strings.Contains(n, "getdents") ||
			strings.Contains(n, "stat") || strings.Contains(n, "xattr") ||
			n == "read" || n == "pread64" || n == "close"
	})
	t.Logf("extra syscalls for %d more entries: file ops=%d (%.2f/entry), opens=%d, xattrs=%d",
		entries, fileOps, float64(fileOps)/entries, opens, xattrs)

	// Expected: one stat per entry plus one getdents per batch; no per-entry opens or xattr reads.
	if opens > 8 {
		t.Errorf("PROPFIND opened %d more files for %d more entries; entries must not be re-opened", opens, entries)
	}
	if xattrs > 8 {
		t.Errorf("PROPFIND made %d more xattr calls for %d more entries; dead props must only be read when requested", xattrs, entries)
	}
	if perEntry := float64(fileOps) / entries; perEntry > 1.25 {
		t.Errorf("PROPFIND used %.2f file syscalls per entry, want <= 1.25", perEntry)
	}
}

func TestSyscallHelperPropfind(t *testing.T) {
	if os.Getenv(syscallHelperEnv) == "" {
		t.Skip("helper process for TestPropfindDepth1SyscallsPerEntry")
	}
	h := newSyscallTestHandler(t, storage.NewLocalStore(os.Getenv(syscallDataDirEnv)))
	req := httptest.NewRequest("PROPFIND", os.Getenv(syscallTargetEnv), strings.NewReader(`<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
  <D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/><D:getcontenttype/>
</D:prop></D:propfind>`))
	req.Header.Set("Depth", "1")
	req.Header.Set("Accept-Encoding", "gzip")
	dw := &discardResponseWriter{hdr: make(http.Header)}
	h.ServeHTTP(dw, req)
	if dw.code != http.StatusMultiStatus {
		t.Fatalf("PROPFIND status = %d, want 207", dw.code)
	}
	fmt.Println(syscallHelperOKToken)
}

// TestGetUsesSendfile serves a file over real TCP through the server middleware chain
// (access log, metrics, body limits) and checks the body was not copied through userspace.
func TestGetUsesSendfile(t *testing.T) {
	t.Parallel()
	strace := requireStrace(t)

	const size = 16 << 20
	dataDir := t.TempDir()
	if _, err := storage.NewLocalStore(dataDir).Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	home := filepath.Join(dataDir, storage.UsersDirName, syscallUserID)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	f, err := os.Create(filepath.Join(home, "blob.bin"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := io.Copy(f, &zeroReader{rem: size}); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close blob: %v", err)
	}

	counts := straceCounts(t, strace, "TestSyscallHelperGet",
		syscallDataDirEnv+"="+dataDir, syscallTargetEnv+"=/dav/home/blob.bin")
	sendfiles := counts["sendfile"] + counts["sendfile64"]
	writes := sumSyscalls(counts, func(n string) bool { return strings.HasPrefix(n, "write") })
	t.Logf("GET %d MiB: sendfile=%d write*=%d", size>>20, sendfiles, writes)

	if sendfiles == 0 {
		t.Errorf("GET made no sendfile calls; a ResponseWriter wrapper or file wrapper is hiding *os.File")
	}
	// A userspace copy would need ~size/32KiB = 512 writes.
	if writes > 64 {
		t.Errorf("GET made %d write calls for a %d MiB body; want the body sent via sendfile", writes, size>>20)
	}
}

func TestSyscallHelperGet(t *testing.T) {
	if os.Getenv(syscallHelperEnv) == "" {
		t.Skip("helper process for TestGetUsesSendfile")
	}
	dataDir := os.Getenv(syscallDataDirEnv)
	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/")
	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}, slog.New(slog.DiscardHandler),
		server.WithDAVHandler(newSyscallTestHandler(t, storage.NewLocalStore(dataDir))),
		server.WithMetrics(server.NewMetrics(server.MetricsProviders{})),
	)
	go func() { _ = srv.Run(t.Context()) }()

	deadline := time.Now().Add(3 * time.Second)
	for srv.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Addr() == nil {
		t.Fatal("server did not bind")
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+srv.Addr().String()+os.Getenv(syscallTargetEnv), nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || n != 16<<20 {
		t.Fatalf("GET = (%d, %d bytes, %v), want 200 with 16 MiB", resp.StatusCode, n, err)
	}
	fmt.Println(syscallHelperOKToken)
}
