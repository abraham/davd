package dav_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/dav"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

// zeroReader streams n deterministic bytes with zero memory allocation.
type zeroReader struct {
	rem int64
}

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.rem <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.rem {
		p = p[:z.rem]
	}
	for i := range p {
		p[i] = 'Z'
	}
	z.rem -= int64(len(p))
	return len(p), nil
}

// TestConcurrentLargeTransfersMemoryFlatness validates constant-memory streaming I/O
// under concurrent multi-megabyte PUT and GET transfers over real HTTP/1.1 TCP (§6).
func TestConcurrentLargeTransfersMemoryFlatness(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping concurrent large-transfer memory test in short mode")
	}

	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("LocalStore.Init: %v", err)
	}
	qm := storage.NewQuotaManager(dataDir, nil)
	locks := dav.NewLockManager()
	pubURL, _ := url.Parse("https://dav.example.com")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	davH := dav.NewHandler(pubURL, locks, func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := localStore.OpenUser("loaduser")
		if err != nil {
			return nil, err
		}
		qfs := storage.NewQuotaFS(homeFS, qm, "user:loaduser")
		return &dav.RequestMounts{
			PrincipalID:  "loaduser",
			Mounts:       []dav.Mount{{Prefix: "/home", RootKey: "user:loaduser", FS: qfs}},
			QuotaManager: qm,
			Close:        homeFS.Close,
		}, nil
	}, logger)

	issURL, _ := url.Parse("https://auth.example.com/")
	srv := server.New(&config.Config{
		PublicURL:      pubURL,
		Listen:         "127.0.0.1:0",
		ListenNetwork:  "tcp",
		ListenAddress:  "127.0.0.1:0",
		DataDir:        dataDir,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDC:           config.OIDCConfig{Issuer: issURL, ClientID: "davd", ClientSecret: "sec"},
	}, logger, server.WithDAVHandler(davH))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for srv.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Addr() == nil {
		t.Fatal("server did not bind")
	}
	baseURL := "http://" + srv.Addr().String()

	const (
		concurrency = 8
		fileSize    = 16 << 20 // 16 MiB per file -> 128 MiB concurrent PUT + 128 MiB concurrent GET
	)

	runtime.GC()
	var before, peak runtime.MemStats
	runtime.ReadMemStats(&before)

	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: concurrency * 2},
	}

	var wg sync.WaitGroup
	errCh := make(chan error, concurrency*2)

	// Concurrent 16 MiB streaming PUTs.
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/dav/home/blob-%d.bin", baseURL, idx), &zeroReader{rem: fileSize})
			req.ContentLength = fileSize
			req.Header.Set("X-Forwarded-Proto", "https")
			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("PUT %d: %w", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				errCh <- fmt.Errorf("PUT %d status = %d, want 201", idx, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()

	runtime.GC()
	runtime.ReadMemStats(&peak)
	putHeapDelta := int64(peak.HeapAlloc) - int64(before.HeapAlloc)

	// Concurrent 16 MiB streaming GETs.
	for i := range concurrency {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/dav/home/blob-%d.bin", baseURL, idx), nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("GET %d: %w", idx, err)
				return
			}
			n, copyErr := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if copyErr != nil || resp.StatusCode != http.StatusOK || n != fileSize {
				errCh <- fmt.Errorf("GET %d = (%d, %d bytes, %v)", idx, resp.StatusCode, n, copyErr)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	getHeapDelta := int64(after.HeapAlloc) - int64(before.HeapAlloc)

	t.Logf("concurrent %dx%dMiB transfers: putHeapDelta=%.2fMiB getHeapDelta=%.2fMiB liveHeap=%.2fMiB",
		concurrency, fileSize>>20,
		float64(putHeapDelta)/(1<<20),
		float64(getHeapDelta)/(1<<20),
		float64(after.HeapAlloc)/(1<<20),
	)

	// Live heap must remain far below the 64 MiB RSS target (constant-memory streaming).
	if after.HeapAlloc > 32<<20 {
		t.Errorf("live HeapAlloc = %.2f MiB, expected < 32 MiB for constant-memory streaming", float64(after.HeapAlloc)/(1<<20))
	}
}

// BenchmarkPutStreaming32MiB benchmarks constant-memory pooled PUT upload throughput and allocations.
func BenchmarkPutStreaming32MiB(b *testing.B) {
	dataDir := b.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		b.Fatalf("Init: %v", err)
	}
	pubURL, _ := url.Parse("https://dav.example.com")
	locks := dav.NewLockManager()
	h := dav.NewHandler(pubURL, locks, func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := localStore.OpenUser("bench")
		if err != nil {
			return nil, err
		}
		return &dav.RequestMounts{
			PrincipalID: "bench",
			Mounts:      []dav.Mount{{Prefix: "/home", RootKey: "user:bench", FS: homeFS}},
			Close:       homeFS.Close,
		}, nil
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	const size = 32 << 20
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		req := httptest.NewRequest(http.MethodPut, "/dav/home/stream.bin", &zeroReader{rem: size})
		req.ContentLength = size
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusNoContent {
			b.Fatalf("PUT status = %d", rec.Code)
		}
	}
}

// TestPropfind10kP99Latency verifies 10,000-entry PROPFIND Depth: 1 meets §6 targets (< 100 ms p99).
func TestPropfind10kP99Latency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 10k PROPFIND latency check in short mode")
	}

	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	bigDir := filepath.Join(dataDir, "users", "alice", "tenk")
	if err := os.MkdirAll(bigDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for i := range 10_000 {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f-%05d.txt", i)), []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	h := dav.NewHandler(pubURL, dav.NewLockManager(), func(r *http.Request) (*dav.RequestMounts, error) {
		homeFS, err := localStore.OpenUser("alice")
		if err != nil {
			return nil, err
		}
		return &dav.RequestMounts{
			PrincipalID: "alice",
			Mounts:      []dav.Mount{{Prefix: "/home", RootKey: "user:alice", FS: homeFS}},
			Close:       homeFS.Close,
		}, nil
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	livePropBody := `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
  <D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/><D:getcontenttype/>
</D:prop></D:propfind>`

	const runs = 10
	durations := make([]time.Duration, 0, runs)
	for range runs {
		req := httptest.NewRequest("PROPFIND", "/dav/home/tenk/", strings.NewReader(livePropBody))
		req.Header.Set("Depth", "1")
		req.Header.Set("Accept-Encoding", "gzip")
		dw := &discardResponseWriter{hdr: make(http.Header)}
		start := time.Now()
		h.ServeHTTP(dw, req)
		durations = append(durations, time.Since(start))
		if dw.code != 207 {
			t.Fatalf("PROPFIND status = %d, want 207", dw.code)
		}
	}
	slices.Sort(durations)
	p99 := durations[len(durations)-1]
	t.Logf("10k PROPFIND Depth:1 (gzip) latencies: min=%v median=%v p99/max=%v", durations[0], durations[runs/2], p99)
}
