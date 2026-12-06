package dav_test

import (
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
	logger := slog.New(slog.DiscardHandler)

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

	ctx := t.Context()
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
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/dav/home/blob-%d.bin", baseURL, i), &zeroReader{rem: fileSize})
			req.ContentLength = fileSize
			req.Header.Set("X-Forwarded-Proto", "https")
			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("PUT %d: %w", i, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				errCh <- fmt.Errorf("PUT %d status = %d, want 201", i, resp.StatusCode)
			}
		})
	}
	wg.Wait()

	runtime.GC()
	runtime.ReadMemStats(&peak)
	putHeapDelta := int64(peak.HeapAlloc) - int64(before.HeapAlloc)

	// Concurrent 16 MiB streaming GETs.
	for i := range concurrency {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/dav/home/blob-%d.bin", baseURL, i), nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("GET %d: %w", i, err)
				return
			}
			n, copyErr := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if copyErr != nil || resp.StatusCode != http.StatusOK || n != fileSize {
				errCh <- fmt.Errorf("GET %d = (%d, %d bytes, %w)", i, resp.StatusCode, n, copyErr)
			}
		})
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

	if raceEnabled {
		t.Log("heap threshold not asserted under -race (TESTING.md §4.2)")
		return
	}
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
	}, slog.New(slog.DiscardHandler))

	const size = 32 << 20
	b.SetBytes(size)
	b.ReportAllocs()

	for b.Loop() {
		req := httptest.NewRequest(http.MethodPut, "/dav/home/stream.bin", &zeroReader{rem: size})
		req.ContentLength = size
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusNoContent {
			b.Fatalf("PUT status = %d", rec.Code)
		}
	}
}

// TestPropfind10kP99Latency verifies 10,000-entry PROPFIND Depth: 1 meets the
// TESTING.md §4.2 targets: < 100 ms p99 latency and bounded heap per request.
// Thresholds are asserted only without -race (the race detector distorts both
// timing and allocation); under -race the measurements are logged.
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
	}, slog.New(slog.DiscardHandler))

	livePropBody := `<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:"><D:prop>
  <D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/><D:getcontenttype/>
</D:prop></D:propfind>`
	propfind := func(w http.ResponseWriter, gzip bool) {
		t.Helper()
		req := httptest.NewRequest("PROPFIND", "/dav/home/tenk/", strings.NewReader(livePropBody))
		req.Header.Set("Depth", "1")
		if gzip {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		h.ServeHTTP(w, req)
	}

	const warmup = 3
	runs := 100 // nearest-rank p99 needs >= 100 samples
	if raceEnabled {
		runs = 10
	}
	durations := make([]time.Duration, 0, runs)
	for i := range warmup + runs {
		dw := &discardResponseWriter{hdr: make(http.Header)}
		start := time.Now()
		propfind(dw, true)
		elapsed := time.Since(start)
		if dw.code != http.StatusMultiStatus {
			t.Fatalf("PROPFIND status = %d, want 207", dw.code)
		}
		if i >= warmup {
			durations = append(durations, elapsed)
		}
	}
	slices.Sort(durations)
	median, maxDur := durations[len(durations)/2], durations[len(durations)-1]

	// Peak live heap while the multistatus body is streaming: a buffered
	// implementation would retain every entry until the response completes.
	sw := &heapSamplingWriter{hdr: make(http.Header)}
	runtime.GC()
	runtime.GC() // second cycle drains sync.Pool victim caches for a stable baseline
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	propfind(sw, false)
	if sw.code != http.StatusMultiStatus {
		t.Fatalf("PROPFIND status = %d, want 207", sw.code)
	}
	if sw.samples == 0 {
		t.Fatal("heapSamplingWriter took no samples; PROPFIND did not stream")
	}
	peakLive := int64(sw.peakHeap) - int64(before.HeapAlloc)

	if raceEnabled {
		t.Logf("10k PROPFIND Depth:1 (gzip, -race, %d runs): median=%v max=%v peakLiveHeapDelta=%.2fMiB (thresholds not asserted under -race)",
			runs, median, maxDur, float64(peakLive)/(1<<20))
		return
	}
	p99 := durations[(len(durations)*99+99)/100-1]
	t.Logf("10k PROPFIND Depth:1 (gzip, %d runs): median=%v p99=%v max=%v peakLiveHeapDelta=%.2fMiB (%d samples)",
		runs, median, p99, maxDur, float64(peakLive)/(1<<20), sw.samples)

	// Assert with headroom over the < 100 ms / < 2 MiB targets for shared CI runners (§4.2).
	if p99 > 250*time.Millisecond {
		t.Errorf("p99 = %v, want < 250ms (target < 100ms)", p99)
	}
	if peakLive > 4<<20 {
		t.Errorf("peak live heap delta = %.2f MiB, want < 4 MiB (target < 2 MiB)", float64(peakLive)/(1<<20))
	}
}

// heapSamplingWriter records the peak post-GC live heap observed while a
// response body is being written. GC runs on every write, so it is only
// suitable for untimed measurements.
type heapSamplingWriter struct {
	discardResponseWriter
	samples  int
	peakHeap uint64
}

func (w *heapSamplingWriter) Write(p []byte) (int, error) {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	w.peakHeap = max(w.peakHeap, ms.HeapAlloc)
	w.samples++
	return len(p), nil
}
