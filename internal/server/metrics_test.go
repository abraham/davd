package server_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

func TestMetricsIsolatedOnSeparateListenerAndBoundedCardinality(t *testing.T) {
	t.Parallel()
	qm := storage.NewQuotaManager(t.TempDir(), nil)
	// Populate 25 accounts to verify top-N strictly bounds series cardinality to <= 10.
	for i := range 25 {
		used := int64((i + 1) * 1024)
		qm.ConfigureAccount(fmt.Sprintf("user:u%02d", i), 0, &used)
	}

	metrics := server.NewMetrics(server.MetricsProviders{
		BuildInfo: &server.BuildInfoMetadata{
			Version:       "v1.2.3",
			SchemaVersion: 3,
			StorageFormat: 1,
		},
		ActiveLocks: func() int { return 7 },
		JWKSReady:   func() bool { return true },
		JWKSStats:   func() (int64, int64) { return 2, 19 },
		Revalidation: func() (int64, int64, int64, int64, int64) {
			return 12, 1, 2, 3, 4
		},
		LaggingUsers:  func() int64 { return 5 },
		QuotaSnapshot: qm.Snapshot,
	})

	logger := slog.New(slog.DiscardHandler)
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	srv := server.New(cfg, logger,
		server.WithMetrics(metrics),
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok"))
		})),
	)

	// 1. /metrics MUST NOT be exposed on the main listener!
	mainMetricsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mainMetricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mainMetricsRec.Code != http.StatusNotFound {
		t.Fatalf("GET /metrics on main listener = %d, want 404", mainMetricsRec.Code)
	}

	// 2. Drive a PUT request and an auth metric through main handler.
	putReq := httptest.NewRequest(http.MethodPut, "/dav/home/a.txt", strings.NewReader("payload-123"))
	putReq.RemoteAddr = "127.0.0.1:12345"
	putReq.Header.Set("X-Forwarded-Proto", "https")
	srv.Handler().ServeHTTP(httptest.NewRecorder(), putReq)
	metrics.RecordAuth("oidc_bearer", "success")
	metrics.RecordAuth("app_password", "failure")

	// 3. Start dedicated MetricsServer on 127.0.0.1:0 and scrape /metrics.
	ms := server.NewMetricsServer("127.0.0.1:0", metrics, logger)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- ms.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for ms.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if ms.Addr() == nil {
		t.Fatal("metrics server did not bind")
	}

	resp, err := http.Get("http://" + ms.Addr().String() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", resp.StatusCode)
	}
	body := string(bodyBytes)

	wantSubstrings := []string{
		`davd_build_info{schema_version="3",storage_format="1",version="v1.2.3"} 1`,
		`davd_http_requests_total{method="PUT",status="201"} 1`,
		`davd_http_request_duration_seconds_count{method="PUT",status="201"} 1`,
		`davd_bytes_uploaded_total 11`,
		`davd_auth_total{method="oidc_bearer",outcome="success"} 1`,
		`davd_auth_total{method="app_password",outcome="failure"} 1`,
		`davd_active_locks 7`,
		`davd_jwks_ready 1`,
		`davd_jwks_fetch_errors_total 2`,
		`davd_jwks_rate_limited_refetches_total 19`,
		`davd_revalidation_total{outcome="success"} 12`,
		`davd_revalidation_total{outcome="invalid_grant"} 1`,
		`davd_revalidation_stale_users 4`,
		`davd_revalidation_lagging_users 5`,
		`davd_quota_accounts_total 25`,
		`davd_quota_top_account_used_bytes{kind="user",rank="1"} 25600`,
		`davd_quota_top_account_used_bytes{kind="user",rank="10"} 16384`,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
	// Must NOT emit rank 11 (cardinality strictly bounded at top-10).
	if strings.Contains(body, `rank="11"`) {
		t.Errorf("quota top-N metric exceeded rank 10 bound")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("MetricsServer Run error: %v", err)
	}
}
