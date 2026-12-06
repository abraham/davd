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
		LaggingUsers:        func() int64 { return 5 },
		QuotaSnapshot:       qm.Snapshot,
		AuthEpochPollErrors: func() int64 { return 6 },
		StorageRejections: func() map[string]int64 {
			return map[string]int64{storage.RejectQuota: 3, storage.RejectDiskFloor: 1, storage.RejectXattrLimit: 0}
		},
		DataDirFreeRatio: func() (float64, error) { return 0.25, nil },
		Reconcile: func() (server.ReconcileStatus, bool) {
			return server.ReconcileStatus{LastSuccess: time.Unix(1700000000, 0), NonNFCPaths: 2}, true
		},
	})

	logger := slog.New(slog.DiscardHandler)
	cfg := testConfig(t, "127.0.0.1:0", t.TempDir())
	srv := server.New(cfg, logger,
		server.WithMetrics(metrics),
		server.WithDAVHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/dav/limited" {
				server.SetRateLimited(r.Context(), server.LimiterPrincipal)
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok"))
		})),
		server.WithAccountHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("portal-page"))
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
	// The portal GET's body must not count as a WebDAV download; the DAV GET's must.
	for _, path := range []string{"/_/account", "/dav/limited", "/healthz", "/dav/home/b.txt"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = path
		req.RemoteAddr = "127.0.0.1:12345"
		if path != "/healthz" {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}
	metrics.RecordAuth("oauth_bearer", "success")
	metrics.RecordAuth("app_password", "failure")
	metrics.RecordAuth("unexpected", "success")
	metrics.RecordAuditEvent("oauth_code_replay")
	metrics.RecordAuditEvent("not_a_declared_event")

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
		`davd_http_requests_total{handler="dav",method="PUT",status="201"} 1`,
		`davd_http_requests_total{handler="portal",method="GET",status="200"} 1`,
		`davd_http_requests_total{handler="probe",method="GET",status="200"} 1`,
		`davd_http_requests_total{handler="dav",method="GET",status="429"} 1`,
		`davd_http_request_duration_seconds_count{handler="dav",method="PUT",status_class="2xx"} 1`,
		`davd_http_request_duration_seconds_bucket{handler="dav",method="PUT",status_class="2xx",le="300"} 1`,
		`davd_http_requests_in_flight{handler="dav"} 0`,
		`davd_bytes_uploaded_total 11`,
		`davd_bytes_downloaded_total 2`,
		`davd_rate_limited_total{limiter="principal"} 1`,
		`davd_rate_limited_total{limiter="ip"} 0`,
		`davd_auth_total{method="oauth_bearer",outcome="success"} 1`,
		`davd_auth_total{method="app_password",outcome="failure"} 1`,
		`davd_auth_total{method="other",outcome="success"} 1`,
		`davd_audit_events_total{event="oauth_code_replay"} 1`,
		`davd_audit_events_total{event="other"} 1`,
		`davd_audit_events_total{event="oauth_refresh_reuse"} 0`,
		`davd_auth_epoch_poll_errors_total 6`,
		`davd_storage_rejections_total{reason="quota"} 3`,
		`davd_storage_rejections_total{reason="disk_floor"} 1`,
		`davd_data_dir_free_ratio 0.25`,
		`davd_reconcile_last_success_timestamp_seconds 1.7e+09`,
		`davd_reconcile_non_nfc_paths 2`,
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
