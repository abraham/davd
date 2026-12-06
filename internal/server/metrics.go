package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/storage"
)

const topNQuotaAccounts = 10

// requestDurationBuckets span fast auth/PROPFIND hot paths through multi-minute transfers.
var requestDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}

// Normalized davd_auth_total label values (docs/OBSERVABILITY.md §4.2).
var (
	authMethods  = []string{"app_password", "oauth_bearer", "oauth_token", "session"}
	authOutcomes = []string{"success", "failure", "stale", "forbidden", "rate_limited"}
)

// BuildInfoMetadata carries constant version labels exposed via davd_build_info.
type BuildInfoMetadata struct {
	Version       string
	SchemaVersion int64
	StorageFormat int
}

// ReconcileStatus describes the most recent successful quota/NFC reconciliation.
type ReconcileStatus struct {
	LastSuccess time.Time
	NonNFCPaths int
}

// MetricsProviders supplies optional live state callbacks scraped on /metrics.
type MetricsProviders struct {
	BuildInfo    *BuildInfoMetadata
	ActiveLocks  func() int
	JWKSReady    func() bool
	JWKSStats    func() (fetchErrors, rateLimitedRefetches int64)
	Revalidation func() (success, invalidGrant, groupRemoved, errs, staleUsers int64)
	// LaggingUsers reports users with active credentials whose identity was last
	// confirmed more than 2 hours ago (they fail closed at 24 hours).
	LaggingUsers  func() int64
	QuotaSnapshot func(topN int) storage.QuotaSnapshot
	// AuthEpochPollErrors reports failed auth_epoch polls since startup.
	AuthEpochPollErrors func() int64
	// StorageRejections reports 507 write rejections by reason since startup.
	StorageRejections func() map[string]int64
	// DataDirFreeRatio reports the free fraction of the data_dir filesystem.
	DataDirFreeRatio func() (float64, error)
	// Reconcile reports the last successful reconciliation; ok is false before the first.
	Reconcile func() (status ReconcileStatus, ok bool)
}

// Metrics owns davd's isolated Prometheus registry and metric instruments.
// Metrics are served exclusively on metrics_listen when configured, never on the main listener.
type Metrics struct {
	registry        *prometheus.Registry
	requestsTotal   *prometheus.CounterVec
	requestDuration *prometheus.HistogramVec
	inFlight        *prometheus.GaugeVec
	bytesUploaded   prometheus.Counter
	bytesDownloaded prometheus.Counter
	authTotal       *prometheus.CounterVec
	rateLimited     *prometheus.CounterVec
	auditEvents     *prometheus.CounterVec
}

// NewMetrics constructs davd's Prometheus registry and registers all davd_* metrics.
func NewMetrics(p MetricsProviders) *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		registry: reg,
		requestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "davd_http_requests_total",
			Help: "Total HTTP/WebDAV requests by handler, method, and status code.",
		}, []string{"handler", "method", "status"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "davd_http_request_duration_seconds",
			Help:    "HTTP/WebDAV request latency in seconds by handler, method, and status class.",
			Buckets: requestDurationBuckets,
		}, []string{"handler", "method", "status_class"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "davd_http_requests_in_flight",
			Help: "Currently active HTTP/WebDAV requests by handler.",
		}, []string{"handler"}),
		bytesUploaded: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "davd_bytes_uploaded_total",
			Help: "Total bytes uploaded via WebDAV PUT request bodies.",
		}),
		bytesDownloaded: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "davd_bytes_downloaded_total",
			Help: "Total bytes downloaded via WebDAV GET responses.",
		}),
		authTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "davd_auth_total",
			Help: "Authentication attempts by method (app_password, oauth_bearer, oauth_token, session) and outcome.",
		}, []string{"method", "outcome"}),
		rateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "davd_rate_limited_total",
			Help: "Requests rejected with 429 by limiter.",
		}, []string{"limiter"}),
		auditEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "davd_audit_events_total",
			Help: "Audit events emitted by event name.",
		}, []string{"event"}),
	}
	// Pre-create bounded label sets so increase() alerts fire on the first occurrence.
	for _, l := range Limiters {
		m.rateLimited.WithLabelValues(l)
	}
	for _, e := range audit.Events {
		m.auditEvents.WithLabelValues(e)
	}

	reg.MustRegister(
		m.requestsTotal,
		m.requestDuration,
		m.inFlight,
		m.bytesUploaded,
		m.bytesDownloaded,
		m.authTotal,
		m.rateLimited,
		m.auditEvents,
		&dynamicStatsCollector{p: p},
	)

	return m
}

// Handler returns the Prometheus HTTP scrape handler for /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// RecordRequest records HTTP/WebDAV request count and duration for route (a RouteClass), and
// WebDAV upload/download byte counters.
func (m *Metrics) RecordRequest(route, method string, status int, bytesIn, bytesOut int64, duration time.Duration) {
	if m == nil {
		return
	}
	normMethod := normalizeMetricMethod(method)
	m.requestsTotal.WithLabelValues(route, normMethod, strconv.Itoa(status)).Inc()
	m.requestDuration.WithLabelValues(route, normMethod, statusClass(status)).Observe(duration.Seconds())
	if route != RouteDAV {
		return
	}
	if normMethod == http.MethodPut && bytesIn > 0 {
		m.bytesUploaded.Add(float64(bytesIn))
	}
	if normMethod == http.MethodGet && bytesOut > 0 {
		m.bytesDownloaded.Add(float64(bytesOut))
	}
}

func (m *Metrics) trackInFlight(route string) func() {
	g := m.inFlight.WithLabelValues(route)
	g.Inc()
	return g.Dec
}

// RecordAuth records an authentication outcome. Values outside the documented method and
// outcome enums are recorded as "other" so the label set stays bounded.
func (m *Metrics) RecordAuth(method, outcome string) {
	if m == nil {
		return
	}
	m.authTotal.WithLabelValues(oneOf(method, authMethods), oneOf(outcome, authOutcomes)).Inc()
}

// RecordRateLimited counts a 429 rejection by limiter.
func (m *Metrics) RecordRateLimited(limiter string) {
	if m == nil {
		return
	}
	m.rateLimited.WithLabelValues(oneOf(limiter, Limiters)).Inc()
}

// RecordAuditEvent counts an emitted audit event; register it with audit.SetCounter.
func (m *Metrics) RecordAuditEvent(event string) {
	if m == nil {
		return
	}
	m.auditEvents.WithLabelValues(audit.MetricLabel(event)).Inc()
}

func oneOf(v string, allowed []string) string {
	if slices.Contains(allowed, v) {
		return v
	}
	return "other"
}

func statusClass(status int) string {
	if status < 100 || status > 599 {
		return "other"
	}
	return strconv.Itoa(status/100) + "xx"
}

func normalizeMetricMethod(method string) string {
	switch method {
	case "GET", "HEAD", "PUT", "DELETE", "OPTIONS", "POST",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK":
		return method
	default:
		return "OTHER"
	}
}

type dynamicStatsCollector struct {
	p MetricsProviders
}

var (
	descBuildInfo = prometheus.NewDesc(
		"davd_build_info",
		"Build, schema, and storage format metadata for the running davd instance.",
		[]string{"version", "schema_version", "storage_format"}, nil,
	)
	descActiveLocks = prometheus.NewDesc(
		"davd_active_locks",
		"Current number of active WebDAV locks across all storage roots.",
		nil, nil,
	)
	descJWKSReady = prometheus.NewDesc(
		"davd_jwks_ready",
		"1 if initial OIDC discovery and JWKS warm have succeeded, 0 otherwise.",
		nil, nil,
	)
	descJWKSFetchErrors = prometheus.NewDesc(
		"davd_jwks_fetch_errors_total",
		"Total failed upstream JWKS fetches.",
		nil, nil,
	)
	descJWKSRateLimited = prometheus.NewDesc(
		"davd_jwks_rate_limited_refetches_total",
		"Total unknown-kid JWKS refetch attempts suppressed by the 1-minute rate limit.",
		nil, nil,
	)
	descRevalTotal = prometheus.NewDesc(
		"davd_revalidation_total",
		"Identity revalidation outcomes for users with active App Passwords or OAuth grants.",
		[]string{"outcome"}, nil,
	)
	descRevalStale = prometheus.NewDesc(
		"davd_revalidation_stale_users",
		"Number of users with active app passwords or OAuth grants whose identity revalidation is stale (>24h).",
		nil, nil,
	)
	descRevalLagging = prometheus.NewDesc(
		"davd_revalidation_lagging_users",
		"Number of users with active credentials whose identity was last confirmed more than 2h ago; their credentials stop working at 24h.",
		nil, nil,
	)
	descQuotaUsedTotal = prometheus.NewDesc(
		"davd_quota_used_bytes_total",
		"Aggregate committed bytes across all tracked quota accounts.",
		nil, nil,
	)
	descQuotaReservedTotal = prometheus.NewDesc(
		"davd_quota_reserved_bytes_total",
		"Aggregate in-flight reserved bytes across all tracked quota accounts.",
		nil, nil,
	)
	descQuotaAccountsTotal = prometheus.NewDesc(
		"davd_quota_accounts_total",
		"Total number of tracked user and share quota accounts.",
		nil, nil,
	)
	descAuthEpochPollErrors = prometheus.NewDesc(
		"davd_auth_epoch_poll_errors_total",
		"Total failed 1-second auth_epoch SQLite polls.",
		nil, nil,
	)
	descStorageRejections = prometheus.NewDesc(
		"davd_storage_rejections_total",
		"Writes rejected with 507 by reason (quota, disk_floor, xattr_limit).",
		[]string{"reason"}, nil,
	)
	descDataDirFreeRatio = prometheus.NewDesc(
		"davd_data_dir_free_ratio",
		"Free fraction (0-1) of the filesystem backing data_dir; writes fail below 0.01.",
		nil, nil,
	)
	descReconcileLastSuccess = prometheus.NewDesc(
		"davd_reconcile_last_success_timestamp_seconds",
		"Unix timestamp of the last successful quota/NFC reconciliation.",
		nil, nil,
	)
	descReconcileNonNFC = prometheus.NewDesc(
		"davd_reconcile_non_nfc_paths",
		"Non-NFC filenames detected during the most recent reconciliation.",
		nil, nil,
	)
	descQuotaTopUsed = prometheus.NewDesc(
		"davd_quota_top_account_used_bytes",
		"Committed bytes for the top-N highest-usage accounts (bounded cardinality).",
		[]string{"rank", "kind"}, nil,
	)
)

func (c *dynamicStatsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descBuildInfo
	ch <- descActiveLocks
	ch <- descJWKSReady
	ch <- descJWKSFetchErrors
	ch <- descJWKSRateLimited
	ch <- descRevalTotal
	ch <- descRevalStale
	ch <- descRevalLagging
	ch <- descQuotaUsedTotal
	ch <- descQuotaReservedTotal
	ch <- descQuotaAccountsTotal
	ch <- descQuotaTopUsed
	ch <- descAuthEpochPollErrors
	ch <- descStorageRejections
	ch <- descDataDirFreeRatio
	ch <- descReconcileLastSuccess
	ch <- descReconcileNonNFC
}

func (c *dynamicStatsCollector) Collect(ch chan<- prometheus.Metric) {
	if c.p.BuildInfo != nil {
		ch <- prometheus.MustNewConstMetric(
			descBuildInfo,
			prometheus.GaugeValue,
			1,
			c.p.BuildInfo.Version,
			strconv.FormatInt(c.p.BuildInfo.SchemaVersion, 10),
			strconv.Itoa(c.p.BuildInfo.StorageFormat),
		)
	}
	if c.p.ActiveLocks != nil {
		ch <- prometheus.MustNewConstMetric(descActiveLocks, prometheus.GaugeValue, float64(c.p.ActiveLocks()))
	}
	if c.p.JWKSReady != nil {
		v := 0.0
		if c.p.JWKSReady() {
			v = 1.0
		}
		ch <- prometheus.MustNewConstMetric(descJWKSReady, prometheus.GaugeValue, v)
	}
	if c.p.JWKSStats != nil {
		fetchErrs, rateLimited := c.p.JWKSStats()
		ch <- prometheus.MustNewConstMetric(descJWKSFetchErrors, prometheus.CounterValue, float64(fetchErrs))
		ch <- prometheus.MustNewConstMetric(descJWKSRateLimited, prometheus.CounterValue, float64(rateLimited))
	}
	if c.p.Revalidation != nil {
		succ, invGrant, grpRem, errs, stale := c.p.Revalidation()
		ch <- prometheus.MustNewConstMetric(descRevalTotal, prometheus.CounterValue, float64(succ), "success")
		ch <- prometheus.MustNewConstMetric(descRevalTotal, prometheus.CounterValue, float64(invGrant), "invalid_grant")
		ch <- prometheus.MustNewConstMetric(descRevalTotal, prometheus.CounterValue, float64(grpRem), "group_removed")
		ch <- prometheus.MustNewConstMetric(descRevalTotal, prometheus.CounterValue, float64(errs), "error")
		ch <- prometheus.MustNewConstMetric(descRevalStale, prometheus.GaugeValue, float64(stale))
	}
	if c.p.LaggingUsers != nil {
		ch <- prometheus.MustNewConstMetric(descRevalLagging, prometheus.GaugeValue, float64(c.p.LaggingUsers()))
	}
	if c.p.QuotaSnapshot != nil {
		snap := c.p.QuotaSnapshot(topNQuotaAccounts)
		ch <- prometheus.MustNewConstMetric(descQuotaUsedTotal, prometheus.GaugeValue, float64(snap.TotalUsed))
		ch <- prometheus.MustNewConstMetric(descQuotaReservedTotal, prometheus.GaugeValue, float64(snap.TotalReserved))
		ch <- prometheus.MustNewConstMetric(descQuotaAccountsTotal, prometheus.GaugeValue, float64(snap.AccountCount))
		for i, acct := range snap.TopAccounts {
			ch <- prometheus.MustNewConstMetric(descQuotaTopUsed, prometheus.GaugeValue, float64(acct.UsedBytes), strconv.Itoa(i+1), acct.Kind)
		}
	}
	if c.p.AuthEpochPollErrors != nil {
		ch <- prometheus.MustNewConstMetric(descAuthEpochPollErrors, prometheus.CounterValue, float64(c.p.AuthEpochPollErrors()))
	}
	if c.p.StorageRejections != nil {
		for reason, n := range c.p.StorageRejections() {
			ch <- prometheus.MustNewConstMetric(descStorageRejections, prometheus.CounterValue, float64(n), reason)
		}
	}
	if c.p.DataDirFreeRatio != nil {
		if ratio, err := c.p.DataDirFreeRatio(); err == nil {
			ch <- prometheus.MustNewConstMetric(descDataDirFreeRatio, prometheus.GaugeValue, ratio)
		}
	}
	if c.p.Reconcile != nil {
		if st, ok := c.p.Reconcile(); ok {
			ch <- prometheus.MustNewConstMetric(descReconcileLastSuccess, prometheus.GaugeValue, float64(st.LastSuccess.Unix()))
			ch <- prometheus.MustNewConstMetric(descReconcileNonNFC, prometheus.GaugeValue, float64(st.NonNFCPaths))
		}
	}
}

// MetricsServer serves Prometheus /metrics on its own dedicated listener (metrics_listen),
// completely separate from davd's reverse-proxied main listener (§7).
type MetricsServer struct {
	addr       string
	httpServer *http.Server
	logger     *slog.Logger

	mu        sync.Mutex
	boundAddr net.Addr
}

const (
	metricsWriteTimeout   = 15 * time.Second
	metricsIdleTimeout    = 60 * time.Second
	metricsMaxHeaderBytes = 16 << 10
)

// NewMetricsServer constructs a dedicated HTTP/1.1 server serving GET /metrics on listenAddr.
func NewMetricsServer(listenAddr string, metrics *Metrics, logger *slog.Logger) *MetricsServer {
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())

	var protocols http.Protocols
	protocols.SetHTTP1(true)

	return &MetricsServer{
		addr:   listenAddr,
		logger: logger,
		httpServer: &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: ReadHeaderTimeout,
			WriteTimeout:      metricsWriteTimeout,
			IdleTimeout:       metricsIdleTimeout,
			MaxHeaderBytes:    metricsMaxHeaderBytes,
			Protocols:         &protocols,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		},
	}
}

// Handler returns the HTTP handler served by the metrics listener.
func (ms *MetricsServer) Handler() http.Handler {
	return ms.httpServer.Handler
}

// Addr returns the bound listener address once Run has bound it.
func (ms *MetricsServer) Addr() net.Addr {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.boundAddr
}

// Run binds listenAddr and serves /metrics until ctx is cancelled.
func (ms *MetricsServer) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", ms.addr)
	if err != nil {
		return fmt.Errorf("listen metrics %q: %w", ms.addr, err)
	}
	defer ln.Close()

	ms.mu.Lock()
	ms.boundAddr = ln.Addr()
	ms.mu.Unlock()

	ms.logger.Info("metrics server listening", "address", ln.Addr().String())

	errCh := make(chan error, 1)
	go func() {
		if err := ms.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var errs []error
		if err := ms.httpServer.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("metrics shutdown: %w", err))
		}
		if err := <-errCh; err != nil {
			errs = append(errs, fmt.Errorf("metrics serve: %w", err))
		}
		return errors.Join(errs...)
	}
}
