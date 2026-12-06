package server_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

var (
	metricRow  = regexp.MustCompile("(?m)^\\| `(davd_[a-z_]+)`( \\*\\(Planned\\)\\*)? \\|")
	metricType = regexp.MustCompile(`(?m)^# TYPE (davd_[a-z_]+) `)
)

func TestRegisteredMetricsMatchSpec(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/OBSERVABILITY.md")
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	doc := string(raw)
	section := doc[strings.Index(doc, "\n## 4. "):strings.Index(doc, "\n## 5. ")]
	var documented, planned []string
	for _, m := range metricRow.FindAllStringSubmatch(section, -1) {
		if m[2] != "" {
			planned = append(planned, m[1])
		} else {
			documented = append(documented, m[1])
		}
	}

	// Every provider is wired and every vector observed once, so each metric is exported.
	qm := storage.NewQuotaManager(t.TempDir(), nil)
	used := int64(1)
	qm.ConfigureAccount("user:u", 0, &used)
	m := server.NewMetrics(server.MetricsProviders{
		BuildInfo:           &server.BuildInfoMetadata{Version: "v"},
		ActiveLocks:         func() int { return 0 },
		JWKSReady:           func() bool { return true },
		JWKSStats:           func() (int64, int64) { return 0, 0 },
		Revalidation:        func() (int64, int64, int64, int64, int64) { return 0, 0, 0, 0, 0 },
		LaggingUsers:        func() int64 { return 0 },
		QuotaSnapshot:       qm.Snapshot,
		AuthEpochPollErrors: func() int64 { return 0 },
		StorageRejections:   storage.RejectionCounts,
		DataDirFreeRatio:    func() (float64, error) { return 1, nil },
		Reconcile:           func() (server.ReconcileStatus, bool) { return server.ReconcileStatus{LastSuccess: time.Now()}, true },
	})
	srv := server.New(testConfig(t, "127.0.0.1:0", t.TempDir()), nil, server.WithMetrics(m))
	srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/healthz", nil))
	m.RecordAuth("session", "success")

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	var registered []string
	for _, mt := range metricType.FindAllStringSubmatch(string(body), -1) {
		registered = append(registered, mt[1])
	}

	for _, name := range documented {
		if !slices.Contains(registered, name) {
			t.Errorf("spec §4.2 documents %s but it is not exported", name)
		}
	}
	for _, name := range registered {
		if !slices.Contains(documented, name) && !slices.Contains(planned, name) {
			t.Errorf("%s is exported but missing from spec §4.2", name)
		}
	}
}
