//go:build !davdtest

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func writeConfigWithMetrics(t *testing.T, listen, metricsListen string) string {
	t.Helper()
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "oidc_secret")
	if err := os.WriteFile(secretPath, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	dataDir := filepath.Join(dir, "data")
	content := fmt.Sprintf(`public_url: https://dav.example.com
listen: %s
data_dir: %s
metrics_listen: %s
oidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: %s
`, listen, dataDir, metricsListen, secretPath)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

func TestServeFailsWhenMetricsListenInUse(t *testing.T) {
	t.Parallel()
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupied.Close()

	cfgPath := writeConfigWithMetrics(t, pickFreePort(t), occupied.Addr().String())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run with occupied metrics_listen = %d, want 1 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
}

func TestServeDrainsMetricsAndBackgroundWorkersOnShutdown(t *testing.T) {
	t.Parallel()
	listenAddr := pickFreePort(t)
	metricsAddr := pickFreePort(t)
	cfgPath := writeConfigWithMetrics(t, listenAddr, metricsAddr)

	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- run(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	// Wait for both main healthz and metrics server to become reachable.
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		hc := run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{})
		if hc == 0 {
			resp, err := client.Get("http://" + metricsAddr + "/metrics")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		<-exitCh
		t.Fatalf("servers did not become ready (stdout=%s stderr=%s)", stdout.String(), stderr.String())
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("serve exited with %d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server and background workers to shut down")
	}

	// Reading stdout immediately after run returns verifies no background worker
	// is still logging concurrently under -race.
	if stdout.Len() == 0 {
		t.Error("expected structured logs on stdout")
	}

	// Metrics listener must be closed before run returns.
	if resp, err := client.Get("http://" + metricsAddr + "/metrics"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("metrics endpoint still reachable after shutdown (status=%d)", resp.StatusCode)
	}
}

type failingQuotaStore struct {
	store.Store
	listUsersErr   error
	ensureShareErr error
}

func (f *failingQuotaStore) ListUsers(ctx context.Context) ([]*store.User, error) {
	if f.listUsersErr != nil {
		return nil, f.listUsersErr
	}
	return nil, nil
}

func (f *failingQuotaStore) EnsureShare(ctx context.Context, name string) (*store.ShareAccounting, error) {
	if f.ensureShareErr != nil {
		return nil, f.ensureShareErr
	}
	return &store.ShareAccounting{Name: name}, nil
}

func TestBuildServerRuntimeFailsOnQuotaPreloadErrors(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	mk, _, err := auth.LoadOrCreateMasterKey(dataDir)
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}

	pubURL, _ := url.Parse("https://dav.example.com")
	issURL, _ := url.Parse("https://auth.example.com/application/o/davd/")
	logger := slog.New(slog.DiscardHandler)

	sentinelList := errors.New("db users read failed")
	sentinelShare := errors.New("db share init failed")

	tests := []struct {
		name    string
		shares  []config.ShareConfig
		st      store.Store
		wantErr error
	}{
		{
			name:    "ListUsers failure aborts startup",
			st:      &failingQuotaStore{listUsersErr: sentinelList},
			wantErr: sentinelList,
		},
		{
			name: "EnsureShare failure aborts startup",
			shares: []config.ShareConfig{
				{Name: "team", Access: map[string]config.AccessLevel{"eng": config.AccessWrite}},
			},
			st:      &failingQuotaStore{ensureShareErr: sentinelShare},
			wantErr: sentinelShare,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{
				PublicURL:     pubURL,
				Listen:        "127.0.0.1:0",
				ListenNetwork: "tcp",
				ListenAddress: "127.0.0.1:0",
				DataDir:       dataDir,
				OIDC: config.OIDCConfig{
					Issuer:       issURL,
					ClientID:     "davd",
					ClientSecret: "secret",
				},
				Shares: tt.shares,
			}

			_, err := buildServerRuntime(t.Context(), cfg, localStore, tt.st, mk, logger)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("buildServerRuntime err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
