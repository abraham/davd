package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMinimalConfig(t *testing.T, listen string) string {
	t.Helper()
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "oidc_secret")
	if err := os.WriteFile(secretPath, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	dataDir := filepath.Join(dir, "data")
	var listenLine string
	if listen != "" {
		listenLine = fmt.Sprintf("listen: %s\n", listen)
	}
	content := fmt.Sprintf(`public_url: https://dav.example.com
data_dir: %s
%soidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: %s
`, dataDir, listenLine, secretPath)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

func pickFreePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pickFreePort: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeMinimalConfigAndHealthcheckTCP(t *testing.T) {
	t.Parallel()
	addr := pickFreePort(t)
	cfgPath := writeMinimalConfig(t, addr)

	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- run(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	// Wait until healthcheck succeeds.
	deadline := time.Now().Add(3 * time.Second)
	var hcCode int
	var hcErr bytes.Buffer
	for time.Now().Before(deadline) {
		hcErr.Reset()
		hcCode = run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &hcErr)
		if hcCode == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hcCode != 0 {
		cancel()
		<-exitCh
		t.Fatalf("healthcheck failed (code=%d): %s", hcCode, hcErr.String())
	}

	// Readiness must not wait for the (unreachable) OIDC issuer.
	hcErr.Reset()
	if code := run(t.Context(), []string{"healthcheck", "--ready", "--config", cfgPath}, ioDiscard{}, &hcErr); code != 0 {
		cancel()
		<-exitCh
		t.Fatalf("healthcheck --ready failed (code=%d): %s", code, hcErr.String())
	}

	// Stop server cleanly.
	cancel()
	if code := <-exitCh; code != 0 {
		t.Fatalf("serve exited with %d, stderr=%s, stdout=%s", code, stderr.String(), stdout.String())
	}

	// Non-TTY stdout must emit JSON logs.
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) == 0 {
		t.Fatalf("expected JSON logs on stdout")
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Errorf("expected JSON log line, got %q: %v", lines[0], err)
	}

	// Healthcheck after shutdown must exit 1.
	hcErr.Reset()
	if code := run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &hcErr); code != 1 {
		t.Errorf("healthcheck after shutdown = %d, want 1", code)
	}
}

func TestHealthcheckUnixSocket(t *testing.T) {
	t.Parallel()
	//nolint:usetesting // t.TempDir() path can exceed macOS 104-byte Unix socket sun_path limit
	tmpDir, err := os.MkdirTemp("", "davd-hc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "davd.sock")

	cfgPath := writeMinimalConfig(t, "unix:"+sockPath)

	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- run(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(3 * time.Second)
	var hcCode int
	for time.Now().Before(deadline) {
		hcCode = run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{})
		if hcCode == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hcCode != 0 {
		cancel()
		<-exitCh
		t.Fatalf("unix healthcheck failed (code=%d)", hcCode)
	}
	if code := run(t.Context(), []string{"healthcheck", "--ready", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{}); code != 0 {
		cancel()
		<-exitCh
		t.Fatalf("unix healthcheck --ready failed (code=%d)", code)
	}

	cancel()
	if code := <-exitCh; code != 0 {
		t.Fatalf("serve exited with %d", code)
	}
}

func TestRunRejectsInvalidConfigAndUnknownSubcommand(t *testing.T) {
	t.Parallel()
	badCfg := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("public_url: http://insecure.example.com\n"), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"--config", badCfg}, &stdout, &stderr); code != 78 {
		t.Errorf("invalid config exit code = %d, want 78", code)
	}

	stderr.Reset()
	if code := run(t.Context(), []string{"unknown-cmd"}, &stdout, &stderr); code != 2 {
		t.Errorf("unknown subcommand exit code = %d, want 2", code)
	}

	stderr.Reset()
	if code := run(t.Context(), []string{"healthcheck", "--bogus"}, &stdout, &stderr); code != 2 {
		t.Errorf("healthcheck bad flag exit code = %d, want 2", code)
	}
}

func TestHealthcheckWildcardBindAddress(t *testing.T) {
	t.Parallel()
	_, port, err := net.SplitHostPort(pickFreePort(t))
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	cfgPath := writeMinimalConfig(t, "0.0.0.0:"+port)

	ctx, cancel := context.WithCancel(t.Context())
	var stdout, stderr bytes.Buffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- run(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(3 * time.Second)
	var hcCode int
	for time.Now().Before(deadline) {
		hcCode = run(t.Context(), []string{"healthcheck", "--config", cfgPath}, ioDiscard{}, &bytes.Buffer{})
		if hcCode == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-exitCh

	if hcCode != 0 {
		t.Fatalf("wildcard bind healthcheck failed (code=%d)", hcCode)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
