package config_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/config"
)

func writeSecretFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "oidc_secret")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	return p
}

func TestParseMinimalConfig(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "super-secret-value\n")
	raw := fmt.Sprintf(`
public_url: https://dav.example.com/
oidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: %s
`, secretFile)

	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse minimal config failed: %v", err)
	}

	if got, want := cfg.PublicURL.String(), "https://dav.example.com"; got != want {
		t.Errorf("PublicURL = %q, want %q", got, want)
	}
	if cfg.Listen != config.DefaultListen || cfg.ListenNetwork != "tcp" || cfg.ListenAddress != config.DefaultListen {
		t.Errorf("Listen = (%q, %q, %q), want default tcp %q", cfg.Listen, cfg.ListenNetwork, cfg.ListenAddress, config.DefaultListen)
	}
	if cfg.DataDir != config.DefaultDataDir {
		t.Errorf("DataDir = %q, want %q", cfg.DataDir, config.DefaultDataDir)
	}
	wantProxies := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
	}
	if len(cfg.TrustedProxies) != len(wantProxies) {
		t.Fatalf("TrustedProxies = %v, want %v", cfg.TrustedProxies, wantProxies)
	}
	for i, want := range wantProxies {
		if cfg.TrustedProxies[i] != want {
			t.Errorf("TrustedProxies[%d] = %v, want %v", i, cfg.TrustedProxies[i], want)
		}
	}
	if cfg.OIDC.Issuer.String() != "https://auth.example.com/application/o/davd/" {
		t.Errorf("OIDC.Issuer = %q", cfg.OIDC.Issuer)
	}
	if cfg.OIDC.ClientID != "davd" {
		t.Errorf("OIDC.ClientID = %q", cfg.OIDC.ClientID)
	}
	if cfg.OIDC.ClientSecret != "super-secret-value" {
		t.Errorf("OIDC.ClientSecret = %q, want trimmed secret", cfg.OIDC.ClientSecret)
	}
	if cfg.LogLevel != slog.LevelInfo || cfg.LogFormat != config.LogFormatAuto {
		t.Errorf("logging defaults = (%v, %q), want (INFO, auto)", cfg.LogLevel, cfg.LogFormat)
	}
	if cfg.RequiredGroup != "" || cfg.DefaultQuota != 0 || cfg.MetricsListen != "" || cfg.AutoMigrate || len(cfg.Shares) != 0 {
		t.Errorf("unexpected optional defaults: group=%q quota=%d metrics=%q auto_migrate=%t shares=%v",
			cfg.RequiredGroup, cfg.DefaultQuota, cfg.MetricsListen, cfg.AutoMigrate, cfg.Shares)
	}
}

func TestParseFullConfig(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "s3cr3t")
	raw := fmt.Sprintf(`
public_url: https://dav.example.com
listen: unix:/run/davd/davd.sock
data_dir: /var/lib/davd/
trusted_proxies: []
oidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: %s
required_group: dav-users
default_quota: 50GiB
metrics_listen: 10.0.0.5:9090
auto_migrate: true
log_level: warn
log_format: json
shares:
  - name: team
    quota: 500GiB
    access:
      engineering: write
      design: read
  - name: archive_2026.v1
    access:
      auditors: read
`, secretFile)

	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse full config failed: %v", err)
	}

	if cfg.ListenNetwork != "unix" || cfg.ListenAddress != "/run/davd/davd.sock" {
		t.Errorf("Listen = (%q, %q), want (unix, /run/davd/davd.sock)", cfg.ListenNetwork, cfg.ListenAddress)
	}
	if cfg.DataDir != "/var/lib/davd" {
		t.Errorf("DataDir = %q, want cleaned /var/lib/davd", cfg.DataDir)
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Errorf("TrustedProxies = %v, want empty when explicitly []", cfg.TrustedProxies)
	}
	if cfg.RequiredGroup != "dav-users" {
		t.Errorf("RequiredGroup = %q", cfg.RequiredGroup)
	}
	if cfg.DefaultQuota != 50*(1<<30) {
		t.Errorf("DefaultQuota = %d, want %d", cfg.DefaultQuota, int64(50)*(1<<30))
	}
	if cfg.MetricsListen != "10.0.0.5:9090" {
		t.Errorf("MetricsListen = %q", cfg.MetricsListen)
	}
	if !cfg.AutoMigrate {
		t.Errorf("AutoMigrate = false, want true")
	}
	if cfg.LogLevel != slog.LevelWarn || cfg.LogFormat != config.LogFormatJSON {
		t.Errorf("logging = (%v, %q), want (WARN, json)", cfg.LogLevel, cfg.LogFormat)
	}
	if len(cfg.Shares) != 2 {
		t.Fatalf("len(Shares) = %d, want 2", len(cfg.Shares))
	}
	if cfg.Shares[0].Name != "team" || cfg.Shares[0].Quota != 500*(1<<30) {
		t.Errorf("Shares[0] = %+v", cfg.Shares[0])
	}
	if cfg.Shares[0].Access["engineering"] != config.AccessWrite || cfg.Shares[0].Access["design"] != config.AccessRead {
		t.Errorf("Shares[0].Access = %+v", cfg.Shares[0].Access)
	}
	if cfg.Shares[1].Name != "archive_2026.v1" || cfg.Shares[1].Quota != 0 {
		t.Errorf("Shares[1] = %+v", cfg.Shares[1])
	}
}

func TestParseRejectsInvalidConfigs(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "secret")
	emptySecretFile := writeSecretFile(t, "   \n")
	missingSecretFile := filepath.Join(t.TempDir(), "does-not-exist")

	validBase := func(extra string) string {
		return fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
%s`, secretFile, extra)
	}

	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "empty file",
			yaml:    "",
			wantErr: "empty",
		},
		{
			name:    "unknown top-level key",
			yaml:    validBase("unknown_key: true\n"),
			wantErr: "unknown_key",
		},
		{
			name: "unknown oidc key",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
  audience: extra
`, secretFile),
			wantErr: "audience",
		},
		{
			name:    "invalid log_level",
			yaml:    validBase("log_level: verbose\n"),
			wantErr: "log_level",
		},
		{
			name:    "invalid log_format",
			yaml:    validBase("log_format: xml\n"),
			wantErr: "log_format",
		},
		{
			name:    "trailing second yaml document",
			yaml:    validBase("") + "\n---\npublic_url: https://other.example.com\n",
			wantErr: "trailing",
		},
		{
			name: "missing public_url",
			yaml: fmt.Sprintf(`
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "public_url",
		},
		{
			name: "http public_url rejected",
			yaml: fmt.Sprintf(`
public_url: http://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "https",
		},
		{
			name: "public_url with path rejected",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com/subpath
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "path",
		},
		{
			name: "public_url with query rejected",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com?a=1
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "query",
		},
		{
			name: "public_url with userinfo rejected",
			yaml: fmt.Sprintf(`
public_url: https://user:pass@dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "userinfo",
		},
		{
			name:    "missing oidc block",
			yaml:    "public_url: https://dav.example.com\n",
			wantErr: "oidc",
		},
		{
			name: "http oidc issuer rejected",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: http://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile),
			wantErr: "https",
		},
		{
			name: "missing client_id",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_secret_file: %s
`, secretFile),
			wantErr: "client_id",
		},
		{
			name: "missing client_secret_file",
			yaml: `
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
`,
			wantErr: "client_secret_file",
		},
		{
			name: "nonexistent client_secret_file",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, missingSecretFile),
			wantErr: "client_secret_file",
		},
		{
			name: "empty client_secret_file",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, emptySecretFile),
			wantErr: "empty",
		},
		{
			name:    "invalid listen port",
			yaml:    validBase("listen: 127.0.0.1:99999\n"),
			wantErr: "port",
		},
		{
			name:    "empty unix listen",
			yaml:    validBase("listen: \"unix:\"\n"),
			wantErr: "unix",
		},
		{
			name:    "unknown share key",
			yaml:    validBase("shares:\n  - name: team\n    unknown_field: 1\n    access: { eng: read }\n"),
			wantErr: "unknown_field",
		},
		{
			name:    "invalid trusted_proxies bare IP",
			yaml:    validBase("trusted_proxies: [127.0.0.1]\n"),
			wantErr: "trusted_proxies",
		},
		{
			name:    "empty required_group when explicitly set",
			yaml:    validBase("required_group: \"   \"\n"),
			wantErr: "required_group",
		},
		{
			name:    "zero default_quota rejected",
			yaml:    validBase("default_quota: 0\n"),
			wantErr: "default_quota",
		},
		{
			name:    "invalid default_quota unit",
			yaml:    validBase("default_quota: 50XB\n"),
			wantErr: "default_quota",
		},
		{
			name:    "metrics_listen collides with listen",
			yaml:    validBase("listen: 127.0.0.1:8080\nmetrics_listen: 127.0.0.1:8080\n"),
			wantErr: "metrics_listen",
		},
		{
			name:    "metrics_listen overlaps wildcard listen port",
			yaml:    validBase("listen: 0.0.0.0:8080\nmetrics_listen: 127.0.0.1:8080\n"),
			wantErr: "metrics_listen",
		},
		{
			name:    "wildcard metrics_listen overlaps listen port",
			yaml:    validBase("listen: 127.0.0.1:8080\nmetrics_listen: \"[::]:8080\"\n"),
			wantErr: "metrics_listen",
		},
		{
			name:    "listen port zero rejected",
			yaml:    validBase("listen: 127.0.0.1:0\n"),
			wantErr: "listen",
		},
		{
			name:    "listen zero-padded port zero rejected",
			yaml:    validBase("listen: 127.0.0.1:00\n"),
			wantErr: "listen",
		},
		{
			name:    "listen signed port rejected",
			yaml:    validBase("listen: 127.0.0.1:+8080\n"),
			wantErr: "listen",
		},
		{
			name:    "metrics_listen port zero rejected",
			yaml:    validBase("metrics_listen: 127.0.0.1:0\n"),
			wantErr: "metrics_listen",
		},
		{
			name:    "trusted_proxies IPv4 catch-all rejected",
			yaml:    validBase("trusted_proxies: [0.0.0.0/0]\n"),
			wantErr: "every peer",
		},
		{
			name:    "trusted_proxies IPv6 catch-all rejected",
			yaml:    validBase("trusted_proxies: [\"::/0\"]\n"),
			wantErr: "every peer",
		},
		{
			name:    "trusted_proxies IPv4-mapped catch-all rejected",
			yaml:    validBase("trusted_proxies: [\"::ffff:0:0/96\"]\n"),
			wantErr: "every peer",
		},
		{
			name:    "empty trusted_proxies with TCP listen rejected",
			yaml:    validBase("trusted_proxies: []\n"),
			wantErr: "trusted_proxies",
		},
		{
			name: "client_secret_file directory rejected",
			yaml: fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, t.TempDir()),
			wantErr: "not a regular file",
		},
		{
			name:    "share traversal name rejected",
			yaml:    validBase("shares:\n  - name: ../etc\n    access: { eng: read }\n"),
			wantErr: "invalid share name",
		},
		{
			name:    "share hidden name rejected",
			yaml:    validBase("shares:\n  - name: .davd-tmp\n    access: { eng: read }\n"),
			wantErr: "invalid share name",
		},
		{
			name:    "duplicate share name rejected",
			yaml:    validBase("shares:\n  - name: team\n    access: { eng: read }\n  - name: team\n    access: { ops: write }\n"),
			wantErr: "duplicate",
		},
		{
			name:    "share without access rejected",
			yaml:    validBase("shares:\n  - name: team\n"),
			wantErr: "access",
		},
		{
			name:    "share with invalid access level",
			yaml:    validBase("shares:\n  - name: team\n    access: { eng: admin }\n"),
			wantErr: "invalid access level",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestOIDCConfigRedactsSecretInLogs(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "top-secret-token-value")
	raw := fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile)

	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("config loaded", "oidc", cfg.OIDC)

	out := buf.String()
	if strings.Contains(out, "top-secret-token-value") {
		t.Fatalf("log output leaked OIDC client secret: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log output: %s", out)
	}
}

func TestLoadFromFile(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "file-secret")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	content := fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.OIDC.ClientSecret != "file-secret" {
		t.Errorf("ClientSecret = %q", cfg.OIDC.ClientSecret)
	}

	if _, err := config.Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Errorf("expected error for missing config file")
	}
}

func TestParseByteSize(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		want int64
	}{
		{"1", 1},
		{"1024B", 1024},
		{"10KB", 10_000},
		{"10KiB", 10 << 10},
		{"50MiB", 50 << 20},
		{"50GiB", 50 << 30},
		{"2TiB", 2 << 40},
		{"1PiB", 1 << 50},
		{"1GB", 1_000_000_000},
	}
	for _, tc := range good {
		got, err := config.ParseByteSize(tc.in)
		if err != nil {
			t.Errorf("ParseByteSize(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	bad := []string{"", "0", "0GiB", "-5GiB", "1.5GiB", "50gib", "9999999PiB", "GiB"}
	for _, in := range bad {
		if _, err := config.ParseByteSize(in); err == nil {
			t.Errorf("ParseByteSize(%q) succeeded, expected error", in)
		}
	}
}

func TestParseWarnsOnWorldReadableSecret(t *testing.T) {
	t.Parallel()
	secretFile := writeSecretFile(t, "secret")
	raw := fmt.Sprintf(`
public_url: https://dav.example.com
oidc:
  issuer: https://auth.example.com/
  client_id: davd
  client_secret_file: %s
`, secretFile)

	cfg, err := config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("Warnings for 0600 secret = %v, want none", cfg.Warnings)
	}

	if err := os.Chmod(secretFile, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	cfg, err = config.Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "world-readable") {
		t.Errorf("Warnings for 0644 secret = %v, want one world-readable warning", cfg.Warnings)
	}
}
