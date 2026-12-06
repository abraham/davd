package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	DefaultConfigPath = "/etc/davd/config.yaml"
	DefaultListen     = "127.0.0.1:8080"
	DefaultDataDir    = "/data"
)

var (
	defaultTrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
	shareNameRe              = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

// AccessLevel represents a group's permission on a shared space.
type AccessLevel string

const (
	AccessRead  AccessLevel = "read"
	AccessWrite AccessLevel = "write"
)

// Config holds the validated davd configuration.
type Config struct {
	PublicURL      *url.URL
	Listen         string
	ListenNetwork  string // "tcp" or "unix"
	ListenAddress  string // host:port or unix socket path
	DataDir        string
	TrustedProxies []netip.Prefix
	OIDC           OIDCConfig
	RequiredGroup  string
	DefaultQuota   int64 // 0 means unlimited
	MetricsListen  string
	AutoMigrate    bool
	LogLevel       slog.Level
	LogFormat      string // LogFormatAuto, LogFormatJSON, or LogFormatText
	Shares         []ShareConfig
	// Warnings lists non-fatal configuration issues the caller should log at startup.
	Warnings []string
}

// OIDCConfig holds OpenID Connect provider settings.
type OIDCConfig struct {
	Issuer           *url.URL
	ClientID         string
	ClientSecretFile string
	ClientSecret     string
}

// LogValue redacts the client secret when logged via log/slog.
func (o OIDCConfig) LogValue() slog.Value {
	issuer := ""
	if o.Issuer != nil {
		issuer = o.Issuer.String()
	}
	return slog.GroupValue(
		slog.String("issuer", issuer),
		slog.String("client_id", o.ClientID),
		slog.String("client_secret_file", o.ClientSecretFile),
		slog.String("client_secret", "[REDACTED]"),
	)
}

// ShareConfig holds a shared space's quota and group ACLs.
type ShareConfig struct {
	Name   string
	Quota  int64 // 0 means unlimited
	Access map[string]AccessLevel
}

type rawConfig struct {
	PublicURL      string           `yaml:"public_url"`
	Listen         string           `yaml:"listen"`
	DataDir        string           `yaml:"data_dir"`
	TrustedProxies *[]string        `yaml:"trusted_proxies"`
	OIDC           *rawOIDCConfig   `yaml:"oidc"`
	RequiredGroup  *string          `yaml:"required_group"`
	DefaultQuota   *string          `yaml:"default_quota"`
	MetricsListen  string           `yaml:"metrics_listen"`
	AutoMigrate    bool             `yaml:"auto_migrate"`
	LogLevel       string           `yaml:"log_level"`
	LogFormat      string           `yaml:"log_format"`
	Shares         []rawShareConfig `yaml:"shares"`
}

type rawOIDCConfig struct {
	Issuer           string `yaml:"issuer"`
	ClientID         string `yaml:"client_id"`
	ClientSecretFile string `yaml:"client_secret_file"`
}

type rawShareConfig struct {
	Name   string            `yaml:"name"`
	Quota  *string           `yaml:"quota"`
	Access map[string]string `yaml:"access"`
}

// Load reads, strictly decodes, and validates a YAML configuration file.
func Load(path string) (*Config, error) {
	//nolint:gosec // path is the explicit YAML configuration file path
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	cfg, err := Parse(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// Parse strictly decodes and validates YAML configuration from r.
func Parse(r io.Reader) (*Config, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)

	var raw rawConfig
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("configuration is empty")
		}
		return nil, fmt.Errorf("decode yaml: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("unexpected trailing YAML document")
		}
		return nil, fmt.Errorf("decode trailing yaml: %w", err)
	}

	return validate(&raw)
}

func validate(raw *rawConfig) (*Config, error) {
	pubURL, err := parseHTTPSURL("public_url", raw.PublicURL, false)
	if err != nil {
		return nil, err
	}

	listen := raw.Listen
	if listen == "" {
		listen = DefaultListen
	}
	listenNet, listenAddr, err := ParseListen(listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if listenNet == "tcp" {
		if err := rejectZeroPort(listenAddr); err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
	}

	dataDir := raw.DataDir
	if dataDir == "" {
		dataDir = DefaultDataDir
	} else {
		if strings.TrimSpace(dataDir) == "" {
			return nil, fmt.Errorf("data_dir: must not be whitespace")
		}
		if strings.ContainsRune(dataDir, 0) {
			return nil, fmt.Errorf("data_dir: must not contain NUL bytes")
		}
		dataDir = filepath.Clean(dataDir)
	}

	rawProxies := defaultTrustedProxyCIDRs
	if raw.TrustedProxies != nil {
		rawProxies = *raw.TrustedProxies
	}
	trustedProxies := make([]netip.Prefix, 0, len(rawProxies))
	for _, s := range rawProxies {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: invalid CIDR %q: %w", s, err)
		}
		if p.Addr().Is4In6() {
			// Normalize IPv4-mapped IPv6 prefixes to IPv4 so unmapped peer checks match consistently.
			bits := p.Bits() - 96
			if bits < 0 {
				return nil, fmt.Errorf("trusted_proxies: invalid IPv4-mapped CIDR %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("trusted_proxies: %q would trust every peer; list only your reverse proxy addresses", s)
		}
		trustedProxies = append(trustedProxies, p.Masked())
	}
	if len(trustedProxies) == 0 && listenNet == "tcp" {
		return nil, fmt.Errorf("trusted_proxies: must not be empty with a TCP listen address (no request could pass the HTTPS check); use a unix: listener instead")
	}

	if raw.OIDC == nil {
		return nil, fmt.Errorf("oidc: required configuration block is missing")
	}
	oidcCfg, warnings, err := validateOIDC(raw.OIDC)
	if err != nil {
		return nil, err
	}

	var requiredGroup string
	if raw.RequiredGroup != nil {
		if strings.TrimSpace(*raw.RequiredGroup) == "" {
			return nil, fmt.Errorf("required_group: must not be empty or whitespace when set")
		}
		requiredGroup = *raw.RequiredGroup
	}

	var defaultQuota int64
	if raw.DefaultQuota != nil {
		q, err := ParseByteSize(*raw.DefaultQuota)
		if err != nil {
			return nil, fmt.Errorf("default_quota: %w", err)
		}
		defaultQuota = q
	}

	metricsListen := raw.MetricsListen
	if metricsListen != "" {
		if err := validateTCPAddr(metricsListen); err != nil {
			return nil, fmt.Errorf("metrics_listen: %w", err)
		}
		if err := rejectZeroPort(metricsListen); err != nil {
			return nil, fmt.Errorf("metrics_listen: %w", err)
		}
		if listenNet == "tcp" && tcpAddrsOverlap(metricsListen, listenAddr) {
			return nil, fmt.Errorf("metrics_listen: %q overlaps listen address %q", metricsListen, listenAddr)
		}
	}

	logLevel, logFormat, err := parseLogging(raw.LogLevel, raw.LogFormat)
	if err != nil {
		return nil, err
	}

	shares, err := validateShares(raw.Shares)
	if err != nil {
		return nil, err
	}

	return &Config{
		PublicURL:      pubURL,
		Listen:         listen,
		ListenNetwork:  listenNet,
		ListenAddress:  listenAddr,
		DataDir:        dataDir,
		TrustedProxies: trustedProxies,
		OIDC:           oidcCfg,
		RequiredGroup:  requiredGroup,
		DefaultQuota:   defaultQuota,
		MetricsListen:  metricsListen,
		AutoMigrate:    raw.AutoMigrate,
		LogLevel:       logLevel,
		LogFormat:      logFormat,
		Shares:         shares,
		Warnings:       warnings,
	}, nil
}

// Log formats accepted by log_format.
const (
	LogFormatAuto = "auto"
	LogFormatJSON = "json"
	LogFormatText = "text"
)

func parseLogging(level, format string) (slog.Level, string, error) {
	var lvl slog.Level
	switch level {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return 0, "", fmt.Errorf("log_level: %q must be one of debug, info, warn, error", level)
	}
	switch format {
	case "":
		format = LogFormatAuto
	case LogFormatAuto, LogFormatJSON, LogFormatText:
	default:
		return 0, "", fmt.Errorf("log_format: %q must be one of auto, json, text", format)
	}
	return lvl, format, nil
}

func validateOIDC(raw *rawOIDCConfig) (OIDCConfig, []string, error) {
	issuer, err := parseHTTPSURL("oidc.issuer", raw.Issuer, true)
	if err != nil {
		return OIDCConfig{}, nil, err
	}
	if strings.TrimSpace(raw.ClientID) == "" {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_id: required")
	}
	if strings.TrimSpace(raw.ClientSecretFile) == "" {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_secret_file: required")
	}
	// Stat follows symlinks so Kubernetes-style secret mounts (symlinks to regular files) work.
	fi, err := os.Stat(raw.ClientSecretFile)
	if err != nil {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_secret_file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_secret_file: %q is not a regular file", raw.ClientSecretFile)
	}
	var warnings []string
	if fi.Mode().Perm()&0o004 != 0 {
		warnings = append(warnings, fmt.Sprintf("oidc.client_secret_file %q is world-readable (mode %04o); restrict it to the davd service user", raw.ClientSecretFile, fi.Mode().Perm()))
	}
	secretBytes, err := os.ReadFile(raw.ClientSecretFile)
	if err != nil {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_secret_file: %w", err)
	}
	secret := strings.TrimSpace(string(secretBytes))
	if secret == "" {
		return OIDCConfig{}, nil, fmt.Errorf("oidc.client_secret_file: file %q is empty", raw.ClientSecretFile)
	}

	return OIDCConfig{
		Issuer:           issuer,
		ClientID:         raw.ClientID,
		ClientSecretFile: raw.ClientSecretFile,
		ClientSecret:     secret,
	}, warnings, nil
}

func validateShares(rawShares []rawShareConfig) ([]ShareConfig, error) {
	if len(rawShares) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rawShares))
	shares := make([]ShareConfig, 0, len(rawShares))

	for i, rs := range rawShares {
		if rs.Name == "" {
			return nil, fmt.Errorf("shares[%d].name: required", i)
		}
		if len(rs.Name) > 128 || !shareNameRe.MatchString(rs.Name) {
			return nil, fmt.Errorf("shares[%d].name: invalid share name %q", i, rs.Name)
		}
		if _, dup := seen[rs.Name]; dup {
			return nil, fmt.Errorf("shares[%d].name: duplicate share %q", i, rs.Name)
		}
		seen[rs.Name] = struct{}{}

		var quota int64
		if rs.Quota != nil {
			q, err := ParseByteSize(*rs.Quota)
			if err != nil {
				return nil, fmt.Errorf("shares[%d].quota: %w", i, err)
			}
			quota = q
		}

		if len(rs.Access) == 0 {
			return nil, fmt.Errorf("shares[%d].access: at least one group rule is required", i)
		}
		access := make(map[string]AccessLevel, len(rs.Access))
		for group, level := range rs.Access {
			if strings.TrimSpace(group) == "" {
				return nil, fmt.Errorf("shares[%d].access: group name must not be empty", i)
			}
			switch AccessLevel(level) {
			case AccessRead, AccessWrite:
				access[group] = AccessLevel(level)
			default:
				return nil, fmt.Errorf("shares[%d].access[%q]: invalid access level %q (must be \"read\" or \"write\")", i, group, level)
			}
		}

		shares = append(shares, ShareConfig{
			Name:   rs.Name,
			Quota:  quota,
			Access: access,
		})
	}
	return shares, nil
}

func parseHTTPSURL(field, raw string, allowPath bool) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s: required", field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid URL %q: %w", field, raw, err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%s: scheme must be https (got %q)", field, u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%s: host is required", field)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s: userinfo is not allowed", field)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s: query and fragment are not allowed", field)
	}
	if !allowPath {
		if u.Path != "" && u.Path != "/" {
			return nil, fmt.Errorf("%s: path must be empty (got %q)", field, u.Path)
		}
		u.Path = ""
		u.RawPath = ""
	}
	return u, nil
}

// ParseListen parses a listen specification into ("tcp", host:port) or ("unix", socketPath).
func ParseListen(listen string) (network, addr string, err error) {
	if after, ok := strings.CutPrefix(listen, "unix:"); ok {
		sockPath := after
		if strings.TrimSpace(sockPath) == "" {
			return "", "", fmt.Errorf("unix socket path must not be empty")
		}
		if strings.ContainsRune(sockPath, 0) {
			return "", "", fmt.Errorf("unix socket path must not contain NUL bytes")
		}
		return "unix", sockPath, nil
	}
	if err := validateTCPAddr(listen); err != nil {
		return "", "", err
	}
	return "tcp", listen, nil
}

func validateTCPAddr(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	// Digits only: strconv.Atoi alone would accept signed forms such as "+0" or "-0".
	if portStr == "" || strings.TrimLeft(portStr, "0123456789") != "" {
		return fmt.Errorf("invalid port %q in %q", portStr, addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port > 65535 {
		return fmt.Errorf("invalid port %q in %q", portStr, addr)
	}
	return nil
}

func rejectZeroPort(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	if port, err := strconv.Atoi(portStr); err != nil || port == 0 {
		return fmt.Errorf("port must be 1-65535 (got %q in %q)", portStr, addr)
	}
	return nil
}

// tcpAddrsOverlap reports whether two validated TCP host:port addresses would
// contend for the same socket: equal ports with equal or wildcard hosts.
func tcpAddrsOverlap(a, b string) bool {
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil {
		return a == b
	}
	pa, errA := strconv.Atoi(portA)
	pb, errB := strconv.Atoi(portB)
	if errA != nil || errB != nil || pa != pb {
		return false
	}
	return hostA == hostB || isWildcardHost(hostA) || isWildcardHost(hostB)
}

func isWildcardHost(host string) bool {
	switch host {
	case "", "0.0.0.0", "::":
		return true
	}
	return false
}
