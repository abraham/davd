// Command davd-devidp runs a mock OpenID Connect provider for local davd development.
//
// DEVELOPMENT ONLY: it signs in anyone as any user without a password. It must sit
// behind a TLS-terminating proxy on localhost (see deploy/Caddyfile.local) and never be
// reachable from a network.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/abraham/davd/internal/devidp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "davd-devidp:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8081", "loopback address to listen on (plain HTTP, behind the dev TLS proxy)")
	issuer := flag.String("issuer", "https://localhost:8444", "external https issuer URL")
	clientID := flag.String("client-id", "davd-dev", "OIDC client ID")
	secretFile := flag.String("client-secret-file", "deploy/oidc-secret.dev", "file holding the OIDC client secret")
	redirectURI := flag.String("redirect-uri", "https://localhost:8443/_/callback", "allowed redirect URI")
	keyFile := flag.String("key-file", ".devdata/devidp-key.pem", "RSA signing key; generated on first run")
	groups := flag.String("groups", "davd-users", "comma-separated groups pre-filled on the login form")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("listen: %q is not a loopback address", *listen)
	}

	secret, err := os.ReadFile(*secretFile)
	if err != nil {
		return fmt.Errorf("client secret: %w", err)
	}
	key, err := loadOrCreateKey(*keyFile)
	if err != nil {
		return err
	}
	var defaultGroups []string
	for g := range strings.SplitSeq(*groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			defaultGroups = append(defaultGroups, g)
		}
	}

	provider, err := devidp.New(devidp.Config{
		Issuer:        *issuer,
		ClientID:      *clientID,
		ClientSecret:  strings.TrimSpace(string(secret)),
		RedirectURIs:  []string{*redirectURI},
		Key:           key,
		DefaultGroups: defaultGroups,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: provider, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Warn("devidp is a mock identity provider for development only; it signs in anyone without a password")
	logger.Info("devidp listening", "addr", ln.Addr().String(), "issuer", *issuer)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loadOrCreateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is the developer's explicit -key-file flag
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("key file %s: no PEM block", path)
		}
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("key file: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
