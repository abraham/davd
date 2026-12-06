//go:build davddev && !davdtest

package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/abraham/davd/internal/auth"
)

// devExtraCAEnv names a PEM file with extra roots trusted for OIDC calls, so the dev
// stack's locally issued IdP certificate works without changing the OS trust store.
// The "davddev_extra_ca" log marker lets scripts/check-no-davdtest.sh reject such binaries.
const devExtraCAEnv = "DAVD_DEV_EXTRA_CA_FILE"

func newOIDCHTTPClient(logger *slog.Logger) (*http.Client, error) {
	client := auth.NewHTTPClient(auth.DefaultHTTPTimeout)
	path := os.Getenv(devExtraCAEnv)
	if path == "" {
		return client, nil
	}
	pemBytes, err := os.ReadFile(path) //nolint:gosec // G304: path is the developer-set DAVD_DEV_EXTRA_CA_FILE
	if err != nil {
		return nil, fmt.Errorf("%s: %w", devExtraCAEnv, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%s: no certificates in %s", devExtraCAEnv, path)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("unexpected OIDC transport type")
	}
	transport.TLSClientConfig.RootCAs = pool
	logger.Warn("DEVELOPMENT BUILD: trusting an extra CA for OIDC requests", "marker", "davddev_extra_ca", "file", path)
	return client, nil
}
