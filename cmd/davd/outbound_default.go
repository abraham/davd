//go:build !davddev && !davdtest

package main

import (
	"log/slog"
	"net/http"

	"github.com/abraham/davd/internal/auth"
)

func newOIDCHTTPClient(*slog.Logger) (*http.Client, error) {
	return auth.NewHTTPClient(auth.DefaultHTTPTimeout), nil
}
