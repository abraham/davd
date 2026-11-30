//go:build !davdtest

package main

import (
	"log/slog"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
)

func buildServerOptions(cfg *config.Config, _ *storage.LocalStore, _ *slog.Logger) []server.Option {
	return []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
	}
}
