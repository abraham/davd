//go:build !davdtest

package main

import (
	"context"
	"log/slog"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func buildServerOptions(cfg *config.Config, _ *storage.LocalStore, db store.Store, _ *slog.Logger) []server.Option {
	return []server.Option{
		server.WithReadyCheck("data_dir", server.DirWritableCheck(cfg.DataDir)),
		server.WithReadyCheck("sqlite", db.Ping),
		server.WithShutdownHook(func(ctx context.Context) error {
			return db.FlushCounters(ctx)
		}),
	}
}
