package auth

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/abraham/davd/internal/store"
)

// AuthEpochPollInterval bounds how long a running daemon keeps honoring cached credentials
// after another process (e.g. `davd admin`) revokes a token or disables, enables, or deletes a user.
const AuthEpochPollInterval = time.Second

// AuthEpochWatcher propagates the store's auth epoch to the in-memory credential caches.
type AuthEpochWatcher struct {
	store        store.Store
	appPasswords *AppPasswordService
	logger       *slog.Logger
	failing      bool
	pollErrors   atomic.Int64
}

// NewAuthEpochWatcher creates a watcher that invalidates the credential cache of
// appPasswords (app passwords and OAuth tokens) whenever the store's auth epoch changes.
func NewAuthEpochWatcher(st store.Store, appPasswords *AppPasswordService, logger *slog.Logger) *AuthEpochWatcher {
	return &AuthEpochWatcher{store: st, appPasswords: appPasswords, logger: logger}
}

// Run polls the auth epoch every AuthEpochPollInterval until ctx is cancelled.
func (w *AuthEpochWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(AuthEpochPollInterval)
	defer ticker.Stop()
	for {
		w.Poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Poll reads the current auth epoch once and forwards it to the caches.
func (w *AuthEpochWatcher) Poll(ctx context.Context) {
	epoch, err := w.store.AuthEpoch(ctx)
	if err != nil {
		if ctx.Err() == nil {
			w.pollErrors.Add(1)
		}
		if !w.failing && ctx.Err() == nil {
			w.logger.Warn("auth epoch poll failed; cached credentials expire by TTL only", "error", err)
		}
		w.failing = true
		return
	}
	if w.failing {
		w.logger.Info("auth epoch poll recovered")
		w.failing = false
	}
	if w.appPasswords != nil {
		w.appPasswords.ObserveAuthEpoch(epoch)
	}
}

// PollErrors returns the number of failed auth epoch polls since startup.
func (w *AuthEpochWatcher) PollErrors() int64 {
	return w.pollErrors.Load()
}
