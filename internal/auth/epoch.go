package auth

import (
	"context"
	"log/slog"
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
	bearer       *BearerAuthenticator
	logger       *slog.Logger
	failing      bool
}

// NewAuthEpochWatcher creates a watcher that invalidates appPasswords and bearer caches
// (either may be nil) whenever the store's auth epoch changes.
func NewAuthEpochWatcher(st store.Store, appPasswords *AppPasswordService, bearer *BearerAuthenticator, logger *slog.Logger) *AuthEpochWatcher {
	return &AuthEpochWatcher{store: st, appPasswords: appPasswords, bearer: bearer, logger: logger}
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
	if w.bearer != nil {
		w.bearer.ObserveAuthEpoch(epoch)
	}
}
