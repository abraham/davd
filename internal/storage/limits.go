package storage

import (
	"context"
	"log/slog"
	"time"

	"github.com/abraham/davd/internal/store"
)

// QuotaEpochPollInterval bounds how long a running daemon enforces a stale per-user quota
// override after another process (e.g. `davd admin quota set`) changes it.
const QuotaEpochPollInterval = time.Second

// QuotaLimitWatcher keeps QuotaManager's per-user limits in sync with SQLite, reloading them
// whenever the store's quota epoch changes so the request path never queries limits.
type QuotaLimitWatcher struct {
	store        store.Store
	mgr          *QuotaManager
	defaultQuota int64
	logger       *slog.Logger

	loaded  bool
	epoch   int64
	failing bool
}

// NewQuotaLimitWatcher creates a watcher applying per-user overrides (or defaultQuota) to mgr.
func NewQuotaLimitWatcher(st store.Store, mgr *QuotaManager, defaultQuota int64, logger *slog.Logger) *QuotaLimitWatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &QuotaLimitWatcher{store: st, mgr: mgr, defaultQuota: defaultQuota, logger: logger}
}

// Run polls the quota epoch every QuotaEpochPollInterval until ctx is cancelled.
func (w *QuotaLimitWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(QuotaEpochPollInterval)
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

// Poll reloads all user limits on the first call and whenever the quota epoch changes. On
// database errors the previously loaded limits stay in force.
func (w *QuotaLimitWatcher) Poll(ctx context.Context) {
	epoch, err := w.store.QuotaEpoch(ctx)
	if err == nil && (!w.loaded || epoch != w.epoch) {
		err = w.reload(ctx)
	}
	if err != nil {
		if !w.failing && ctx.Err() == nil {
			w.logger.Warn("quota limit reload failed; keeping previously loaded limits", "error", err)
		}
		w.failing = true
		return
	}
	if w.failing {
		w.logger.Info("quota limit reload recovered")
		w.failing = false
	}
	w.loaded = true
	w.epoch = epoch
}

func (w *QuotaLimitWatcher) reload(ctx context.Context) error {
	users, err := w.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		limit := w.defaultQuota
		if u.QuotaBytes != nil {
			limit = *u.QuotaBytes
		}
		w.mgr.SetLimit("user:"+u.ID, limit)
	}
	return nil
}
