package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/store"
)

// DeletedUserRetention is the fixed 30-day retention window before soft-deleted users
// and their home directories are permanently purged (STORAGE.md §8).
const DeletedUserRetention = 30 * 24 * time.Hour

// PurgeExpiredDeletedUsers permanently removes home directories and DB rows (including
// refresh tokens and app passwords via FK cascade) for users deleted >= 30 days ago.
func PurgeExpiredDeletedUsers(ctx context.Context, localStore *LocalStore, st store.Store, quotaMgr *QuotaManager, now time.Time, logger *slog.Logger) (int, error) {
	if logger == nil {
		logger = slog.Default()
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		return 0, fmt.Errorf("list users for purge: %w", err)
	}

	purged := 0
	var errs []error
	for _, u := range users {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if u.DeletedAt == nil || now.Sub(*u.DeletedAt) < DeletedUserRetention {
			continue
		}
		if err := validateRootID("user", u.ID); err != nil {
			errs = append(errs, fmt.Errorf("skip unsafe user id %q: %w", u.ID, err))
			continue
		}

		homePath := filepath.Join(localStore.DataDir(), UsersDirName, u.ID)
		if err := os.RemoveAll(homePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove home dir for %s: %w", u.ID, err))
			continue
		}
		if err := st.PurgeUser(ctx, u.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, fmt.Errorf("purge user row %s: %w", u.ID, err))
			continue
		}
		if quotaMgr != nil {
			quotaMgr.SetUsed("user:"+u.ID, 0)
		}
		audit.Log(ctx, logger, audit.EventUserPurged, "user_id", u.ID, "deleted_at", u.DeletedAt.UTC().Format(time.RFC3339))
		purged++
	}
	return purged, errors.Join(errs...)
}

// RunRetentionPurger runs a startup purge check and repeats daily until ctx is cancelled (STORAGE.md §8).
func RunRetentionPurger(ctx context.Context, localStore *LocalStore, st store.Store, quotaMgr *QuotaManager, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if _, err := PurgeExpiredDeletedUsers(ctx, localStore, st, quotaMgr, time.Now().UTC(), logger); err != nil && ctx.Err() == nil {
		logger.Warn("startup deleted-user purge failed", "error", err)
	}
	ticker := time.NewTicker(ReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := PurgeExpiredDeletedUsers(ctx, localStore, st, quotaMgr, time.Now().UTC(), logger); err != nil && ctx.Err() == nil {
				logger.Warn("daily deleted-user purge failed", "error", err)
			}
		}
	}
}
