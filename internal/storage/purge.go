package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/store"
)

// DeletedUserRetention is the fixed 30-day retention window before soft-deleted users
// and their home directories are permanently purged (STORAGE.md §8).
const DeletedUserRetention = 30 * 24 * time.Hour

// purgeDirPrefix names a home directory being purged. Root identifiers must start with an
// ASCII letter or digit, so a dot-prefixed directory can never be opened as a storage root.
const purgeDirPrefix = ".davd-purge-"

// PurgeExpiredDeletedUsers permanently removes home directories and DB rows (including
// refresh tokens and app passwords via FK cascade) for users deleted >= 30 days ago.
// Each home is first renamed out of reach, then the row is deleted only if the user is still
// deleted, so a concurrent re-enable restores the home instead of losing it. Purges
// interrupted by a crash are resolved first.
func PurgeExpiredDeletedUsers(ctx context.Context, localStore *LocalStore, st store.Store, quotaMgr *QuotaManager, now time.Time, logger *slog.Logger) (int, error) {
	if logger == nil {
		logger = slog.Default()
	}
	var errs []error
	if err := recoverInterruptedPurges(ctx, localStore, st, logger); err != nil {
		errs = append(errs, err)
	}

	users, err := st.ListUsers(ctx)
	if err != nil {
		return 0, errors.Join(append(errs, fmt.Errorf("list users for purge: %w", err))...)
	}

	cutoff := now.Add(-DeletedUserRetention)
	usersDir := filepath.Join(localStore.DataDir(), UsersDirName)
	purged := 0
	for _, u := range users {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if u.DeletedAt == nil || u.DeletedAt.After(cutoff) {
			continue
		}
		if err := validateRootID("user", u.ID); err != nil {
			errs = append(errs, fmt.Errorf("skip unsafe user id %q: %w", u.ID, err))
			continue
		}

		homePath := filepath.Join(usersDir, u.ID)
		trashPath := filepath.Join(usersDir, purgeDirPrefix+u.ID)
		moved, err := moveHomeToTrash(homePath, trashPath, usersDir)
		if err != nil {
			errs = append(errs, fmt.Errorf("move home dir for %s out of reach: %w", u.ID, err))
			continue
		}

		deleted, err := st.PurgeDeletedUser(ctx, u.ID, cutoff)
		if err != nil {
			// Outcome unknown: leave the trash for recovery to resolve against the row.
			errs = append(errs, fmt.Errorf("purge user row %s: %w", u.ID, err))
			continue
		}
		if !deleted {
			if moved {
				restoreHome(ctx, trashPath, homePath, usersDir, u.ID, logger)
			}
			continue
		}

		if err := os.RemoveAll(trashPath); err != nil {
			errs = append(errs, fmt.Errorf("remove purged home dir for %s: %w", u.ID, err))
		}
		if quotaMgr != nil {
			quotaMgr.Remove("user:" + u.ID)
		}
		audit.Log(ctx, logger, audit.EventUserPurged, "user_id", u.ID, "deleted_at", u.DeletedAt.UTC().Format(time.RFC3339))
		purged++
	}
	return purged, errors.Join(errs...)
}

// moveHomeToTrash renames homePath to trashPath and fsyncs usersDir. A missing home is not an
// error (the user never stored anything, or a previous attempt already moved it).
func moveHomeToTrash(homePath, trashPath, usersDir string) (bool, error) {
	if _, err := os.Lstat(homePath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	// A leftover trash next to a live home is stale data from an earlier, resolved conflict.
	if _, err := os.Lstat(trashPath); err == nil {
		if err := os.RemoveAll(trashPath); err != nil {
			return false, err
		}
	}
	if err := os.Rename(homePath, trashPath); err != nil {
		return false, err
	}
	return true, syncDirPath(usersDir)
}

// restoreHome renames trashPath back to homePath after a purge lost a race with a re-enable.
func restoreHome(ctx context.Context, trashPath, homePath, usersDir, userID string, logger *slog.Logger) {
	if _, err := os.Lstat(homePath); err == nil {
		logger.ErrorContext(ctx, "cannot restore home of re-enabled user: home was recreated; resolve manually",
			"user_id", userID, "purge_dir", trashPath)
		return
	}
	if err := os.Rename(trashPath, homePath); err != nil {
		logger.ErrorContext(ctx, "restore home of re-enabled user failed", "user_id", userID, "error", err)
		return
	}
	if err := syncDirPath(usersDir); err != nil {
		logger.WarnContext(ctx, "fsync users dir after restoring home failed", "user_id", userID, "error", err)
	}
}

// recoverInterruptedPurges resolves every users/.davd-purge-<id> left by a crash: the trash is
// removed when the row is gone, restored when the user was re-enabled, and otherwise left for
// the purge itself to finish.
func recoverInterruptedPurges(ctx context.Context, localStore *LocalStore, st store.Store, logger *slog.Logger) error {
	usersDir := filepath.Join(localStore.DataDir(), UsersDirName)
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read users dir: %w", err)
	}
	var errs []error
	for _, entry := range entries {
		id, ok := strings.CutPrefix(entry.Name(), purgeDirPrefix)
		if !ok || !entry.IsDir() || validateRootID("user", id) != nil {
			continue
		}
		trashPath := filepath.Join(usersDir, entry.Name())
		u, err := st.GetUser(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if err := os.RemoveAll(trashPath); err != nil {
				errs = append(errs, fmt.Errorf("finish interrupted purge of %s: %w", id, err))
			}
		case err != nil:
			errs = append(errs, fmt.Errorf("look up user %s for interrupted purge: %w", id, err))
		case u.DeletedAt == nil:
			restoreHome(ctx, trashPath, filepath.Join(usersDir, id), usersDir, id, logger)
		}
	}
	return errors.Join(errs...)
}

func syncDirPath(dir string) error {
	//nolint:gosec // dir is the fixed users/ directory joined from the configured data_dir
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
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
