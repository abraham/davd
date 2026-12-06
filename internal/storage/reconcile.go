package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/abraham/davd/internal/audit"
)

// ReconcileInterval is the fixed daily reconciliation cadence (STORAGE.md §7.5).
const ReconcileInterval = 24 * time.Hour

// ReconcileReport summarizes a quota & Unicode NFC reconciliation scan.
type ReconcileReport struct {
	UsersScanned  int
	SharesScanned int
	TotalBytes    int64
	AccountBytes  map[string]int64
	NonNFCPaths   []string
}

// Reconcile walks all user homes (users/*) and shared spaces (shares/*) under localStore,
// heals any quota drift in quotaMgr + persisted usage counters, and reports any non-NFC
// filenames created out-of-band (STORAGE.md §7.5).
func Reconcile(ctx context.Context, localStore *LocalStore, quotaMgr *QuotaManager, flusher func(context.Context) error, logger *slog.Logger) (*ReconcileReport, error) {
	if logger == nil {
		logger = slog.Default()
	}
	report := &ReconcileReport{
		AccountBytes: make(map[string]int64),
	}

	scanCategory := func(dirName, keyPrefix string) (int, error) {
		base := filepath.Join(localStore.DataDir(), dirName)
		entries, err := os.ReadDir(base)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, nil
			}
			return 0, fmt.Errorf("read %s dir: %w", dirName, err)
		}

		scanned := 0
		for _, entry := range entries {
			if ctx.Err() != nil {
				return scanned, ctx.Err()
			}
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			rootPath := filepath.Join(base, name)
			bytesUsed, nonNFC, err := scanRootUsage(ctx, rootPath, path.Join(dirName, name))
			if err != nil {
				logger.WarnContext(ctx, "reconcile root scan error", "root", rootPath, "error", err)
				continue
			}
			acctKey := keyPrefix + name
			report.AccountBytes[acctKey] = bytesUsed
			report.TotalBytes += bytesUsed
			report.NonNFCPaths = append(report.NonNFCPaths, nonNFC...)
			if quotaMgr != nil {
				quotaMgr.SetUsed(acctKey, bytesUsed)
			}
			scanned++
		}
		return scanned, nil
	}

	usersScanned, err := scanCategory(UsersDirName, "user:")
	if err != nil {
		return report, err
	}
	report.UsersScanned = usersScanned

	sharesScanned, err := scanCategory(SharesDirName, "share:")
	if err != nil {
		return report, err
	}
	report.SharesScanned = sharesScanned

	if flusher != nil {
		if err := flusher(ctx); err != nil {
			return report, fmt.Errorf("flush reconciled usage: %w", err)
		}
	}

	for _, p := range report.NonNFCPaths {
		logger.WarnContext(ctx, "non-NFC filename detected in storage during reconciliation", "path", p)
	}
	audit.Log(ctx, logger, audit.EventReconcileCompleted,
		"users_scanned", report.UsersScanned,
		"shares_scanned", report.SharesScanned,
		"total_bytes", report.TotalBytes,
		"non_nfc_count", len(report.NonNFCPaths),
	)
	return report, nil
}

// RunReconciler runs an initial startup reconciliation scan and repeats daily until ctx is cancelled (STORAGE.md §7.5).
func RunReconciler(ctx context.Context, localStore *LocalStore, quotaMgr *QuotaManager, flusher func(context.Context) error, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if _, err := Reconcile(ctx, localStore, quotaMgr, flusher, logger); err != nil && ctx.Err() == nil {
		logger.Warn("startup reconciliation failed", "error", err)
	}
	ticker := time.NewTicker(ReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := Reconcile(ctx, localStore, quotaMgr, flusher, logger); err != nil && ctx.Err() == nil {
				logger.Warn("daily reconciliation failed", "error", err)
			}
		}
	}
}

func scanRootUsage(ctx context.Context, rootDir, displayPrefix string) (total int64, nonNFC []string, err error) {
	lfs, err := OpenLocalFS(rootDir)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = lfs.Close() }()

	var walk func(rel string) error
	walk = func(rel string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f, err := lfs.OpenRead(ctx, rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrSymlink) {
				return nil
			}
			return err
		}

		var subdirs []string
		for {
			entries, readErr := f.ReadDir(256)
			for _, e := range entries {
				if e.Type()&fs.ModeSymlink != 0 {
					continue
				}
				entryName := e.Name()
				childRel := path.Join(rel, entryName)
				if !norm.NFC.IsNormalString(entryName) {
					nonNFC = append(nonNFC, path.Join(displayPrefix, childRel))
				}
				if e.IsDir() {
					subdirs = append(subdirs, childRel)
				} else if fi, infoErr := e.Info(); infoErr == nil && fi.Mode().IsRegular() {
					total += fi.Size()
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				_ = f.Close()
				return readErr
			}
		}
		_ = f.Close()

		for _, sub := range subdirs {
			if err := walk(sub); err != nil {
				return err
			}
		}
		return nil
	}

	if err := walk("/"); err != nil {
		return total, nonNFC, err
	}
	return total, nonNFC, nil
}
