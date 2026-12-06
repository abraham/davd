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
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/abraham/davd/internal/audit"
)

// ReconcileInterval is the fixed daily reconciliation cadence (STORAGE.md §7.5).
const ReconcileInterval = 24 * time.Hour

// MaxReportedNonNFC caps how many non-NFC paths a single reconciliation pass logs and reports
// individually; the remainder are reported only as a count.
const MaxReportedNonNFC = 100

// ReconcileReport summarizes a quota & Unicode NFC reconciliation scan.
type ReconcileReport struct {
	UsersScanned  int
	SharesScanned int
	TotalBytes    int64
	AccountBytes  map[string]int64
	// NonNFCPaths holds at most MaxReportedNonNFC paths; NonNFCCount is the full count.
	NonNFCPaths []string
	NonNFCCount int
}

func (r *ReconcileReport) addNonNFC(paths []string) {
	r.NonNFCCount += len(paths)
	if room := MaxReportedNonNFC - len(r.NonNFCPaths); room > 0 {
		r.NonNFCPaths = append(r.NonNFCPaths, paths[:min(room, len(paths))]...)
	}
}

// Reconcile walks all user homes (users/*) and shared spaces (shares/*) under localStore,
// heals any quota drift in quotaMgr + persisted usage counters, and reports any non-NFC
// filenames created out-of-band (STORAGE.md §7.5). Each account's usage is replaced only by a
// scan that no concurrent write overlapped. Known accounts whose root does not exist are set to 0.
func Reconcile(ctx context.Context, localStore *LocalStore, quotaMgr *QuotaManager, flusher func(context.Context) error, logger *slog.Logger) (*ReconcileReport, error) {
	if logger == nil {
		logger = slog.Default()
	}
	report := &ReconcileReport{
		AccountBytes: make(map[string]int64),
	}
	seen := make(map[string]bool)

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
			name := entry.Name()
			// Dot-prefixed names (e.g. .davd-purge-*) are internal and never storage roots.
			if !entry.IsDir() || validateRootID(dirName, name) != nil {
				continue
			}
			acctKey := keyPrefix + name
			seen[acctKey] = true
			rootPath := filepath.Join(base, name)

			var nonNFC []string
			scan := func() (int64, error) {
				total, paths, err := scanRootUsage(ctx, rootPath, path.Join(dirName, name))
				nonNFC = paths
				return total, err
			}
			var bytesUsed int64
			if quotaMgr != nil {
				bytesUsed, err = quotaMgr.reconcileAccount(acctKey, scan)
			} else {
				bytesUsed, err = scan()
			}
			if err != nil {
				logger.WarnContext(ctx, "reconcile root scan error", "root", rootPath, "error", err)
				continue
			}
			report.AccountBytes[acctKey] = bytesUsed
			report.TotalBytes += bytesUsed
			report.addNonNFC(nonNFC)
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

	if quotaMgr != nil {
		zeroMissingRoots(ctx, localStore, quotaMgr, seen, logger)
	}

	if flusher != nil {
		if err := flusher(ctx); err != nil {
			return report, fmt.Errorf("flush reconciled usage: %w", err)
		}
	}

	for _, p := range report.NonNFCPaths {
		logger.WarnContext(ctx, "non-NFC filename detected in storage during reconciliation", "path", p)
	}
	if omitted := report.NonNFCCount - len(report.NonNFCPaths); omitted > 0 {
		logger.WarnContext(ctx, "additional non-NFC filenames omitted from reconciliation log", "omitted", omitted)
	}
	lastReconcile.Store(&ReconcileStatus{At: time.Now().UTC(), NonNFCCount: report.NonNFCCount})
	audit.Log(ctx, logger, audit.EventReconcileCompleted,
		"users_scanned", report.UsersScanned,
		"shares_scanned", report.SharesScanned,
		"total_bytes", report.TotalBytes,
		"non_nfc_count", report.NonNFCCount,
	)
	return report, nil
}

// zeroMissingRoots sets known accounts whose storage root does not exist to 0 used bytes.
func zeroMissingRoots(ctx context.Context, localStore *LocalStore, quotaMgr *QuotaManager, seen map[string]bool, logger *slog.Logger) {
	for _, key := range quotaMgr.Keys() {
		if seen[key] {
			continue
		}
		var rootPath string
		if id, ok := strings.CutPrefix(key, "user:"); ok {
			rootPath = filepath.Join(localStore.DataDir(), UsersDirName, id)
		} else if name, ok := strings.CutPrefix(key, "share:"); ok {
			rootPath = filepath.Join(localStore.DataDir(), SharesDirName, name)
		} else {
			continue
		}
		if _, err := os.Lstat(rootPath); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if _, err := quotaMgr.reconcileAccount(key, func() (int64, error) {
			if _, err := os.Lstat(rootPath); !errors.Is(err, os.ErrNotExist) {
				return 0, fmt.Errorf("root %s appeared during reconciliation", rootPath)
			}
			return 0, nil
		}); err != nil {
			logger.WarnContext(ctx, "reconcile missing root skipped", "account", key, "error", err)
		}
	}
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
