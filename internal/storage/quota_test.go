package storage_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func TestQuotaConcurrentOverwritesSettleExactly(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	defer lfs.Close()

	qm := storage.NewQuotaManager(rootDir, nil)
	qm.ConfigureAccount("user:alice", 1<<20, nil)
	qfs := storage.NewQuotaFS(lfs, qm, "user:alice")

	ctx := t.Context()
	const workers = 8
	const rounds = 20

	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				size := 100 + ((w*rounds + i) % 500)
				u, err := qfs.StageWrite(ctx, "/contended.bin")
				if err != nil {
					t.Errorf("StageWrite: %v", err)
					return
				}
				if _, err := u.Write(bytes.Repeat([]byte("X"), size)); err != nil {
					_ = u.Close()
					t.Errorf("Write: %v", err)
					return
				}
				if _, _, err := u.Commit(ctx); err != nil {
					_ = u.Close()
					t.Errorf("Commit: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()

	// Measure actual file size on disk and verify QuotaManager settled to the exact byte!
	fi, err := os.Stat(filepath.Join(rootDir, "contended.bin"))
	if err != nil {
		t.Fatalf("stat contended.bin: %v", err)
	}
	if got := qm.Used("user:alice"); got != fi.Size() {
		t.Fatalf("quota Used = %d, actual disk size = %d (drift!)", got, fi.Size())
	}
	if got := qm.Reserved("user:alice"); got != 0 {
		t.Fatalf("quota Reserved = %d, want 0", got)
	}
}

func TestQuotaMidStreamOverflowAndOnePercentDiskFloor(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	defer lfs.Close()

	ctx := t.Context()
	qm := storage.NewQuotaManager(rootDir, nil)
	qm.ConfigureAccount("user:bob", 100, nil)
	qfs := storage.NewQuotaFS(lfs, qm, "user:bob")

	// Seed 40-byte file.
	u, err := qfs.StageWrite(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("StageWrite seed: %v", err)
	}
	_, _ = u.Write(bytes.Repeat([]byte("A"), 40))
	if _, _, err := u.Commit(ctx); err != nil {
		t.Fatalf("Commit seed: %v", err)
	}
	if got := qm.Used("user:bob"); got != 40 {
		t.Fatalf("Used after seed = %d, want 40", got)
	}

	// Attempt to write 70 bytes (40 used + 70 > 100 quota): must fail mid-stream and keep original intact!
	u2, err := qfs.StageWrite(ctx, "/doc.txt")
	if err != nil {
		t.Fatalf("StageWrite overflow: %v", err)
	}
	if _, err := u2.Write(bytes.Repeat([]byte("B"), 50)); err != nil {
		t.Fatalf("first chunk failed unexpectedly: %v", err)
	}
	if _, err := u2.Write(bytes.Repeat([]byte("C"), 20)); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("second chunk err = %v, want ErrQuotaExceeded", err)
	}
	_ = u2.Close()

	if got := qm.Reserved("user:bob"); got != 0 {
		t.Errorf("Reserved after abort = %d, want 0", got)
	}
	if got := qm.Used("user:bob"); got != 40 {
		t.Errorf("Used after abort = %d, want 40", got)
	}
	raw, _ := os.ReadFile(filepath.Join(rootDir, "doc.txt"))
	if !bytes.Equal(raw, bytes.Repeat([]byte("A"), 40)) {
		t.Errorf("original file corrupted after mid-stream quota overflow")
	}

	// RemoveAll credits freed bytes back to 0.
	if err := qfs.RemoveAll(ctx, "/doc.txt"); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if got := qm.Used("user:bob"); got != 0 {
		t.Errorf("Used after RemoveAll = %d, want 0", got)
	}

	// 1% free-space floor rejects writes even when user quota is unlimited (0)!
	lowDiskQM := storage.NewQuotaManager(rootDir, nil, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		return 500, 100_000, nil // 0.5% free (< 1% floor)
	}))
	lowDiskQM.ConfigureAccount("user:unlimited", 0, nil)
	if _, err := lowDiskQM.Reserve("user:unlimited", 10); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("low disk Reserve = %v, want ErrQuotaExceeded", err)
	}
}

func TestReconcileHealsDriftAndReportsNonNFC(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Write files out-of-band directly in users/alice and shares/team, including an NFD filename.
	aliceDir := filepath.Join(dataDir, "users", "alice")
	teamDir := filepath.Join(dataDir, "shares", "team")
	_ = os.MkdirAll(aliceDir, 0o700)
	_ = os.MkdirAll(teamDir, 0o700)

	_ = os.WriteFile(filepath.Join(aliceDir, "a.bin"), bytes.Repeat([]byte("1"), 1234), 0o600)
	nfdName := norm.NFD.String("cafe\u0301.txt")
	_ = os.WriteFile(filepath.Join(teamDir, nfdName), bytes.Repeat([]byte("2"), 500), 0o600)
	// Also write a file inside .davd-tmp which MUST be excluded from quota accounting.
	_ = os.MkdirAll(filepath.Join(aliceDir, storage.StagingDirName), 0o700)
	_ = os.WriteFile(filepath.Join(aliceDir, storage.StagingDirName, "ignored.tmp"), bytes.Repeat([]byte("9"), 9999), 0o600)

	qm := storage.NewQuotaManager(dataDir, nil)
	wrong := int64(999999)
	qm.ConfigureAccount("user:alice", 0, &wrong)

	report, err := storage.Reconcile(t.Context(), localStore, qm, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if report.UsersScanned != 1 || report.SharesScanned != 1 {
		t.Errorf("scanned = (%d users, %d shares), want (1, 1)", report.UsersScanned, report.SharesScanned)
	}
	if got := qm.Used("user:alice"); got != 1234 {
		t.Errorf("reconciled user:alice = %d, want 1234", got)
	}
	if got := qm.Used("share:team"); got != 500 {
		t.Errorf("reconciled share:team = %d, want 500", got)
	}
	// On macOS APFS, filenames created as NFD are preserved as NFD (or normalized on HFS+);
	// check non-NFC detection if the OS preserved NFD on disk.
	entries, _ := os.ReadDir(teamDir)
	for _, e := range entries {
		if !norm.NFC.IsNormalString(e.Name()) && len(report.NonNFCPaths) == 0 {
			t.Errorf("expected Reconcile to report non-NFC path %q", e.Name())
		}
	}
	_ = fmt.Sprintf("%v", report.NonNFCPaths)
}

func TestPurgeExpiredDeletedUsers30DayRetention(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer db.Close()

	now := time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)

	// User 1: deleted 31 days ago -> MUST be purged (home dir + DB row + tokens).
	uOld, _ := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "old-del"})
	_ = db.MarkUserDeleted(ctx, uOld.ID, now.Add(-31*24*time.Hour))
	oldHome := filepath.Join(dataDir, "users", uOld.ID)
	_ = os.MkdirAll(oldHome, 0o700)
	_ = os.WriteFile(filepath.Join(oldHome, "secret.txt"), []byte("bye"), 0o600)

	// User 2: deleted 15 days ago -> MUST be retained (< 30-day retention).
	uRecent, _ := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "recent-del"})
	_ = db.MarkUserDeleted(ctx, uRecent.ID, now.Add(-15*24*time.Hour))
	recentHome := filepath.Join(dataDir, "users", uRecent.ID)
	_ = os.MkdirAll(recentHome, 0o700)
	_ = os.WriteFile(filepath.Join(recentHome, "keep.txt"), []byte("stay"), 0o600)

	qm := storage.NewQuotaManager(dataDir, db)
	purged, err := storage.PurgeExpiredDeletedUsers(ctx, localStore, db, qm, now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("PurgeExpiredDeletedUsers: %v", err)
	}
	if purged != 1 {
		t.Fatalf("purged = %d, want 1", purged)
	}

	// Old user's home dir and DB row must be gone.
	if _, err := os.Stat(oldHome); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected old user home dir removed, stat err = %v", err)
	}
	if _, err := db.GetUser(ctx, uOld.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expected old user row purged, err = %v", err)
	}

	// Recent deleted user must still exist for restoration.
	if _, err := os.Stat(filepath.Join(recentHome, "keep.txt")); err != nil {
		t.Errorf("recent deleted user's files were prematurely removed: %v", err)
	}
	if _, err := db.GetUser(ctx, uRecent.ID); err != nil {
		t.Errorf("recent deleted user row was prematurely purged: %v", err)
	}
}

func TestQuotaRenameOverFileReleasesReplacedBytes(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	defer lfs.Close()

	qm := storage.NewQuotaManager(rootDir, nil)
	qm.ConfigureAccount("user:alice", 1<<20, nil)
	qfs := storage.NewQuotaFS(lfs, qm, "user:alice")
	ctx := t.Context()

	put := func(name string, size int) {
		t.Helper()
		u, err := qfs.StageWrite(ctx, name)
		if err != nil {
			t.Fatalf("StageWrite %s: %v", name, err)
		}
		if _, err := u.Write(bytes.Repeat([]byte("X"), size)); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
		if _, _, err := u.Commit(ctx); err != nil {
			t.Fatalf("Commit %s: %v", name, err)
		}
	}
	put("/src.bin", 10)
	put("/dst.bin", 20)

	if err := qfs.Rename(ctx, "/src.bin", "/dst.bin"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if got := qm.Used("user:alice"); got != 10 {
		t.Fatalf("quota Used after rename over file = %d, want 10", got)
	}
}

func TestQuotaAvailableHonorsLimitAndDiskFloor(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	disk := func(free uint64) storage.DiskSpaceFunc {
		return func(string) (uint64, uint64, error) { return free, 10_000, nil }
	}

	qm := storage.NewQuotaManager(rootDir, nil, storage.WithDiskSpaceFunc(disk(5_000)))
	qm.ConfigureAccount("user:alice", 1_000, nil)
	qm.AddUsed("user:alice", 100)
	if got := qm.Available("user:alice"); got != 900 {
		t.Errorf("Available with quota below disk = %d, want 900", got)
	}

	// 500 free minus the 1% floor (100) leaves 400, below the remaining quota.
	tight := storage.NewQuotaManager(rootDir, nil, storage.WithDiskSpaceFunc(disk(500)))
	tight.ConfigureAccount("user:alice", 1_000, nil)
	if got := tight.Available("user:alice"); got != 400 {
		t.Errorf("Available with disk below quota = %d, want 400", got)
	}

	unknown := storage.NewQuotaManager(rootDir, nil, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		return 0, 0, errors.New("statfs unsupported")
	}))
	if got := unknown.Available("user:bob"); got != -1 {
		t.Errorf("Available with no limit and no disk info = %d, want -1", got)
	}
}

func newQuotaTestFS(t *testing.T, opts ...storage.QuotaOption) (*storage.LocalFS, *storage.QuotaManager, string) {
	t.Helper()
	rootDir := t.TempDir()
	lfs, err := storage.OpenLocalFS(rootDir)
	if err != nil {
		t.Fatalf("OpenLocalFS: %v", err)
	}
	t.Cleanup(func() { _ = lfs.Close() })
	return lfs, storage.NewQuotaManager(rootDir, nil, opts...), rootDir
}

func TestQuotaChunkedGrowthStepsAndExactFallback(t *testing.T) {
	t.Parallel()
	var statfsCalls atomic.Int64
	lfs, qm, _ := newQuotaTestFS(t, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		statfsCalls.Add(1)
		return 1 << 40, 1 << 41, nil
	}))
	ctx := t.Context()

	qfs := storage.NewQuotaFS(lfs, qm, "user:big")
	u, err := qfs.StageWrite(ctx, "/big.bin")
	if err != nil {
		t.Fatalf("StageWrite: %v", err)
	}
	chunk := make([]byte, 64<<10)
	const total = 20 << 20
	statfsCalls.Store(0)
	for written := 0; written < total; written += len(chunk) {
		if _, err := u.Write(chunk); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	// One growth per 8 MiB step, not one per 64 KiB chunk.
	if got := statfsCalls.Load(); got > total/storage.QuotaGrowStep+1 {
		t.Errorf("statfs calls for %d chunked bytes = %d, want <= %d", total, got, total/storage.QuotaGrowStep+1)
	}
	if _, _, err := u.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	_ = u.Close()
	if got := qm.Used("user:big"); got != total {
		t.Errorf("Used = %d, want %d", got, total)
	}

	// A full step would exceed a tiny quota, but the exact deficit fits and must succeed.
	qm.ConfigureAccount("user:small", 100, nil)
	small := storage.NewQuotaFS(lfs, qm, "user:small")
	u2, err := small.StageWrite(ctx, "/small.bin")
	if err != nil {
		t.Fatalf("StageWrite small: %v", err)
	}
	defer u2.Close()
	if _, err := u2.Write(bytes.Repeat([]byte("s"), 60)); err != nil {
		t.Fatalf("Write within quota after step fallback: %v", err)
	}
}

func TestDiskFloorCountsPendingReservationsAcrossAccounts(t *testing.T) {
	t.Parallel()
	// 2,000 free of 10,000 total: 1,900 bytes above the 1% floor.
	_, qm, _ := newQuotaTestFS(t, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		return 2_000, 10_000, nil
	}))

	resA, err := qm.Reserve("user:a", 1_000)
	if err != nil {
		t.Fatalf("Reserve a: %v", err)
	}
	if _, err := qm.Reserve("user:b", 1_000); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("Reserve b while a is pending = %v, want ErrQuotaExceeded", err)
	}
	if got := qm.Available("user:b"); got != 900 {
		t.Errorf("Available(b) with a pending = %d, want 900", got)
	}
	resA.Release()
	if got := qm.Pending(); got != 0 {
		t.Errorf("Pending after release = %d, want 0", got)
	}
	resB, err := qm.Reserve("user:b", 1_000)
	if err != nil {
		t.Fatalf("Reserve b after a released: %v", err)
	}
	resB.Release()
}

func TestInodeFloorRejectsEntryCreation(t *testing.T) {
	t.Parallel()
	var free atomic.Uint64
	free.Store(5)
	lfs, qm, _ := newQuotaTestFS(t, storage.WithInodeFunc(func(string) (uint64, uint64, error) {
		return free.Load(), 1_000, nil
	}))
	ctx := t.Context()
	qfs := storage.NewQuotaFS(lfs, qm, "user:a")

	if u, err := qfs.StageWrite(ctx, "/f.txt"); !errors.Is(err, storage.ErrQuotaExceeded) {
		if u != nil {
			_ = u.Close()
		}
		t.Errorf("StageWrite below inode floor = %v, want ErrQuotaExceeded", err)
	}
	if err := qfs.Mkdir(ctx, "/d"); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Errorf("Mkdir below inode floor = %v, want ErrQuotaExceeded", err)
	}

	free.Store(500)
	if err := qfs.Mkdir(ctx, "/d"); err != nil {
		t.Errorf("Mkdir above inode floor: %v", err)
	}
}

func TestQuotaRemoveAllCreditsExactlyOnPartialFailure(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	lfs, qm, rootDir := newQuotaTestFS(t)
	ctx := t.Context()
	qfs := storage.NewQuotaFS(lfs, qm, "user:a")

	for _, d := range []string{"/tree", "/tree/locked"} {
		if err := qfs.Mkdir(ctx, d); err != nil {
			t.Fatalf("Mkdir %s: %v", d, err)
		}
	}
	for name, size := range map[string]int{"/tree/a.bin": 10, "/tree/b.bin": 20, "/tree/locked/c.bin": 40} {
		u, err := qfs.StageWrite(ctx, name)
		if err != nil {
			t.Fatalf("StageWrite %s: %v", name, err)
		}
		_, _ = u.Write(bytes.Repeat([]byte("x"), size))
		if _, _, err := u.Commit(ctx); err != nil {
			t.Fatalf("Commit %s: %v", name, err)
		}
		_ = u.Close()
	}
	lockedDir := filepath.Join(rootDir, "tree", "locked")
	if err := os.Chmod(lockedDir, 0o500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o700) })

	if err := qfs.RemoveAll(ctx, "/tree"); err == nil {
		t.Fatal("RemoveAll with an undeletable member = nil, want error")
	}
	var remaining int64
	_ = filepath.WalkDir(rootDir, func(_ string, d os.DirEntry, _ error) error {
		if d != nil && d.Type().IsRegular() {
			fi, _ := d.Info()
			remaining += fi.Size()
		}
		return nil
	})
	if got := qm.Used("user:a"); got != remaining {
		t.Errorf("Used after partial RemoveAll = %d, want %d bytes still on disk", got, remaining)
	}
}

// postRenameFailFS simulates a parent-directory fsync failure after a successful rename.
type postRenameFailFS struct {
	*storage.LocalFS
}

type postRenameFailUpload struct {
	storage.StagedUpload
}

func (f postRenameFailFS) StageWrite(ctx context.Context, name string) (storage.StagedUpload, error) {
	u, err := f.LocalFS.StageWrite(ctx, name)
	if err != nil {
		return nil, err
	}
	return postRenameFailUpload{u}, nil
}

func (u postRenameFailUpload) Commit(ctx context.Context) (*storage.FileInfo, bool, error) {
	fi, existed, err := u.StagedUpload.Commit(ctx)
	if err != nil {
		return fi, existed, err
	}
	return fi, existed, errors.New("fsync parent directory: input/output error")
}

func TestQuotaSettlesVisibleBytesWhenCommitFailsAfterRename(t *testing.T) {
	t.Parallel()
	lfs, qm, _ := newQuotaTestFS(t)
	ctx := t.Context()
	qfs := storage.NewQuotaFS(postRenameFailFS{lfs}, qm, "user:a")

	u, err := qfs.StageWrite(ctx, "/f.bin")
	if err != nil {
		t.Fatalf("StageWrite: %v", err)
	}
	defer u.Close()
	_, _ = u.Write(bytes.Repeat([]byte("x"), 30))
	if _, _, err := u.Commit(ctx); err == nil {
		t.Fatal("Commit = nil, want the post-rename failure")
	}
	if got := qm.Used("user:a"); got != 30 {
		t.Errorf("Used after post-rename failure = %d, want 30 visible bytes", got)
	}
}

func TestReconcileRetriesScansRacedByCommits(t *testing.T) {
	t.Parallel()
	lfs, qm, rootDir := newQuotaTestFS(t)
	ctx := t.Context()
	qfs := storage.NewQuotaFS(lfs, qm, "user:a")

	put := func(name string) {
		t.Helper()
		u, err := qfs.StageWrite(ctx, name)
		if err != nil {
			t.Fatalf("StageWrite: %v", err)
		}
		defer u.Close()
		_, _ = u.Write(bytes.Repeat([]byte("x"), 10))
		if _, _, err := u.Commit(ctx); err != nil {
			t.Fatalf("Commit: %v", err)
		}
	}
	diskBytes := func() int64 {
		var total int64
		entries, _ := os.ReadDir(rootDir)
		for _, e := range entries {
			if e.Type().IsRegular() {
				fi, _ := e.Info()
				total += fi.Size()
			}
		}
		return total
	}

	// Each optimistic scan is raced by a commit, so its total is stale by the time it would
	// be applied; the final scan holds the commit lock and must be exact.
	scans := 0
	got, err := qm.ReconcileAccountForTest("user:a", func() (int64, error) {
		scans++
		total := diskBytes()
		if scans <= 3 {
			put(fmt.Sprintf("/f%d.bin", scans))
		}
		return total, nil
	})
	if err != nil {
		t.Fatalf("reconcileAccount: %v", err)
	}
	if scans != 4 {
		t.Errorf("scans = %d, want 3 raced optimistic scans + 1 locked scan", scans)
	}
	if want := diskBytes(); got != want || qm.Used("user:a") != want {
		t.Errorf("reconciled = %d, Used = %d, want %d on disk", got, qm.Used("user:a"), want)
	}
}

func TestReconcileZeroesMissingRootsAndCapsNonNFC(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	qm := storage.NewQuotaManager(dataDir, nil)
	stale := int64(500)
	qm.ConfigureAccount("user:ghost", 0, &stale)

	teamDir := filepath.Join(dataDir, "shares", "team")
	if err := os.MkdirAll(teamDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	const nonNFC = storage.MaxReportedNonNFC + 5
	for i := range nonNFC {
		_ = os.WriteFile(filepath.Join(teamDir, norm.NFD.String(fmt.Sprintf("cafe\u0301-%d", i))), nil, 0o600)
	}

	report, err := storage.Reconcile(t.Context(), localStore, qm, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := qm.Used("user:ghost"); got != 0 {
		t.Errorf("Used for account without a root = %d, want 0", got)
	}
	entries, _ := os.ReadDir(teamDir)
	if len(entries) == 0 || norm.NFC.IsNormalString(entries[0].Name()) {
		t.Skip("filesystem normalizes filenames; non-NFC cap not observable")
	}
	if report.NonNFCCount != nonNFC || len(report.NonNFCPaths) != storage.MaxReportedNonNFC {
		t.Errorf("non-NFC report = (count %d, %d paths), want (%d, %d)",
			report.NonNFCCount, len(report.NonNFCPaths), nonNFC, storage.MaxReportedNonNFC)
	}
}

// reenablingStore re-enables the user just before the conditional purge, simulating
// `davd admin users enable` racing the retention purger.
type reenablingStore struct {
	*store.SQLiteStore
}

func (s reenablingStore) PurgeDeletedUser(ctx context.Context, userID string, cutoff time.Time) (bool, error) {
	if err := s.SetUserDisabled(ctx, userID, false); err != nil {
		return false, err
	}
	return s.SQLiteStore.PurgeDeletedUser(ctx, userID, cutoff)
}

func TestPurgeRaceWithReenableAndCrashRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dataDir := t.TempDir()
	localStore := storage.NewLocalStore(dataDir)
	if _, err := localStore.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer db.Close()
	now := time.Date(2026, 11, 29, 21, 0, 0, 0, time.UTC)
	usersDir := filepath.Join(dataDir, "users")
	logger := slog.New(slog.DiscardHandler)

	newDeleted := func(subject string) *store.User {
		u, err := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: subject})
		if err != nil {
			t.Fatalf("EnsureUser: %v", err)
		}
		if err := db.MarkUserDeleted(ctx, u.ID, now.Add(-31*24*time.Hour)); err != nil {
			t.Fatalf("MarkUserDeleted: %v", err)
		}
		return u
	}

	// A re-enable racing the purge keeps the row and restores the home.
	raced := newDeleted("raced")
	racedHome := filepath.Join(usersDir, raced.ID)
	_ = os.MkdirAll(racedHome, 0o700)
	_ = os.WriteFile(filepath.Join(racedHome, "keep.txt"), []byte("keep"), 0o600)
	qm := storage.NewQuotaManager(dataDir, db)
	purged, err := storage.PurgeExpiredDeletedUsers(ctx, localStore, reenablingStore{db}, qm, now, logger)
	if err != nil || purged != 0 {
		t.Fatalf("purge racing re-enable = (%d, %v), want (0, nil)", purged, err)
	}
	if data, err := os.ReadFile(filepath.Join(racedHome, "keep.txt")); err != nil || string(data) != "keep" {
		t.Errorf("re-enabled user's home not restored: %q, %v", data, err)
	}

	// Crash recovery: trash for a purged row is removed, trash for a re-enabled user is
	// restored, and trash for a still-deleted user is finished by the purge.
	gone := filepath.Join(usersDir, ".davd-purge-"+strings.Repeat("a", 64))
	_ = os.MkdirAll(gone, 0o700)
	revived, _ := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "revived"})
	revivedTrash := filepath.Join(usersDir, ".davd-purge-"+revived.ID)
	_ = os.MkdirAll(revivedTrash, 0o700)
	_ = os.WriteFile(filepath.Join(revivedTrash, "back.txt"), []byte("back"), 0o600)
	pending := newDeleted("pending")
	pendingTrash := filepath.Join(usersDir, ".davd-purge-"+pending.ID)
	_ = os.MkdirAll(pendingTrash, 0o700)
	qm.ConfigureAccount("user:"+pending.ID, 0, nil)

	purged, err = storage.PurgeExpiredDeletedUsers(ctx, localStore, db, qm, now, logger)
	if err != nil || purged != 1 {
		t.Fatalf("recovery purge = (%d, %v), want (1, nil)", purged, err)
	}
	for _, p := range []string{gone, revivedTrash, pendingTrash} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived recovery: %v", filepath.Base(p), err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(usersDir, revived.ID, "back.txt")); err != nil || string(data) != "back" {
		t.Errorf("re-enabled user's interrupted purge not restored: %q, %v", data, err)
	}
	if _, err := db.GetUser(ctx, pending.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("pending user row = %v, want purged", err)
	}
	if slices.Contains(qm.Keys(), "user:"+pending.ID) {
		t.Error("purged account still tracked by QuotaManager")
	}
}

func TestQuotaLimitWatcherReloadsOverrides(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dataDir := t.TempDir()
	db, err := store.OpenSQLite(ctx, filepath.Join(dataDir, "davd.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer db.Close()
	u, _ := db.EnsureUser(ctx, store.UserIdentity{Issuer: "https://auth.example.com/", Subject: "q"})

	qm := storage.NewQuotaManager(dataDir, nil)
	w := storage.NewQuotaLimitWatcher(db, qm, 1_000, slog.New(slog.DiscardHandler))
	w.Poll(ctx)
	if got := qm.Limit("user:" + u.ID); got != 1_000 {
		t.Fatalf("Limit without override = %d, want default 1000", got)
	}
	override := int64(50)
	if err := db.SetUserQuota(ctx, u.ID, &override); err != nil {
		t.Fatalf("SetUserQuota: %v", err)
	}
	w.Poll(ctx)
	if got := qm.Limit("user:" + u.ID); got != 50 {
		t.Errorf("Limit after override change = %d, want 50", got)
	}
}

func TestDiskFloorCheckAndReserveAreAtomic(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int64
	_, qm, _ := newQuotaTestFS(t, storage.WithDiskSpaceFunc(func(string) (uint64, uint64, error) {
		// Hold the first floor check open so a second reservation races it.
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return 1_600, 10_000, nil // 1,500 bytes above the 1% floor
	}))

	results := make(chan error, 2)
	go func() { _, err := qm.Reserve("user:a", 1_000); results <- err }()
	<-entered
	go func() { _, err := qm.Reserve("user:b", 1_000); results <- err }()
	// Hold the first check open until the second Reserve is provably racing it:
	// parked on the floor lock (correct) or inside the floor check (broken).
	deadline := time.Now().Add(10 * time.Second)
	for calls.Load() < 2 && !goroutineBlockedIn("sync.Mutex.Lock", "storage.(*QuotaManager).Reserve") {
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("second Reserve never reached the disk floor check")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)

	var ok int
	for range 2 {
		if err := <-results; err == nil {
			ok++
		} else if !errors.Is(err, storage.ErrQuotaExceeded) {
			t.Fatalf("Reserve: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d of 2 racing 1,000-byte reservations passed a 1,500-byte floor margin, want 1", ok)
	}
}

// notDurableRenameFS simulates a rename that took effect but whose parent fsync failed.
type notDurableRenameFS struct {
	*storage.LocalFS
}

func (f notDurableRenameFS) Rename(ctx context.Context, oldName, newName string) error {
	if err := f.LocalFS.Rename(ctx, oldName, newName); err != nil {
		return err
	}
	return fmt.Errorf("%w: fsync: input/output error", storage.ErrNotDurable)
}

func TestQuotaRenameCreditsReplacedBytesWhenNotDurable(t *testing.T) {
	t.Parallel()
	lfs, qm, _ := newQuotaTestFS(t)
	ctx := t.Context()
	put := storage.NewQuotaFS(lfs, qm, "user:a")
	for name, size := range map[string]int{"/src.bin": 10, "/dst.bin": 20} {
		u, err := put.StageWrite(ctx, name)
		if err != nil {
			t.Fatalf("StageWrite: %v", err)
		}
		_, _ = u.Write(bytes.Repeat([]byte("x"), size))
		if _, _, err := u.Commit(ctx); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		_ = u.Close()
	}

	qfs := storage.NewQuotaFS(notDurableRenameFS{lfs}, qm, "user:a")
	if err := qfs.Rename(ctx, "/src.bin", "/dst.bin"); !errors.Is(err, storage.ErrNotDurable) {
		t.Fatalf("Rename = %v, want ErrNotDurable", err)
	}
	if got := qm.Used("user:a"); got != 10 {
		t.Errorf("Used after not-durable rename over a file = %d, want 10 visible bytes", got)
	}
}

// goroutineBlockedIn reports whether any goroutine is parked with wait reason
// reason (e.g. "sync.Mutex.Lock") while frame is on its stack.
func goroutineBlockedIn(reason, frame string) bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(g, "["+reason) && strings.Contains(g, frame) {
			return true
		}
	}
	return false
}
