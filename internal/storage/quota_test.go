package storage_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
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
