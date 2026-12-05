package storage_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/storage"
)

func TestDataDirLockExclusiveAndRelease(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	lock1, err := storage.AcquireDataDirLock(dir, "serve", "v1.0.0")
	if err != nil {
		t.Fatalf("first AcquireDataDirLock: %v", err)
	}

	// Lock file exists with mode 0600 and holder metadata.
	lockPath := filepath.Join(dir, storage.LockFilename)
	fi, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat davd.lock: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("davd.lock mode = %o, want 0600", fi.Mode().Perm())
	}

	// Second acquisition while held fails immediately with ErrDataDirLocked and holder info.
	lock2, err := storage.AcquireDataDirLock(dir, "migrate up", "v1.1.0")
	if !errors.Is(err, storage.ErrDataDirLocked) {
		if lock2 != nil {
			_ = lock2.Release()
		}
		t.Fatalf("second AcquireDataDirLock err = %v, want ErrDataDirLocked", err)
	}
	if !strings.Contains(err.Error(), `"command":"serve"`) {
		t.Errorf("lock error should include holder metadata, got %q", err.Error())
	}

	// Release is idempotent and allows subsequent acquisition.
	if err := lock1.Release(); err != nil {
		t.Fatalf("first Release: %v", err)
	}
	if err := lock1.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}

	lock3, err := storage.AcquireDataDirLock(dir, "migrate up", "v1.1.0")
	if err != nil {
		t.Fatalf("AcquireDataDirLock after Release: %v", err)
	}
	if err := lock3.Release(); err != nil {
		t.Fatalf("third Release: %v", err)
	}
}
