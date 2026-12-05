package storage_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/abraham/davd/internal/storage"
)

func TestInspectWriteAndMigrateFormat(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing davd.format defaults to v1 without creating the file.
	st, err := storage.InspectFormat(dir)
	if err != nil {
		t.Fatalf("InspectFormat missing: %v", err)
	}
	if st.Exists || st.Version != storage.CurrentFormatVersion || st.Target != storage.CurrentFormatVersion {
		t.Fatalf("InspectFormat missing = %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, storage.FormatFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("InspectFormat must not create davd.format, stat err = %v", err)
	}

	// MigrateFormat writes davd.format atomically with mode 0600.
	fromV, toV, changed, err := storage.MigrateFormat(t.Context(), dir)
	if err != nil {
		t.Fatalf("MigrateFormat first: %v", err)
	}
	if fromV != 1 || toV != storage.CurrentFormatVersion || !changed {
		t.Errorf("MigrateFormat first = (%d, %d, %t), want (1, %d, true)", fromV, toV, changed, storage.CurrentFormatVersion)
	}
	fi, err := os.Stat(filepath.Join(dir, storage.FormatFilename))
	if err != nil {
		t.Fatalf("stat davd.format: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("davd.format mode = %o, want 0600", fi.Mode().Perm())
	}

	// Second MigrateFormat is a no-op.
	fromV, toV, changed, err = storage.MigrateFormat(t.Context(), dir)
	if err != nil {
		t.Fatalf("MigrateFormat second: %v", err)
	}
	if fromV != storage.CurrentFormatVersion || toV != storage.CurrentFormatVersion || changed {
		t.Errorf("MigrateFormat second = (%d, %d, %t), want no-op", fromV, toV, changed)
	}

	// Newer format version fails closed.
	if err := storage.WriteFormat(dir, storage.CurrentFormatVersion+1); err != nil {
		t.Fatalf("WriteFormat newer: %v", err)
	}
	stNew, err := storage.InspectFormat(dir)
	if err != nil {
		t.Fatalf("InspectFormat newer: %v", err)
	}
	if !stNew.Exists || stNew.Version != storage.CurrentFormatVersion+1 {
		t.Errorf("InspectFormat newer = %+v", stNew)
	}
	if _, _, _, err := storage.MigrateFormat(t.Context(), dir); !errors.Is(err, storage.ErrFormatTooNew) {
		t.Errorf("MigrateFormat newer err = %v, want ErrFormatTooNew", err)
	}

	// Invalid JSON fails with ErrFormatInvalid.
	if err := os.WriteFile(filepath.Join(dir, storage.FormatFilename), []byte(`{"version":0}`), 0o600); err != nil {
		t.Fatalf("write invalid format: %v", err)
	}
	if _, err := storage.InspectFormat(dir); !errors.Is(err, storage.ErrFormatInvalid) {
		t.Errorf("InspectFormat version 0 err = %v, want ErrFormatInvalid", err)
	}
}
