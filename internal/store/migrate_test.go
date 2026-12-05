package store_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/abraham/davd/internal/store"
	"github.com/abraham/davd/migrations"
)

func subsetMigrationsFS(t *testing.T, maxVersion int) fs.FS {
	t.Helper()
	mfs := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		t.Fatalf("read migrations.FS: %v", err)
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".sql" {
			continue
		}
		var ver int
		if _, err := fmt.Sscanf(e.Name(), "%d_", &ver); err != nil {
			t.Fatalf("parse version %q: %v", e.Name(), err)
		}
		if ver <= maxVersion {
			data, err := fs.ReadFile(migrations.FS, e.Name())
			if err != nil {
				t.Fatalf("read %q: %v", e.Name(), err)
			}
			mfs[e.Name()] = &fstest.MapFile{Data: data}
			count++
		}
	}
	if count == 0 {
		t.Fatalf("no migrations found <= %d", maxVersion)
	}
	return mfs
}

func fileSHA256(t *testing.T, path string) [32]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return sha256.Sum256(raw)
}

func TestInspectSchemaZeroMutation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	target, err := store.TargetSchemaVersion()
	if err != nil {
		t.Fatalf("TargetSchemaVersion: %v", err)
	}
	if target < 3 {
		t.Fatalf("expected target schema >= 3, got %d", target)
	}

	t.Run("missing database does not create file", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		st, err := store.InspectSchema(ctx, dbPath)
		if err != nil {
			t.Fatalf("InspectSchema: %v", err)
		}
		if st.Exists || st.CurrentVersion != 0 || st.TargetVersion != target || st.PendingCount != int(target) {
			t.Fatalf("unexpected status: %+v", st)
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("InspectSchema created missing db file: stat err=%v", err)
		}
	})

	t.Run("zero-byte file fails closed", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
			t.Fatalf("write empty file: %v", err)
		}
		if _, err := store.InspectSchema(ctx, dbPath); !errors.Is(err, store.ErrDatabaseCorrupt) {
			t.Fatalf("InspectSchema empty err = %v, want ErrDatabaseCorrupt", err)
		}
		fi, _ := os.Stat(dbPath)
		if fi.Size() != 0 {
			t.Fatalf("empty file was mutated to size %d", fi.Size())
		}
	})

	t.Run("uninitialized non-empty sqlite fails without creating goose_db_version", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `CREATE TABLE unrelated (id INTEGER PRIMARY KEY)`); err != nil {
			t.Fatalf("create unrelated table: %v", err)
		}
		_ = rawDB.Close()
		before := fileSHA256(t, dbPath)

		if _, err := store.InspectSchema(ctx, dbPath); !errors.Is(err, store.ErrDatabaseUninitialized) {
			t.Fatalf("InspectSchema uninitialized err = %v, want ErrDatabaseUninitialized", err)
		}
		after := fileSHA256(t, dbPath)
		if before != after {
			t.Fatalf("InspectSchema mutated uninitialized database")
		}
	})

	t.Run("pending and newer-than-binary databases are not mutated even read-only", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 2))); err != nil {
			t.Fatalf("MigrateUp v2: %v", err)
		}
		before := fileSHA256(t, dbPath)
		if err := os.Chmod(dbPath, 0o400); err != nil {
			t.Fatalf("chmod 0400: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })

		// Inspect against full migrations (pending).
		stPending, err := store.InspectSchema(ctx, dbPath)
		if err != nil {
			t.Fatalf("InspectSchema pending: %v", err)
		}
		if !stPending.Exists || stPending.CurrentVersion != 2 || stPending.TargetVersion != target || stPending.PendingCount != int(target-2) {
			t.Fatalf("unexpected pending status: %+v", stPending)
		}

		// Inspect against v1 migrations (DB newer than binary).
		stNewer, err := store.InspectSchema(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 1)))
		if err != nil {
			t.Fatalf("InspectSchema newer: %v", err)
		}
		if !stNewer.IsNewerThanBinary() || stNewer.CurrentVersion != 2 || stNewer.TargetVersion != 1 || !slices.Equal(stNewer.UnknownVersions, []int64{2}) {
			t.Fatalf("unexpected newer status: %+v", stNewer)
		}

		after := fileSHA256(t, dbPath)
		if before != after {
			t.Fatalf("InspectSchema modified database bytes")
		}
	})

	t.Run("out-of-order gap detected", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `DELETE FROM goose_db_version WHERE version_id = 2`); err != nil {
			t.Fatalf("delete v2: %v", err)
		}
		_ = rawDB.Close()

		st, err := store.InspectSchema(ctx, dbPath)
		if err != nil {
			t.Fatalf("InspectSchema gap: %v", err)
		}
		if !st.HasInconsistentHistory() || !slices.Equal(st.MissingVersions, []int64{2}) {
			t.Fatalf("expected missing version [2], got %+v", st)
		}
	})
}

func TestOpenSQLiteModesAndFailClosedGuards(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("bootstrap fresh db and reopen cleanly", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		s1, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeBootstrap))
		if err != nil {
			t.Fatalf("OpenSQLite bootstrap: %v", err)
		}
		if !s1.Bootstrapped() {
			t.Errorf("expected Bootstrapped() == true on brand-new db")
		}
		_ = s1.Close()

		s2, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeBootstrap))
		if err != nil {
			t.Fatalf("OpenSQLite reopen: %v", err)
		}
		if s2.Bootstrapped() {
			t.Errorf("expected Bootstrapped() == false on existing db")
		}
		_ = s2.Close()
	})

	t.Run("strict rejects missing db", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict)); !errors.Is(err, store.ErrDatabaseNotFound) {
			t.Fatalf("OpenModeStrict missing err = %v, want ErrDatabaseNotFound", err)
		}
	})

	t.Run("bootstrap and strict refuse pending migrations without mutating db", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 1))); err != nil {
			t.Fatalf("MigrateUp v1: %v", err)
		}
		before := fileSHA256(t, dbPath)

		for _, mode := range []store.OpenMode{store.OpenModeBootstrap, store.OpenModeStrict} {
			_, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(mode))
			if !errors.Is(err, store.ErrMigrationRequired) {
				t.Fatalf("mode %d err = %v, want ErrMigrationRequired", mode, err)
			}
			mismatch, ok := errors.AsType[*store.SchemaMismatchError](err)
			if !ok || mismatch.CurrentVersion != 1 || mismatch.PendingMigrations < 2 {
				t.Fatalf("mode %d mismatch = %+v (ok=%t)", mode, mismatch, ok)
			}
		}

		after := fileSHA256(t, dbPath)
		if before != after {
			t.Fatalf("failed OpenSQLite mutated database")
		}
	})

	t.Run("all open modes and MigrateUp fail closed on newer db", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath); err != nil {
			t.Fatalf("MigrateUp full: %v", err)
		}
		before := fileSHA256(t, dbPath)
		oldFS := subsetMigrationsFS(t, 2)

		for _, mode := range []store.OpenMode{store.OpenModeBootstrap, store.OpenModeStrict, store.OpenModeMigrate} {
			if _, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(mode), store.WithMigrationsFS(oldFS)); !errors.Is(err, store.ErrSchemaNewerThanBinary) {
				t.Fatalf("mode %d newer err = %v, want ErrSchemaNewerThanBinary", mode, err)
			}
		}
		if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(oldFS)); !errors.Is(err, store.ErrSchemaNewerThanBinary) {
			t.Fatalf("MigrateUp newer err = %v, want ErrSchemaNewerThanBinary", err)
		}

		after := fileSHA256(t, dbPath)
		if before != after {
			t.Fatalf("newer-db rejection mutated database")
		}
	})

	t.Run("migrate mode upgrades outdated db cleanly", func(t *testing.T) {
		t.Parallel()
		dbPath := filepath.Join(t.TempDir(), "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 1))); err != nil {
			t.Fatalf("MigrateUp v1: %v", err)
		}

		s, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeMigrate))
		if err != nil {
			t.Fatalf("OpenModeMigrate: %v", err)
		}
		defer s.Close()

		if _, err := s.AuthEpoch(ctx); err != nil {
			t.Fatalf("AuthEpoch after OpenModeMigrate: %v", err)
		}
	})
}

func TestHistoricalUpgradeMatrix(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	target, err := store.TargetSchemaVersion()
	if err != nil {
		t.Fatalf("TargetSchemaVersion: %v", err)
	}

	for startVersion := 1; startVersion < int(target); startVersion++ {
		t.Run(fmt.Sprintf("v%d_to_v%d", startVersion, target), func(t *testing.T) {
			t.Parallel()
			dbPath := filepath.Join(t.TempDir(), "davd.db")
			if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, startVersion))); err != nil {
				t.Fatalf("seed v%d schema: %v", startVersion, err)
			}

			// Seed representative rows valid at startVersion.
			rawDB, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("open seeded db: %v", err)
			}
			now := time.Now().UTC().Unix()
			userID := store.CanonicalUserID("https://auth.example.com/", fmt.Sprintf("sub-v%d", startVersion))
			if _, err := rawDB.ExecContext(ctx, `
				INSERT INTO users (id, issuer, subject, display_name, email, used_bytes, created_at, last_seen_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			`, userID, "https://auth.example.com/", fmt.Sprintf("sub-v%d", startVersion), "Seed User", "seed@example.com", 4096, now, now); err != nil {
				t.Fatalf("seed user: %v", err)
			}
			if _, err := rawDB.ExecContext(ctx, `
				INSERT INTO app_tokens (key_id, user_id, name, secret_hash, read_only, path_prefix, expires_at, created_at)
				VALUES (?, ?, ?, ?, 0, '/home/Notes', ?, ?)
			`, "KeyIDSeed001", userID, "Legacy Laptop", []byte("hash-bytes"), now+86400, now); err != nil {
				t.Fatalf("seed app_token: %v", err)
			}
			if _, err := rawDB.ExecContext(ctx, `INSERT INTO shares (name, used_bytes) VALUES ('team', 1234)`); err != nil {
				t.Fatalf("seed share: %v", err)
			}
			_ = rawDB.Close()

			// Run forward migration to latest target.
			rep, err := store.MigrateUp(ctx, dbPath)
			if err != nil {
				t.Fatalf("MigrateUp v%d->v%d: %v", startVersion, target, err)
			}
			if rep.FromVersion != int64(startVersion) || rep.ToVersion != target || rep.AppliedCount != int(target)-startVersion {
				t.Fatalf("unexpected migration report: %+v", rep)
			}

			// Verify integrity and idempotency.
			if _, err := store.VerifySQLiteIntegrity(ctx, dbPath); err != nil {
				t.Fatalf("VerifySQLiteIntegrity: %v", err)
			}
			rep2, err := store.MigrateUp(ctx, dbPath)
			if err != nil {
				t.Fatalf("second MigrateUp: %v", err)
			}
			if rep2.AppliedCount != 0 {
				t.Fatalf("second MigrateUp applied %d migrations, want 0", rep2.AppliedCount)
			}

			// Open strictly with current store and verify seeded records survived intact.
			st, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict))
			if err != nil {
				t.Fatalf("OpenModeStrict after upgrade: %v", err)
			}
			defer st.Close()

			gotUser, err := st.GetUser(ctx, userID)
			if err != nil {
				t.Fatalf("GetUser: %v", err)
			}
			if gotUser.Email != "seed@example.com" || gotUser.UsedBytes != 4096 {
				t.Errorf("upgraded user mismatch: %+v", gotUser)
			}

			gotTok, err := st.GetAppToken(ctx, "KeyIDSeed001")
			if err != nil {
				t.Fatalf("GetAppToken: %v", err)
			}
			if gotTok.Kind != store.TokenKindAppPassword || gotTok.PathPrefix != "/home/Notes" {
				t.Errorf("upgraded token mismatch: %+v", gotTok)
			}

			gotShare, err := st.GetShare(ctx, "team")
			if err != nil {
				t.Fatalf("GetShare: %v", err)
			}
			if gotShare.UsedBytes != 1234 {
				t.Errorf("upgraded share mismatch: %+v", gotShare)
			}

			if _, err := st.AuthEpoch(ctx); err != nil {
				t.Fatalf("AuthEpoch: %v", err)
			}
		})
	}
}

func TestMigrateUpWithTransactionalGoMigration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "davd.db")

	if _, err := store.MigrateUp(ctx, dbPath); err != nil {
		t.Fatalf("initial MigrateUp: %v", err)
	}
	target, _ := store.TargetSchemaVersion()
	goVer := target + 1

	goMig := goose.NewGoMigration(
		goVer,
		&goose.GoFunc{
			RunTx: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO shares (name, used_bytes) VALUES ('from-go-migration', 42)`)
				return err
			},
		},
		nil,
	)

	rep, err := store.MigrateUp(ctx, dbPath, store.WithGoMigrations(goMig))
	if err != nil {
		t.Fatalf("MigrateUp with Go migration: %v", err)
	}
	if rep.FromVersion != target || rep.ToVersion != goVer || rep.AppliedCount != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	st, err := store.OpenSQLite(ctx, dbPath, store.WithOpenMode(store.OpenModeStrict), store.WithGoMigrations(goMig))
	if err != nil {
		t.Fatalf("OpenSQLite strict with Go migration: %v", err)
	}
	defer st.Close()

	sh, err := st.GetShare(ctx, "from-go-migration")
	if err != nil || sh.UsedBytes != 42 {
		t.Fatalf("expected row from Go migration, got (%+v, %v)", sh, err)
	}
}

func TestBackupSQLiteRawAndVerifyIntegrity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("active WAL database with open writer", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "davd.db")
		st, err := store.OpenSQLite(ctx, dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer st.Close()

		u, err := st.EnsureUser(ctx, store.UserIdentity{
			Issuer:      "https://auth.example.com/",
			Subject:     "wal-user",
			DisplayName: "WAL User",
			Email:       "wal@example.com",
		})
		if err != nil {
			t.Fatalf("EnsureUser: %v", err)
		}

		dest := filepath.Join(t.TempDir(), "davd.db")
		if err := store.BackupSQLiteRaw(ctx, dbPath, dest); err != nil {
			t.Fatalf("BackupSQLiteRaw on active WAL: %v", err)
		}

		// Backup file has 0600 permissions, passes integrity check, and contains the WAL write.
		fi, err := os.Stat(dest)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup stat = (%v, %v), want mode 0600", fi, err)
		}
		status, err := store.VerifySQLiteIntegrity(ctx, dest)
		if err != nil || !status.IsUpToDate() {
			t.Fatalf("VerifySQLiteIntegrity = (%+v, %v)", status, err)
		}
		restored, err := store.OpenSQLite(ctx, dest, store.WithOpenMode(store.OpenModeStrict))
		if err != nil {
			t.Fatalf("OpenSQLite backup: %v", err)
		}
		defer restored.Close()
		if _, err := restored.GetUser(ctx, u.ID); err != nil {
			t.Fatalf("GetUser from backup: %v", err)
		}
	})

	t.Run("outdated non-WAL database backed up without mutating source", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "davd.db")
		if _, err := store.MigrateUp(ctx, dbPath, store.WithMigrationsFS(subsetMigrationsFS(t, 1))); err != nil {
			t.Fatalf("MigrateUp v1: %v", err)
		}
		// Switch back to DELETE journal mode to verify BackupSQLiteRaw does NOT convert to WAL.
		rawDB, _ := sql.Open("sqlite", dbPath)
		_, _ = rawDB.ExecContext(ctx, `PRAGMA journal_mode=DELETE`)
		_ = rawDB.Close()

		before := fileSHA256(t, dbPath)
		dest := filepath.Join(t.TempDir(), "davd.db")
		if err := store.BackupSQLiteRaw(ctx, dbPath, dest); err != nil {
			t.Fatalf("BackupSQLiteRaw outdated: %v", err)
		}
		after := fileSHA256(t, dbPath)
		if before != after {
			t.Fatalf("BackupSQLiteRaw mutated source database")
		}

		// Backup preserves v1 schema without migrating.
		st, err := store.InspectSchema(ctx, dest)
		if err != nil {
			t.Fatalf("InspectSchema backup: %v", err)
		}
		if st.CurrentVersion != 1 {
			t.Errorf("backup CurrentVersion = %d, want 1", st.CurrentVersion)
		}
	})

	t.Run("corrupt file fails integrity check", func(t *testing.T) {
		t.Parallel()
		bad := filepath.Join(t.TempDir(), "bad.db")
		if err := os.WriteFile(bad, []byte("not a valid sqlite database"), 0o600); err != nil {
			t.Fatalf("write corrupt file: %v", err)
		}
		if _, err := store.VerifySQLiteIntegrity(ctx, bad); !errors.Is(err, store.ErrDatabaseCorrupt) {
			t.Fatalf("VerifySQLiteIntegrity corrupt err = %v, want ErrDatabaseCorrupt", err)
		}
	})
}
