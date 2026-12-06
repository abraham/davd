package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/auth"
	"github.com/abraham/davd/internal/buildinfo"
	"github.com/abraham/davd/internal/storage"
	"github.com/abraham/davd/internal/store"
)

func runAdminRestore(ctx context.Context, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("davd admin restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultCfg, "path to YAML configuration file")
	keepExistingKey := fs.Bool("keep-existing-key", false, "allow restoring a backup that lacks davd.key while data_dir has an existing key")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(stderr, "usage: davd admin restore [--config PATH] [--keep-existing-key] <backup-dir>")
		return 2
	}
	backupDir := filepath.Clean(pos[0])

	cfg, err := loadAdminConfig(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "restore: %v\n", err)
		return 1
	}

	lock, err := storage.AcquireDataDirLock(cfg.DataDir, "restore", buildinfo.Version)
	if err != nil {
		fmt.Fprintf(stderr, "restore: %v\n", err)
		return 1
	}
	defer func() {
		if relErr := lock.Release(); relErr != nil {
			fmt.Fprintf(stderr, "release lock: %v\n", relErr)
		}
	}()

	srcDB := filepath.Join(backupDir, "davd.db")
	restoredStatus, err := store.VerifySQLiteIntegrity(ctx, srcDB)
	if err != nil {
		fmt.Fprintf(stderr, "restore: verify backup database: %v\n", err)
		return 1
	}

	// Validate cryptographic pairing of davd.key before touching data_dir.
	srcKeyPath := filepath.Join(backupDir, auth.MasterKeyFilename)
	dstKeyPath := filepath.Join(cfg.DataDir, auth.MasterKeyFilename)
	var (
		srcKeyBytes []byte
		hasSrcKey   bool
		keyChanged  bool
	)
	//nolint:gosec // srcKeyPath is joined from explicit CLI backupDir and fixed MasterKeyFilename
	if rawKey, readErr := os.ReadFile(srcKeyPath); readErr == nil {
		if _, deriveErr := auth.DeriveMasterKey(rawKey); deriveErr != nil {
			fmt.Fprintf(stderr, "restore: invalid backup master key %q: %v\n", srcKeyPath, deriveErr)
			return 1
		}
		srcKeyBytes = rawKey
		hasSrcKey = true
		//nolint:gosec // dstKeyPath is joined from validated cfg.DataDir and fixed MasterKeyFilename
		if existingKey, existErr := os.ReadFile(dstKeyPath); existErr == nil {
			keyChanged = !bytes.Equal(existingKey, srcKeyBytes)
		} else if errors.Is(existErr, os.ErrNotExist) {
			keyChanged = true
		} else {
			fmt.Fprintf(stderr, "restore: read existing master key %q: %v\n", dstKeyPath, existErr)
			return 1
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "restore: read backup master key %q: %v\n", srcKeyPath, readErr)
		return 1
	} else {
		// Backup has no davd.key; refuse if data_dir already has a key unless --keep-existing-key is set.
		if _, statErr := os.Stat(dstKeyPath); statErr == nil && !*keepExistingKey {
			fmt.Fprintf(stderr, "restore: backup %q is missing %s while %s exists; re-run with --keep-existing-key if you intentionally want to keep the current key\n",
				backupDir, auth.MasterKeyFilename, dstKeyPath)
			return 1
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "restore: stat existing master key %q: %v\n", dstKeyPath, statErr)
			return 1
		}
	}

	// The previous key belongs to the restored davd.key: restore it when the backup has
	// one, and remove a stale one otherwise, so the key pair never diverges.
	srcPrevKeyPath := filepath.Join(backupDir, auth.PreviousMasterKeyFilename)
	var (
		srcPrevKeyBytes []byte
		hasSrcPrevKey   bool
	)
	if hasSrcKey {
		//nolint:gosec // srcPrevKeyPath is joined from explicit CLI backupDir and fixed PreviousMasterKeyFilename
		if rawKey, readErr := os.ReadFile(srcPrevKeyPath); readErr == nil {
			if _, deriveErr := auth.DeriveMasterKey(rawKey); deriveErr != nil {
				fmt.Fprintf(stderr, "restore: invalid backup previous master key %q: %v\n", srcPrevKeyPath, deriveErr)
				return 1
			}
			srcPrevKeyBytes, hasSrcPrevKey = rawKey, true
		} else if !errors.Is(readErr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "restore: read backup previous master key %q: %v\n", srcPrevKeyPath, readErr)
			return 1
		}
	}

	// Validate optional davd.format file in backup.
	srcFormatPath := filepath.Join(backupDir, storage.FormatFilename)
	var (
		srcFormatBytes []byte
		hasSrcFormat   bool
	)
	if _, statErr := os.Stat(srcFormatPath); statErr == nil {
		if _, valErr := storage.ValidateFormatFile(srcFormatPath); valErr != nil {
			fmt.Fprintf(stderr, "restore: invalid backup format marker: %v\n", valErr)
			return 1
		}
		//nolint:gosec // srcFormatPath is validated above
		rawFmt, readErr := os.ReadFile(srcFormatPath)
		if readErr != nil {
			fmt.Fprintf(stderr, "restore: read backup format marker %q: %v\n", srcFormatPath, readErr)
			return 1
		}
		srcFormatBytes = rawFmt
		hasSrcFormat = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintf(stderr, "restore: stat backup format marker %q: %v\n", srcFormatPath, statErr)
		return 1
	}

	// Remove stale WAL/SHM files before installing the restored database so old WAL frames
	// can never be replayed onto the restored snapshot.
	dstDB := filepath.Join(cfg.DataDir, "davd.db")
	for _, sidecar := range []string{dstDB + "-wal", dstDB + "-shm"} {
		if err := os.Remove(sidecar); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "restore: remove stale SQLite sidecar %q: %v\n", sidecar, err)
			return 1
		}
	}

	if err := atomicCopyFile(srcDB, cfg.DataDir, dstDB, ".davd-restore-db-*", 0o600); err != nil {
		fmt.Fprintf(stderr, "restore: install davd.db: %v\n", err)
		return 1
	}
	if hasSrcKey {
		// Order matters for crash safety: drop the stale previous key, then install davd.key,
		// then the backup's previous key, each durably. An interrupted restore can leave a key
		// without its previous key, never a previous key paired with an unrelated davd.key.
		if _, err := auth.DropPreviousMasterKey(cfg.DataDir); err != nil {
			fmt.Fprintf(stderr, "restore: remove stale %s: %v\n", auth.PreviousMasterKeyFilename, err)
			return 1
		}
		if err := auth.WriteMasterKeyFile(cfg.DataDir, auth.MasterKeyFilename, srcKeyBytes); err != nil {
			fmt.Fprintf(stderr, "restore: install davd.key: %v\n", err)
			return 1
		}
		if hasSrcPrevKey {
			if err := auth.WriteMasterKeyFile(cfg.DataDir, auth.PreviousMasterKeyFilename, srcPrevKeyBytes); err != nil {
				fmt.Fprintf(stderr, "restore: install %s: %v\n", auth.PreviousMasterKeyFilename, err)
				return 1
			}
		}
	}
	if hasSrcFormat {
		dstFormatPath := filepath.Join(cfg.DataDir, storage.FormatFilename)
		if err := atomicWriteBytes(cfg.DataDir, dstFormatPath, ".davd-restore-format-*", srcFormatBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "restore: install davd.format: %v\n", err)
			return 1
		}
	}

	// Best-effort parent directory fsync.
	if d, err := os.Open(cfg.DataDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	auditLog := adminLogger(ctx, stderr)
	audit.Log(ctx, auditLog, audit.EventAdminRestore,
		"source", backupDir,
		"restored_schema_version", restoredStatus.CurrentVersion,
		"key_restored", hasSrcKey,
		"key_changed", keyChanged,
		"previous_key_restored", hasSrcPrevKey,
	)
	fmt.Fprintf(stdout, "restored backup from %s (schema v%d", backupDir, restoredStatus.CurrentVersion)
	if hasSrcKey {
		fmt.Fprint(stdout, ", davd.key")
	}
	if hasSrcPrevKey {
		fmt.Fprint(stdout, ", "+auth.PreviousMasterKeyFilename)
	}
	if hasSrcFormat {
		fmt.Fprint(stdout, ", davd.format")
	}
	fmt.Fprintln(stdout, ")")
	return 0
}

func atomicCopyFile(srcPath, destDir, dstPath, tmpPattern string, perm os.FileMode) error {
	//nolint:gosec // srcPath is a validated backup file path
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	tmpFile, err := os.CreateTemp(destDir, tmpPattern)
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := io.Copy(tmpFile, in); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func atomicWriteBytes(destDir, dstPath, tmpPattern string, data []byte, perm os.FileMode) error {
	tmpFile, err := os.CreateTemp(destDir, tmpPattern)
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
