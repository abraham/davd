package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// FormatFilename stores the on-disk storage layout and xattr format version inside data_dir.
	FormatFilename = "davd.format"
	// CurrentFormatVersion is the POSIX layout and xattr schema version supported by this binary.
	CurrentFormatVersion = 1
)

var (
	// ErrFormatTooNew is returned when davd.format reports a version newer than CurrentFormatVersion.
	ErrFormatTooNew = errors.New("storage: storage format is newer than this davd binary")
	// ErrFormatInvalid is returned when davd.format cannot be parsed or has an invalid version.
	ErrFormatInvalid = errors.New("storage: invalid storage format marker")
)

type formatDocument struct {
	Version int `json:"version"`
}

// FormatStatus describes the on-disk storage format relative to the running binary.
type FormatStatus struct {
	Exists  bool
	Version int
	Target  int
}

// InspectFormat reads <dataDir>/davd.format without mutating dataDir.
// When davd.format does not yet exist, Exists is false and Version defaults to 1.
func InspectFormat(dataDir string) (FormatStatus, error) {
	formatPath := filepath.Join(filepath.Clean(dataDir), FormatFilename)
	version, exists, err := readFormatFile(formatPath)
	if err != nil {
		return FormatStatus{}, err
	}
	if !exists {
		return FormatStatus{
			Exists:  false,
			Version: CurrentFormatVersion,
			Target:  CurrentFormatVersion,
		}, nil
	}
	return FormatStatus{
		Exists:  true,
		Version: version,
		Target:  CurrentFormatVersion,
	}, nil
}

// ValidateFormatFile parses and validates a standalone davd.format file (e.g., in a backup directory).
func ValidateFormatFile(path string) (int, error) {
	version, exists, err := readFormatFile(path)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: %q does not exist", ErrFormatInvalid, path)
	}
	return version, nil
}

func readFormatFile(path string) (version int, exists bool, err error) {
	//nolint:gosec // path is a validated format marker path under data_dir or backup dir
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("read storage format %q: %w", path, err)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc formatDocument
	if err := dec.Decode(&doc); err != nil {
		return 0, true, fmt.Errorf("%w (%q): %w", ErrFormatInvalid, path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return 0, true, fmt.Errorf("%w (%q): unexpected trailing data", ErrFormatInvalid, path)
	}
	if doc.Version < 1 {
		return 0, true, fmt.Errorf("%w (%q): version must be >= 1 (got %d)", ErrFormatInvalid, path, doc.Version)
	}
	return doc.Version, true, nil
}

// WriteFormat atomically writes <dataDir>/davd.format with mode 0600 and fsyncs the file and directory.
func WriteFormat(dataDir string, version int) error {
	if version < 1 {
		return fmt.Errorf("%w: version must be >= 1 (got %d)", ErrFormatInvalid, version)
	}
	cleanDir := filepath.Clean(dataDir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return fmt.Errorf("create data_dir %q: %w", cleanDir, err)
	}

	data, err := json.Marshal(formatDocument{Version: version})
	if err != nil {
		return fmt.Errorf("encode storage format: %w", err)
	}
	data = append(data, '\n')

	targetPath := filepath.Join(cleanDir, FormatFilename)
	return atomicWriteFile(cleanDir, targetPath, ".davd-format-*", data, 0o600)
}

// MigrateFormat validates <dataDir>/davd.format, executes any pending idempotent offline
// storage-format migrations, and atomically writes davd.format only after completion.
func MigrateFormat(ctx context.Context, dataDir string) (fromVersion, toVersion int, changed bool, err error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, false, err
	}
	status, err := InspectFormat(dataDir)
	if err != nil {
		return 0, 0, false, err
	}
	if status.Version > status.Target {
		return status.Version, status.Target, false, fmt.Errorf(
			"%w (on-disk v%d, binary supports v%d)",
			ErrFormatTooNew, status.Version, status.Target,
		)
	}
	if status.Exists && status.Version == status.Target {
		return status.Version, status.Target, false, nil
	}

	// Future breaking filesystem/xattr migrations run sequentially here (v -> v+1) and
	// must be idempotent and resumable before davd.format is atomically updated.
	if err := WriteFormat(dataDir, status.Target); err != nil {
		return status.Version, status.Target, false, err
	}
	return status.Version, status.Target, true, nil
}

func atomicWriteFile(dir, targetPath, tmpPattern string, data []byte, perm os.FileMode) error {
	tmpFile, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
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
		return fmt.Errorf("chmod %q: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("fsync %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("install %q: %w", targetPath, err)
	}
	cleanup = false

	// Best-effort parent directory fsync.
	//nolint:gosec // dir is the validated data_dir parent directory
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
