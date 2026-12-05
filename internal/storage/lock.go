package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// LockFilename is the advisory flock(2) file preventing concurrent server or
	// migration processes from sharing one data_dir.
	LockFilename = "davd.lock"
	maxLockBytes = 4096
)

// ErrDataDirLocked is returned when another davd process holds davd.lock.
var ErrDataDirLocked = errors.New("storage: data directory is locked by another davd process")

type lockMetadata struct {
	PID       int    `json:"pid"`
	Command   string `json:"command"`
	Version   string `json:"version"`
	StartedAt string `json:"started_at"`
}

// DataDirLock holds an exclusive advisory flock(2) on <data_dir>/davd.lock.
type DataDirLock struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// AcquireDataDirLock acquires a non-blocking exclusive flock(2) on <dataDir>/davd.lock
// and writes diagnostic holder metadata to the file.
func AcquireDataDirLock(dataDir, command, version string) (*DataDirLock, error) {
	cleanDir := filepath.Clean(dataDir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data_dir %q for lock: %w", cleanDir, err)
	}

	lockPath := filepath.Join(cleanDir, LockFilename)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
	}

	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			holder := readLockHolder(f)
			_ = f.Close()
			if holder != "" {
				return nil, fmt.Errorf("%w (%s): held by %s", ErrDataDirLocked, lockPath, holder)
			}
			return nil, fmt.Errorf("%w (%s)", ErrDataDirLocked, lockPath)
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock %q: %w", lockPath, err)
	}

	if err := writeLockMetadata(f, command, version); err != nil {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
		return nil, fmt.Errorf("write lock metadata %q: %w", lockPath, err)
	}

	return &DataDirLock{file: f, path: lockPath}, nil
}

// Release unlocks and closes davd.lock. Safe to call multiple times.
func (l *DataDirLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil

	var errs []error
	if err := unix.Flock(int(f.Fd()), unix.LOCK_UN); err != nil {
		errs = append(errs, fmt.Errorf("unlock %q: %w", l.path, err))
	}
	if err := f.Close(); err != nil {
		errs = append(errs, fmt.Errorf("close lock %q: %w", l.path, err))
	}
	return errors.Join(errs...)
}

func readLockHolder(f *os.File) string {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLockBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func writeLockMetadata(f *os.File, command, version string) error {
	meta := lockMetadata{
		PID:       os.Getpid(),
		Command:   command,
		Version:   version,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
