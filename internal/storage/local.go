package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LocalStore manages the fixed POSIX layout under data_dir:
//
//	<data_dir>/users/<user-id>/
//	<data_dir>/shares/<share-name>/
//
// Each opened root uses a per-request *os.Root closed at the end of the request.
type LocalStore struct {
	dataDir string
}

// NewLocalStore returns a LocalStore rooted at dataDir.
func NewLocalStore(dataDir string) *LocalStore {
	return &LocalStore{dataDir: filepath.Clean(dataDir)}
}

// DataDir returns the store's base data directory.
func (s *LocalStore) DataDir() string {
	return s.dataDir
}

// Init prepares the users/ and shares/ directories, probes user.* xattr support
// (failing closed if unsupported), and cleans up any orphaned staging files.
func (s *LocalStore) Init() (orphansRemoved int, err error) {
	if err := os.MkdirAll(filepath.Join(s.dataDir, UsersDirName), 0o700); err != nil {
		return 0, fmt.Errorf("create users dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, SharesDirName), 0o700); err != nil {
		return 0, fmt.Errorf("create shares dir: %w", err)
	}
	if err := ProbeXattrSupport(s.dataDir); err != nil {
		return 0, err
	}
	removed, err := CleanupOrphans(s.dataDir)
	if err != nil {
		return removed, fmt.Errorf("cleanup orphaned staging files: %w", err)
	}
	return removed, nil
}

// OpenUser opens (creating if absent) a confined LocalFS for userID under users/<userID>.
func (s *LocalStore) OpenUser(userID string) (*LocalFS, error) {
	if err := validateRootID("user", userID); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.dataDir, UsersDirName, userID)
	return openOrCreateRoot(dir)
}

// OpenShare opens (creating if absent) a confined LocalFS for shareName under shares/<shareName>.
func (s *LocalStore) OpenShare(shareName string) (*LocalFS, error) {
	if err := validateRootID("share", shareName); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.dataDir, SharesDirName, shareName)
	return openOrCreateRoot(dir)
}

// OpenLocalFS opens an existing directory as a confined LocalFS backed by os.Root.
func OpenLocalFS(rootDir string) (*LocalFS, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open storage root %q: %w", rootDir, err)
	}
	dirFile, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("open root directory handle %q: %w", rootDir, err)
	}
	return &LocalFS{root: root, rootDir: dirFile}, nil
}

func openOrCreateRoot(dir string) (*LocalFS, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create storage root %q: %w", dir, err)
	}
	return OpenLocalFS(dir)
}

// CleanupOrphans removes any leftover staged upload files from users/*/.davd-tmp
// and shares/*/.davd-tmp under dataDir.
func CleanupOrphans(dataDir string) (int, error) {
	total := 0
	for _, parent := range []string{UsersDirName, SharesDirName} {
		parentPath := filepath.Join(dataDir, parent)
		entries, err := os.ReadDir(parentPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return total, err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			n, err := CleanupRootOrphans(filepath.Join(parentPath, entry.Name()))
			total += n
			if err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

// CleanupRootOrphans removes any leftover files in <rootDir>/.davd-tmp using os.Root.
func CleanupRootOrphans(rootDir string) (int, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	fi, err := root.Lstat(StagingDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return 0, ErrSymlink
	}

	dir, err := root.Open(StagingDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, readErr := dir.ReadDir(-1)
	_ = dir.Close()
	if readErr != nil {
		return 0, readErr
	}

	removed := 0
	for _, entry := range entries {
		if err := root.RemoveAll(path.Join(StagingDirName, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// LocalFS implements UserFS over a single descriptor-confined *os.Root.
type LocalFS struct {
	root    *os.Root
	rootDir *os.File
}

var _ UserFS = (*LocalFS)(nil)

// Close closes the underlying *os.Root and root directory descriptor.
func (l *LocalFS) Close() error {
	var errs []error
	if l.rootDir != nil {
		if err := l.rootDir.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if l.root != nil {
		if err := l.root.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WrapFileInfo wraps fi with inode-based ETag and extension-based ContentType.
func (l *LocalFS) WrapFileInfo(fi os.FileInfo) *FileInfo {
	return WrapFileInfo(fi)
}

// OpenRead opens name relative to the root without following symlinks.
// Regular files are returned as bare *os.File to keep net/http's sendfile fast path active.
// Directories are wrapped so .davd-tmp and symlinks are hidden from listings.
func (l *LocalFS) OpenRead(_ context.Context, name string) (ReadFile, error) {
	rel, err := cleanRelPath(name)
	if err != nil {
		return nil, err
	}

	f, err := l.openNoFollow(rel)
	if err != nil {
		return nil, err
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi.IsDir() {
		return &filteredDir{File: f}, nil
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: non-regular file", os.ErrPermission)
	}
	return f, nil
}

// Stat stats name without following symlinks and refuses symlinks.
func (l *LocalFS) Stat(_ context.Context, name string) (*FileInfo, error) {
	rel, err := cleanRelPath(name)
	if err != nil {
		return nil, err
	}

	fi, err := l.root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	return WrapFileInfo(fi), nil
}

// StageWrite creates a temporary staging file inside <root>/.davd-tmp targeting name.
func (l *LocalFS) StageWrite(_ context.Context, name string) (StagedUpload, error) {
	rel, err := cleanRelPath(name)
	if err != nil {
		return nil, err
	}
	if rel == "." {
		return nil, fmt.Errorf("%w: cannot write file to storage root", ErrIsDir)
	}

	// Verify target parent exists and is a real directory before staging.
	parent := parentRel(rel)
	if parent != "." {
		pfi, err := l.root.Lstat(parent)
		if err != nil {
			return nil, err
		}
		if pfi.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		if !pfi.IsDir() {
			return nil, syscall.ENOTDIR
		}
	}

	// Refuse writing onto an existing directory or symlink up front.
	if existing, err := l.root.Lstat(rel); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 {
			return nil, ErrSymlink
		}
		if existing.IsDir() {
			return nil, ErrIsDir
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if err := l.ensureStagingDir(); err != nil {
		return nil, err
	}

	tmpRel, f, err := l.createTempFile()
	if err != nil {
		return nil, err
	}

	return &stagedUpload{
		root:      l.root,
		file:      f,
		tmpRel:    tmpRel,
		targetRel: rel,
	}, nil
}

// Mkdir creates a directory at name and fsyncs its parent directory.
func (l *LocalFS) Mkdir(_ context.Context, name string) error {
	rel, err := cleanRelPath(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.ErrExist
	}
	if err := l.root.Mkdir(rel, 0o700); err != nil {
		return err
	}
	return syncDir(l.root, parentRel(rel))
}

// RemoveAll deletes name (refusing the root itself and symlinks) and fsyncs its parent directory.
func (l *LocalFS) RemoveAll(_ context.Context, name string) error {
	rel, err := cleanRelPath(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return fmt.Errorf("%w: cannot remove storage root", ErrForbiddenPath)
	}

	fi, err := l.root.Lstat(rel)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}

	if err := l.root.RemoveAll(rel); err != nil {
		return err
	}
	return syncDir(l.root, parentRel(rel))
}

// Rename atomically moves oldName to newName within the same storage root and fsyncs parent directories.
func (l *LocalFS) Rename(_ context.Context, oldName, newName string) error {
	oldRel, err := cleanRelPath(oldName)
	if err != nil {
		return err
	}
	newRel, err := cleanRelPath(newName)
	if err != nil {
		return err
	}
	if oldRel == "." || newRel == "." {
		return fmt.Errorf("%w: cannot rename storage root", ErrForbiddenPath)
	}

	ofi, err := l.root.Lstat(oldRel)
	if err != nil {
		return err
	}
	if ofi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if nfi, err := l.root.Lstat(newRel); err == nil {
		if nfi.Mode()&os.ModeSymlink != 0 {
			return ErrSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := l.root.Rename(oldRel, newRel); err != nil {
		return err
	}

	oldParent := parentRel(oldRel)
	newParent := parentRel(newRel)
	if err := syncDir(l.root, newParent); err != nil {
		return err
	}
	if oldParent != newParent {
		if err := syncDir(l.root, oldParent); err != nil {
			return err
		}
	}
	return nil
}

// DeadProps reads all WebDAV dead properties from the resource's open file descriptor.
func (l *LocalFS) DeadProps(_ context.Context, name string) (map[xml.Name]DeadProp, error) {
	rel, err := cleanRelPath(name)
	if err != nil {
		return nil, err
	}
	f, err := l.openNoFollow(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return readDeadPropsFile(f)
}

// PatchDeadProps atomically updates the resource's dead properties via Fsetxattr/Fremovexattr.
func (l *LocalFS) PatchDeadProps(_ context.Context, name string, patches []DeadPropPatch) error {
	rel, err := cleanRelPath(name)
	if err != nil {
		return err
	}
	f, err := l.openNoFollow(rel)
	if err != nil {
		return err
	}
	defer f.Close()

	props, err := readDeadPropsFile(f)
	if err != nil {
		return err
	}
	for _, patch := range patches {
		if patch.Remove {
			delete(props, patch.Prop.XMLName)
		} else {
			props[patch.Prop.XMLName] = patch.Prop
		}
	}
	return writeDeadPropsFile(f, props)
}

// openNoFollow walks rel component-by-component from the confined root directory
// descriptor using openat(O_NOFOLLOW), refusing symlinks at every path component
// without TOCTOU races and returning a bare *os.File.
func (l *LocalFS) openNoFollow(rel string) (*os.File, error) {
	if rel == "." {
		return l.root.Open(".")
	}

	rc, err := l.rootDir.SyscallConn()
	if err != nil {
		return nil, err
	}

	parts := strings.Split(rel, "/")
	finalFD := -1
	var opErr error

	ctrlErr := rc.Control(func(rootFD uintptr) {
		curFD := int(rootFD)
		owned := false
		defer func() {
			if owned && curFD >= 0 {
				_ = unix.Close(curFD)
			}
		}()

		for i, seg := range parts {
			isLast := i == len(parts)-1
			nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				opErr = mapOpenatErr(rel, err)
				return
			}
			if !isLast {
				var st unix.Stat_t
				if err := unix.Fstat(nextFD, &st); err != nil {
					_ = unix.Close(nextFD)
					opErr = &os.PathError{Op: "fstat", Path: rel, Err: err}
					return
				}
				if st.Mode&unix.S_IFMT != unix.S_IFDIR {
					_ = unix.Close(nextFD)
					opErr = &os.PathError{Op: "openat", Path: rel, Err: syscall.ENOTDIR}
					return
				}
			}
			if owned {
				_ = unix.Close(curFD)
			}
			if isLast {
				finalFD = nextFD
				owned = false
				return
			}
			curFD = nextFD
			owned = true
		}
	})
	if ctrlErr != nil {
		return nil, ctrlErr
	}
	if opErr != nil {
		return nil, opErr
	}
	return os.NewFile(uintptr(finalFD), parts[len(parts)-1]), nil
}

func (l *LocalFS) ensureStagingDir() error {
	err := l.root.Mkdir(StagingDirName, 0o700)
	if err == nil || errors.Is(err, os.ErrExist) {
		return nil
	}
	return fmt.Errorf("create staging dir: %w", err)
}

func (l *LocalFS) createTempFile() (string, *os.File, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, fmt.Errorf("generate staging filename: %w", err)
	}
	tmpRel := path.Join(StagingDirName, hex.EncodeToString(b[:])+".tmp")
	f, err := l.root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", nil, fmt.Errorf("create staging file: %w", err)
	}
	return tmpRel, f, nil
}

type stagedUpload struct {
	root       *os.Root
	file       *os.File
	tmpRel     string
	targetRel  string
	written    int64
	fileClosed bool
	renamed    bool
	closed     bool
}

func (u *stagedUpload) Write(p []byte) (int, error) {
	if u.closed || u.fileClosed {
		return 0, os.ErrClosed
	}
	n, err := u.file.Write(p)
	u.written += int64(n)
	return n, err
}

func (u *stagedUpload) Size() int64 {
	return u.written
}

func (u *stagedUpload) Commit(ctx context.Context) (*FileInfo, bool, error) {
	if u.closed || u.renamed {
		return nil, false, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	var existed bool
	if existing, err := u.root.Lstat(u.targetRel); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 {
			return nil, false, ErrSymlink
		}
		if existing.IsDir() {
			return nil, false, ErrIsDir
		}
		existed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	if err := u.file.Sync(); err != nil {
		return nil, false, fmt.Errorf("fsync staged file: %w", err)
	}

	fi, err := u.file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat staged file: %w", err)
	}

	closeErr := u.file.Close()
	u.fileClosed = true
	if closeErr != nil {
		return nil, false, fmt.Errorf("close staged file: %w", closeErr)
	}

	if err := u.root.Rename(u.tmpRel, u.targetRel); err != nil {
		return nil, false, fmt.Errorf("rename staged file: %w", err)
	}
	u.renamed = true
	u.closed = true

	if err := syncDir(u.root, parentRel(u.targetRel)); err != nil {
		return nil, existed, fmt.Errorf("fsync parent directory: %w", err)
	}

	return WrapFileInfoNamed(fi, path.Base(u.targetRel)), existed, nil
}

func (u *stagedUpload) Close() error {
	if u.closed {
		return nil
	}
	u.closed = true

	var errs []error
	if !u.fileClosed && u.file != nil {
		u.fileClosed = true
		if err := u.file.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if !u.renamed {
		if err := u.root.Remove(u.tmpRel); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// filteredDir wraps a directory *os.File to hide .davd-tmp and symlinks from directory listings
// and resolve child FileInfo via descriptor-relative fstatat(AT_SYMLINK_NOFOLLOW).
type filteredDir struct {
	*os.File
}

func (d *filteredDir) Stat() (os.FileInfo, error) {
	fi, err := d.File.Stat()
	if err != nil {
		return nil, err
	}
	return WrapFileInfo(fi), nil
}

func (d *filteredDir) ReadDir(n int) ([]os.DirEntry, error) {
	if n <= 0 {
		raw, err := d.File.ReadDir(n)
		entries, statErr := d.statEntries(raw)
		if statErr != nil && err == nil {
			err = statErr
		}
		return entries, err
	}

	// Keep reading batches until we collect up to n visible entries or hit EOF,
	// so callers reading in batches never mistake a filtered-only batch for EOF.
	var out []os.DirEntry
	for len(out) < n {
		batch, err := d.File.ReadDir(n - len(out))
		stated, statErr := d.statEntries(batch)
		out = append(out, stated...)
		if statErr != nil {
			return out, statErr
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(out) > 0 {
				return out, nil
			}
			return out, err
		}
	}
	return out, nil
}

func (d *filteredDir) Readdir(count int) ([]os.FileInfo, error) {
	entries, err := d.ReadDir(count)
	if len(entries) == 0 && err != nil {
		return nil, err
	}
	infos := make([]os.FileInfo, 0, len(entries))
	for _, entry := range entries {
		fi, infoErr := entry.Info()
		if infoErr != nil {
			if errors.Is(infoErr, os.ErrNotExist) {
				continue
			}
			return infos, infoErr
		}
		infos = append(infos, fi)
	}
	return infos, err
}

type confinedDirEntry struct {
	info *statFileInfo
}

func (e confinedDirEntry) Name() string               { return e.info.Name() }
func (e confinedDirEntry) IsDir() bool                { return e.info.IsDir() }
func (e confinedDirEntry) Type() fs.FileMode          { return e.info.Mode().Type() }
func (e confinedDirEntry) Info() (fs.FileInfo, error) { return e.info, nil }

func (d *filteredDir) statEntries(raw []os.DirEntry) ([]os.DirEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	rc, err := d.File.SyscallConn()
	if err != nil {
		return nil, err
	}

	out := make([]os.DirEntry, 0, len(raw))
	infos := make([]statFileInfo, 0, len(raw))
	var opErr error
	ctrlErr := rc.Control(func(dirFD uintptr) {
		var st unix.Stat_t
		for _, e := range raw {
			name := e.Name()
			if name == StagingDirName || e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			if err := unix.Fstatat(int(dirFD), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				opErr = err
				return
			}
			// Defense in depth for filesystems where d_type is DT_UNKNOWN.
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				continue
			}
			infos = append(infos, makeStatFileInfo(name, &st))
			out = append(out, confinedDirEntry{info: &infos[len(infos)-1]})
		}
	})
	if ctrlErr != nil {
		return out, ctrlErr
	}
	return out, opErr
}

func syncDir(root *os.Root, rel string) error {
	dir, err := root.Open(rel)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func mapOpenatErr(rel string, err error) error {
	if errors.Is(err, unix.ELOOP) {
		return fmt.Errorf("%w: %s", ErrSymlink, rel)
	}
	if errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "openat", Path: rel, Err: os.ErrNotExist}
	}
	return &os.PathError{Op: "openat", Path: rel, Err: err}
}
