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
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// dirOpenFlags opens an intermediate path component: the kernel rejects symlinks (ELOOP)
	// and non-directories (ENOTDIR) without a separate fstat.
	dirOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	// leafOpenFlags opens a final path component. O_NONBLOCK keeps a FIFO open from blocking
	// until a writer appears; O_NOCTTY keeps a terminal device from becoming the controlling TTY.
	leafOpenFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	// removeBatch is the directory read batch size during RemoveAll.
	removeBatch = 1024
	// xattrProbePrefix names the temporary file used by ProbeXattrSupport.
	xattrProbePrefix = ".davd-xattr-probe-"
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

// Init prepares the users/ and shares/ directories, verifies every storage root shares
// data_dir's filesystem, probes user.* xattr support (failing closed if unsupported), and
// cleans up any orphaned staging files.
func (s *LocalStore) Init() (orphansRemoved int, err error) {
	if err := os.MkdirAll(filepath.Join(s.dataDir, UsersDirName), 0o700); err != nil {
		return 0, fmt.Errorf("create users dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, SharesDirName), 0o700); err != nil {
		return 0, fmt.Errorf("create shares dir: %w", err)
	}
	if err := CheckSingleFilesystem(s.dataDir); err != nil {
		return 0, err
	}
	if err := removeStaleXattrProbes(s.dataDir); err != nil {
		return 0, err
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

// CheckSingleFilesystem verifies that users/, shares/, and every first-level root beneath them
// report the same device as dataDir, rejecting mount points with ErrMultipleFilesystems.
func CheckSingleFilesystem(dataDir string) error {
	var base unix.Stat_t
	if err := unix.Stat(dataDir, &base); err != nil {
		return fmt.Errorf("stat data_dir %q: %w", dataDir, err)
	}
	check := func(p string) error {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return fmt.Errorf("stat %q: %w", p, err)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Dev != base.Dev {
			return fmt.Errorf("%w: %s is a mount point", ErrMultipleFilesystems, p)
		}
		return nil
	}
	for _, parent := range []string{UsersDirName, SharesDirName} {
		parentPath := filepath.Join(dataDir, parent)
		if err := check(parentPath); err != nil {
			return err
		}
		entries, err := os.ReadDir(parentPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				if err := check(filepath.Join(parentPath, entry.Name())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func removeStaleXattrProbes(dataDir string) error {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return fmt.Errorf("read data_dir: %w", err)
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), xattrProbePrefix) {
			if err := os.Remove(filepath.Join(dataDir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove stale xattr probe: %w", err)
			}
		}
	}
	return nil
}

// OpenUser opens (creating if absent) a confined LocalFS for userID under users/<userID>.
func (s *LocalStore) OpenUser(userID string) (*LocalFS, error) {
	if err := validateRootID("user", userID); err != nil {
		return nil, err
	}
	return openOrCreateRoot(filepath.Join(s.dataDir, UsersDirName, userID))
}

// OpenShare opens (creating if absent) a confined LocalFS for shareName under shares/<shareName>.
func (s *LocalStore) OpenShare(shareName string) (*LocalFS, error) {
	if err := validateRootID("share", shareName); err != nil {
		return nil, err
	}
	return openOrCreateRoot(filepath.Join(s.dataDir, SharesDirName, shareName))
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

// openOrCreateRoot opens dir, creating it only when absent so the hot path costs one open.
func openOrCreateRoot(dir string) (*LocalFS, error) {
	l, err := OpenLocalFS(dir)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return l, err
	}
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

// LocalFS implements UserFS over a single descriptor-confined *os.Root. Every operation walks
// its path component-wise with openat(O_NOFOLLOW) from the root descriptor and finishes with a
// descriptor-relative *at syscall, so a symlink at any component is refused.
type LocalFS struct {
	root    *os.Root
	rootDir *os.File
}

var (
	_ UserFS           = (*LocalFS)(nil)
	_ AccountedRemover = (*LocalFS)(nil)
)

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

// OpenRead opens name relative to the root without following symlinks at any component.
// Regular files are returned as bare *os.File to keep net/http's sendfile fast path active.
// Directories are wrapped so .davd-tmp, symlinks, and special files are hidden from listings.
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
	return f, nil
}

// Stat returns metadata for name, refusing symlinks and special files at any component.
func (l *LocalFS) Stat(_ context.Context, name string) (*FileInfo, error) {
	rel, err := cleanRelPath(name)
	if err != nil {
		return nil, err
	}
	if rel == "." {
		fi, err := l.root.Lstat(".")
		if err != nil {
			return nil, err
		}
		return WrapFileInfo(fi), nil
	}

	var info *FileInfo
	err = l.withParent(rel, func(dirFD int, base string) error {
		st, err := lstatAt(dirFD, base, rel)
		if err != nil {
			return err
		}
		if err := checkLeaf(&st, rel); err != nil {
			return err
		}
		sfi := makeStatFileInfo(base, &st)
		info = WrapFileInfo(&sfi)
		return nil
	})
	return info, err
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

	// Verify the parent is a real directory and refuse an existing directory, symlink,
	// or special file at the target before staging.
	err = l.withParent(rel, func(dirFD int, base string) error {
		st, err := lstatAt(dirFD, base, rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return checkWriteTarget(&st, rel)
	})
	if err != nil {
		return nil, err
	}

	tmpName, f, err := l.createTempFile()
	if err != nil {
		return nil, err
	}
	return &stagedUpload{
		fs:        l,
		file:      f,
		tmpName:   tmpName,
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
	return l.withParent(rel, func(dirFD int, base string) error {
		if err := unix.Mkdirat(dirFD, base, 0o700); err != nil {
			return &os.PathError{Op: "mkdirat", Path: rel, Err: err}
		}
		return fsyncFD(dirFD, rel)
	})
}

// RemoveAll deletes name (refusing the root itself and symlinks) and fsyncs its parent directory.
func (l *LocalFS) RemoveAll(_ context.Context, name string) error {
	return l.removeAll(name, nil)
}

// RemoveAllAccounted deletes name like RemoveAll, invoking perFile around each non-directory
// unlink so callers can account for exactly the bytes removed.
func (l *LocalFS) RemoveAllAccounted(_ context.Context, name string, perFile FileUnlinker) error {
	return l.removeAll(name, perFile)
}

func (l *LocalFS) removeAll(name string, perFile FileUnlinker) error {
	rel, err := cleanRelPath(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return fmt.Errorf("%w: cannot remove storage root", ErrForbiddenPath)
	}
	return l.withParent(rel, func(dirFD int, base string) error {
		st, err := lstatAt(dirFD, base, rel)
		if err != nil {
			return err
		}
		if err := checkLeaf(&st, rel); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			err = removeTreeAt(dirFD, base, rel, perFile)
		} else {
			err = unlinkFileAt(dirFD, base, rel, perFile)
		}
		if err != nil {
			return err
		}
		return fsyncFD(dirFD, rel)
	})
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

	return l.withRootFD(func(rootFD int) error {
		oldDir, oldBase, releaseOld, err := parentAt(rootFD, oldRel)
		if err != nil {
			return err
		}
		defer releaseOld()
		newDir, newBase, releaseNew, err := parentAt(rootFD, newRel)
		if err != nil {
			return err
		}
		defer releaseNew()

		ost, err := lstatAt(oldDir, oldBase, oldRel)
		if err != nil {
			return err
		}
		if err := checkLeaf(&ost, oldRel); err != nil {
			return err
		}
		if nst, err := lstatAt(newDir, newBase, newRel); err == nil {
			if err := checkLeaf(&nst, newRel); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		if err := unix.Renameat(oldDir, oldBase, newDir, newBase); err != nil {
			return &os.LinkError{Op: "renameat", Old: oldRel, New: newRel, Err: err}
		}
		err = fsyncFD(newDir, newRel)
		if err == nil && parentRel(oldRel) != parentRel(newRel) {
			err = fsyncFD(oldDir, oldRel)
		}
		if err != nil {
			MarkUnhealthy("storage_fsync_failed", err)
			return fmt.Errorf("%w: %w", ErrNotDurable, err)
		}
		return nil
	})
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

	return readDeadPropsFile(f, rel)
}

// PatchDeadProps atomically updates the resource's dead properties via Fsetxattr/Fremovexattr
// and fsyncs the inode before returning.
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

	props, err := readDeadPropsFile(f, rel)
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
	if err := writeDeadPropsFile(f, props); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync dead properties: %w", err)
	}
	return nil
}

// targetDeadProps returns the dead properties of an existing regular file at rel, or nil when
// rel does not exist or is a directory.
func (l *LocalFS) targetDeadProps(rel string) (map[xml.Name]DeadProp, error) {
	f, err := l.openNoFollow(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil
	}
	return readDeadPropsFile(f, rel)
}

// withRootFD runs fn with the confined root directory descriptor, valid for fn's duration.
func (l *LocalFS) withRootFD(fn func(rootFD int) error) error {
	rc, err := l.rootDir.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := rc.Control(func(fd uintptr) { opErr = fn(int(fd)) }); err != nil {
		return err
	}
	return opErr
}

// withParent resolves rel's parent directory without following symlinks and runs fn with the
// parent descriptor and rel's base name. rel must not be ".".
func (l *LocalFS) withParent(rel string, fn func(dirFD int, base string) error) error {
	return l.withRootFD(func(rootFD int) error {
		dirFD, base, release, err := parentAt(rootFD, rel)
		if err != nil {
			return err
		}
		defer release()
		return fn(dirFD, base)
	})
}

// openNoFollow opens rel without following symlinks at any component and returns a bare
// blocking *os.File. Anything other than a regular file or directory is refused before any
// read, without blocking.
func (l *LocalFS) openNoFollow(rel string) (*os.File, error) {
	if rel == "." {
		return l.root.Open(".")
	}
	var f *os.File
	err := l.withParent(rel, func(dirFD int, base string) error {
		fd, err := unix.Openat(dirFD, base, leafOpenFlags, 0)
		if err != nil {
			return classifyOpenErr(dirFD, base, rel, err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return &os.PathError{Op: "fstat", Path: rel, Err: err}
		}
		if t := st.Mode & unix.S_IFMT; t != unix.S_IFREG && t != unix.S_IFDIR {
			_ = unix.Close(fd)
			return specialFileError(rel)
		}
		if err := unix.SetNonblock(fd, false); err != nil {
			_ = unix.Close(fd)
			return &os.PathError{Op: "fcntl", Path: rel, Err: err}
		}
		f = os.NewFile(uintptr(fd), base)
		return nil
	})
	return f, err
}

// createTempFile creates a uniquely named staging file in <root>/.davd-tmp.
func (l *LocalFS) createTempFile() (string, *os.File, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, fmt.Errorf("generate staging filename: %w", err)
	}
	name := hex.EncodeToString(b[:]) + ".tmp"
	var f *os.File
	err := l.withRootFD(func(rootFD int) error {
		stagingFD, err := openStagingDir(rootFD, true)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(stagingFD) }()
		fd, err := unix.Openat(stagingFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return &os.PathError{Op: "openat", Path: path.Join(StagingDirName, name), Err: err}
		}
		f = os.NewFile(uintptr(fd), name)
		return nil
	})
	if err != nil {
		return "", nil, fmt.Errorf("create staging file: %w", err)
	}
	return name, f, nil
}

type stagedUpload struct {
	fs         *LocalFS
	file       *os.File
	tmpName    string
	targetRel  string
	written    int64
	props      map[xml.Name]DeadProp
	propsSet   bool
	info       os.FileInfo
	synced     bool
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

func (u *stagedUpload) SetDeadProps(props map[xml.Name]DeadProp) error {
	if u.closed || u.synced {
		return os.ErrClosed
	}
	u.props = maps.Clone(props)
	u.propsSet = true
	return nil
}

func (u *stagedUpload) Sync(context.Context) error {
	if u.closed || u.renamed {
		return os.ErrClosed
	}
	if u.synced {
		return nil
	}

	props := u.props
	if !u.propsSet {
		// RFC 4918 §9.7.1: a PUT replaces content but leaves dead properties unaffected.
		existing, err := u.fs.targetDeadProps(u.targetRel)
		if err != nil {
			return err
		}
		props = existing
	}
	if len(props) > 0 {
		if err := writeDeadPropsFile(u.file, props); err != nil {
			return err
		}
	}

	if err := u.file.Sync(); err != nil {
		return fmt.Errorf("fsync staged file: %w", err)
	}
	fi, err := u.file.Stat()
	if err != nil {
		return fmt.Errorf("stat staged file: %w", err)
	}
	closeErr := u.file.Close()
	u.fileClosed = true
	if closeErr != nil {
		return fmt.Errorf("close staged file: %w", closeErr)
	}
	u.info = fi
	u.synced = true
	return nil
}

func (u *stagedUpload) Commit(ctx context.Context) (*FileInfo, bool, error) {
	if u.closed || u.renamed {
		return nil, false, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := u.Sync(ctx); err != nil {
		return nil, false, err
	}

	rel := u.targetRel
	var existed, renamed bool
	err := u.fs.withRootFD(func(rootFD int) error {
		dirFD, base, release, err := parentAt(rootFD, rel)
		if err != nil {
			return err
		}
		defer release()

		// The check maps errors; rename(2) itself never follows a symlink at the target
		// and fails on a directory, so a swap after this check cannot redirect the write.
		if st, err := lstatAt(dirFD, base, rel); err == nil {
			if err := checkWriteTarget(&st, rel); err != nil {
				return err
			}
			existed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		stagingFD, err := openStagingDir(rootFD, false)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(stagingFD) }()
		if err := unix.Renameat(stagingFD, u.tmpName, dirFD, base); err != nil {
			return &os.LinkError{Op: "renameat", Old: path.Join(StagingDirName, u.tmpName), New: rel, Err: err}
		}
		renamed = true
		return fsyncFD(dirFD, rel)
	})
	if !renamed {
		return nil, false, err
	}

	u.renamed = true
	u.closed = true
	fi := WrapFileInfoNamed(u.info, path.Base(rel))
	if err != nil {
		MarkUnhealthy("storage_fsync_failed", err)
		return fi, existed, fmt.Errorf("%w: fsync parent directory: %w", ErrNotDurable, err)
	}
	return fi, existed, nil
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
		err := u.fs.withRootFD(func(rootFD int) error {
			stagingFD, err := openStagingDir(rootFD, false)
			if err != nil {
				return err
			}
			defer func() { _ = unix.Close(stagingFD) }()
			return unix.Unlinkat(stagingFD, u.tmpName, 0)
		})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// filteredDir wraps a directory *os.File so only regular files and directories other than
// .davd-tmp are listed, resolving child FileInfo via descriptor-relative fstatat(AT_SYMLINK_NOFOLLOW).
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
	rc, err := d.SyscallConn()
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
			if IsStagingDirName(name) || e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			if err := unix.Fstatat(int(dirFD), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				opErr = err
				return
			}
			// fstatat also covers filesystems where d_type is DT_UNKNOWN.
			if t := st.Mode & unix.S_IFMT; t != unix.S_IFREG && t != unix.S_IFDIR {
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

// parentAt resolves rel's parent directory from rootFD without following symlinks. release
// closes the returned descriptor unless it is rootFD itself.
func parentAt(rootFD int, rel string) (dirFD int, base string, release func(), err error) {
	base = path.Base(rel)
	parent := parentRel(rel)
	if parent == "." {
		return rootFD, base, func() {}, nil
	}
	fd, err := openDirAt(rootFD, parent)
	if err != nil {
		return -1, "", nil, err
	}
	return fd, base, func() { _ = unix.Close(fd) }, nil
}

// openDirAt opens the directory rel (not ".") relative to rootFD component by component,
// refusing symlinks and non-directories at every step. The caller owns the returned descriptor.
func openDirAt(rootFD int, rel string) (int, error) {
	cur := rootFD
	for seg := range strings.SplitSeq(rel, "/") {
		fd, err := unix.Openat(cur, seg, dirOpenFlags, 0)
		if err != nil {
			err = classifyOpenErr(cur, seg, rel, err)
		}
		if cur != rootFD {
			_ = unix.Close(cur)
		}
		if err != nil {
			return -1, err
		}
		cur = fd
	}
	return cur, nil
}

// openStagingDir opens <root>/.davd-tmp without following symlinks, creating it when create is set.
func openStagingDir(rootFD int, create bool) (int, error) {
	fd, err := unix.Openat(rootFD, StagingDirName, dirOpenFlags, 0)
	if err != nil && create && errors.Is(err, unix.ENOENT) {
		if mkErr := unix.Mkdirat(rootFD, StagingDirName, 0o700); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return -1, &os.PathError{Op: "mkdirat", Path: StagingDirName, Err: mkErr}
		}
		fd, err = unix.Openat(rootFD, StagingDirName, dirOpenFlags, 0)
	}
	if err != nil {
		return -1, classifyOpenErr(rootFD, StagingDirName, StagingDirName, err)
	}
	return fd, nil
}

// removeTreeAt removes directory name (relative to parentFD) and everything beneath it without
// following symlinks. The directory is re-read after each batch because removals may reorder it.
func removeTreeAt(parentFD int, name, rel string, perFile FileUnlinker) error {
	for {
		fd, err := unix.Openat(parentFD, name, dirOpenFlags, 0)
		if err != nil {
			return classifyOpenErr(parentFD, name, rel, err)
		}
		dir := os.NewFile(uintptr(fd), name)
		names, readErr := dir.Readdirnames(removeBatch)
		if len(names) == 0 {
			_ = dir.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return &os.PathError{Op: "readdir", Path: rel, Err: readErr}
			}
			break
		}
		batchErr := removeEntries(int(dir.Fd()), names, rel, perFile)
		_ = dir.Close()
		if batchErr != nil {
			return batchErr
		}
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlinkat", Path: rel, Err: err}
	}
	return nil
}

func removeEntries(dirFD int, names []string, rel string, perFile FileUnlinker) error {
	for _, n := range names {
		childRel := rel + "/" + n
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return &os.PathError{Op: "fstatat", Path: childRel, Err: err}
		}
		var err error
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			err = removeTreeAt(dirFD, n, childRel, perFile)
		} else {
			err = unlinkFileAt(dirFD, n, childRel, perFile)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// unlinkFileAt removes the non-directory entry name, routing the unlink through perFile when set.
func unlinkFileAt(dirFD int, name, rel string, perFile FileUnlinker) error {
	unlink := func() (int64, error) {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return 0, &os.PathError{Op: "fstatat", Path: rel, Err: err}
		}
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			return 0, &os.PathError{Op: "unlinkat", Path: rel, Err: err}
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG {
			return st.Size, nil
		}
		return 0, nil
	}
	if perFile != nil {
		return perFile(unlink)
	}
	_, err := unlink()
	return err
}

func lstatAt(dirFD int, base, rel string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, &os.PathError{Op: "fstatat", Path: rel, Err: err}
	}
	return st, nil
}

// checkLeaf refuses symlinks and anything other than a regular file or directory.
func checkLeaf(st *unix.Stat_t, rel string) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG, unix.S_IFDIR:
		return nil
	case unix.S_IFLNK:
		return fmt.Errorf("%w: %s", ErrSymlink, rel)
	default:
		return specialFileError(rel)
	}
}

// checkWriteTarget additionally refuses writing a file over an existing directory.
func checkWriteTarget(st *unix.Stat_t, rel string) error {
	if err := checkLeaf(st, rel); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return ErrIsDir
	}
	return nil
}

func specialFileError(rel string) error {
	return &os.PathError{Op: "open", Path: rel, Err: fmt.Errorf("%w: not a regular file or directory", os.ErrPermission)}
}

// classifyOpenErr maps an openat failure of seg (relative to dirFD) to a storage error,
// reporting symlinks as ErrSymlink on platforms that return ENOTDIR for O_DIRECTORY|O_NOFOLLOW.
func classifyOpenErr(dirFD int, seg, rel string, err error) error {
	if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
		var st unix.Stat_t
		if unix.Fstatat(dirFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("%w: %s", ErrSymlink, rel)
		}
	}
	if errors.Is(err, unix.ELOOP) {
		return fmt.Errorf("%w: %s", ErrSymlink, rel)
	}
	return &os.PathError{Op: "openat", Path: rel, Err: err}
}

func fsyncFD(fd int, rel string) error {
	if err := unix.Fsync(fd); err != nil {
		return &os.PathError{Op: "fsync", Path: parentRel(rel), Err: err}
	}
	return nil
}
