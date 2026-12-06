package storage

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
)

const (
	// StagingDirName is the hidden per-storage-root directory used for atomic PUT staging.
	StagingDirName = ".davd-tmp"
	// UsersDirName holds per-user home roots under data_dir.
	UsersDirName = "users"
	// SharesDirName holds shared space roots under data_dir.
	SharesDirName = "shares"
	// DeadPropXattrName is the extended attribute holding serialized WebDAV dead properties.
	DeadPropXattrName = "user.davd.props"
	// MaxDeadPropsSize caps total serialized dead properties per resource at 3 KiB
	// (below ext4's single-block xattr limit).
	MaxDeadPropsSize = 3 * 1024
)

var (
	// ErrPathTraversal is returned when a path contains ".." traversal segments.
	ErrPathTraversal = errors.New("path traversal is not allowed")
	// ErrForbiddenPath is returned when accessing reserved internal paths such as .davd-tmp.
	ErrForbiddenPath = errors.New("access to reserved path is forbidden")
	// ErrInvalidPath is returned for malformed paths (e.g., NUL bytes or empty targets).
	ErrInvalidPath = errors.New("invalid path")
	// ErrSymlink is returned when a symlink is encountered in storage.
	ErrSymlink = errors.New("symlinks are not allowed")
	// ErrDeadPropsTooLarge is returned when dead properties exceed MaxDeadPropsSize.
	ErrDeadPropsTooLarge = errors.New("dead properties exceed 3 KiB limit")
	// ErrXattrUnsupported is returned when the filesystem does not support user.* xattrs.
	ErrXattrUnsupported = errors.New("filesystem does not support user.* extended attributes")
	// ErrNotImplemented indicates an optional metadata method does not apply (e.g., ContentType on directories).
	ErrNotImplemented = errors.New("not implemented")
	// ErrIsDir is returned when attempting a file write over an existing directory.
	ErrIsDir = errors.New("target is a directory")
	// ErrNotDurable marks an error returned after a change (such as a rename) took effect but
	// its parent directory fsync failed: the change is visible, its durability is unknown.
	ErrNotDurable = errors.New("storage: change applied but not durable")
	// ErrMultipleFilesystems is returned at startup when a storage root is not on data_dir's filesystem.
	ErrMultipleFilesystems = errors.New("storage roots must reside on the same filesystem as data_dir")
)

// ReadFile is the handle returned by UserFS.OpenRead.
// For regular files, LocalFS returns a bare *os.File so net/http preserves zero-copy sendfile.
// For directories, LocalFS returns a wrapped handle that filters out .davd-tmp and symlinks.
type ReadFile interface {
	io.ReadCloser
	io.Seeker
	Stat() (os.FileInfo, error)
	ReadDir(n int) ([]os.DirEntry, error)
	Readdir(count int) ([]os.FileInfo, error)
}

// StagedUpload represents an in-progress atomic file upload staged inside the storage root.
// Close discards the staged file unless Commit has renamed it into place.
type StagedUpload interface {
	io.Writer
	// SetDeadProps stages an explicit dead-property set for the new inode, overriding the
	// default preservation of the replaced target's properties (used by COPY).
	SetDeadProps(props map[xml.Name]DeadProp) error
	// Sync applies dead properties to the staged inode, then fsyncs and closes the staged file.
	// It is idempotent and must not be called while holding an account commit lock.
	Sync(ctx context.Context) error
	// Commit calls Sync if needed, atomically renames the staged file into place, and fsyncs the
	// parent directory. It returns the committed resource's FileInfo and whether a file previously
	// existed at target. info is non-nil if and only if the rename took effect, even when err is
	// non-nil (a failed parent fsync after the rename).
	Commit(ctx context.Context) (info *FileInfo, existed bool, err error)
	// Close releases resources and discards any uncommitted staged file. Safe to call multiple times.
	Close() error
	// Size returns the number of bytes written to the staged file so far.
	Size() int64
}

// DeadProp represents a single WebDAV dead property stored on a resource.
type DeadProp struct {
	XMLName  xml.Name `json:"xml_name"`
	Lang     string   `json:"lang,omitempty"`
	InnerXML []byte   `json:"inner_xml,omitempty"`
}

// DeadPropPatch describes one set or remove operation on a resource's dead properties.
type DeadPropPatch struct {
	Remove bool
	Prop   DeadProp
}

// FileUnlinker is invoked by RemoveAllAccounted for every non-directory entry removed. It must
// call unlink exactly once and return its error; unlink reports the removed regular file's size.
type FileUnlinker func(unlink func() (size int64, err error)) error

// AccountedRemover is implemented by UserFS backends that can report each file's size as it is
// unlinked, so quota accounting credits exactly the bytes removed even when removal fails partway.
type AccountedRemover interface {
	RemoveAllAccounted(ctx context.Context, name string, perFile FileUnlinker) error
}

// UserFS is the confined per-root storage backend interface for a single user home or shared space.
// Callers open a UserFS for the duration of a request and call Close when the request completes.
type UserFS interface {
	Close() error

	// OpenRead opens an existing regular file or directory for reading.
	// Regular files are returned as bare *os.File to preserve sendfile.
	OpenRead(ctx context.Context, name string) (ReadFile, error)

	// Stat returns metadata (implementing ETager and ContentTyper) for name without following symlinks.
	Stat(ctx context.Context, name string) (*FileInfo, error)

	// WrapFileInfo wraps a raw os.FileInfo (e.g., from a bare *os.File.Stat) with ETag and ContentType.
	WrapFileInfo(fi os.FileInfo) *FileInfo

	// StageWrite opens a new staged upload inside the root's .davd-tmp directory targeting name.
	StageWrite(ctx context.Context, name string) (StagedUpload, error)

	// Mkdir creates a directory at name and fsyncs its parent.
	Mkdir(ctx context.Context, name string) error

	// RemoveAll removes name and any children, then fsyncs its parent.
	RemoveAll(ctx context.Context, name string) error

	// Rename atomically moves oldName to newName within the same storage root and fsyncs parent directories.
	Rename(ctx context.Context, oldName, newName string) error

	// DeadProps returns all WebDAV dead properties stored on name.
	DeadProps(ctx context.Context, name string) (map[xml.Name]DeadProp, error)

	// PatchDeadProps atomically applies patches to name's dead properties, enforcing MaxDeadPropsSize.
	PatchDeadProps(ctx context.Context, name string, patches []DeadPropPatch) error
}
