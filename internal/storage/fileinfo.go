package storage

import (
	"context"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// fallbackMIMETypes covers common extensions that may be absent when /etc/mime.types
// is not present (e.g., distroless containers).
var fallbackMIMETypes = map[string]string{
	".txt":   "text/plain; charset=utf-8",
	".md":    "text/markdown; charset=utf-8",
	".csv":   "text/csv; charset=utf-8",
	".yaml":  "application/yaml",
	".yml":   "application/yaml",
	".toml":  "application/toml",
	".ico":   "image/x-icon",
	".mp3":   "audio/mpeg",
	".mp4":   "video/mp4",
	".mov":   "video/quicktime",
	".zip":   "application/zip",
	".gz":    "application/gzip",
	".tar":   "application/x-tar",
	".zst":   "application/zstd",
	".woff":  "font/woff",
	".woff2": "font/woff2",
}

// FileInfo wraps os.FileInfo to implement strong inode-based ETags and
// extension-based ContentType without ever sniffing file contents.
type FileInfo struct {
	os.FileInfo
	nameOverride string
}

// WrapFileInfo wraps fi in a *FileInfo. If fi is already a *FileInfo, it is returned as-is.
func WrapFileInfo(fi os.FileInfo) *FileInfo {
	if fi == nil {
		return nil
	}
	if wrapped, ok := fi.(*FileInfo); ok {
		return wrapped
	}
	return &FileInfo{FileInfo: fi}
}

// WrapFileInfoNamed wraps fi while overriding Name() (used when statting a staged temp file
// before renaming it to its final name).
func WrapFileInfoNamed(fi os.FileInfo, name string) *FileInfo {
	if fi == nil {
		return nil
	}
	if wrapped, ok := fi.(*FileInfo); ok {
		return &FileInfo{FileInfo: wrapped.FileInfo, nameOverride: name}
	}
	return &FileInfo{FileInfo: fi, nameOverride: name}
}

// Name returns the base name of the file.
func (fi *FileInfo) Name() string {
	if fi.nameOverride != "" {
		return fi.nameOverride
	}
	return fi.FileInfo.Name()
}

// ETag returns a strong quoted ETag derived from (inode, size, mtime_ns).
func (fi *FileInfo) ETag(context.Context) (string, error) {
	var buf [64]byte
	return string(fi.AppendETag(buf[:0])), nil
}

// AppendETag appends the strong quoted ETag to dst with zero heap allocations.
func (fi *FileInfo) AppendETag(dst []byte) []byte {
	if sfi, ok := fi.FileInfo.(*statFileInfo); ok {
		return sfi.AppendETag(dst)
	}
	if st, ok := fi.FileInfo.Sys().(*syscall.Stat_t); ok && st != nil {
		return appendInodeETag(dst, st.Ino, fi.FileInfo.Size(), fi.FileInfo.ModTime().UnixNano())
	}
	dst = append(dst, '"')
	dst = strconv.AppendInt(dst, fi.FileInfo.Size(), 16)
	dst = append(dst, '-')
	dst = strconv.AppendInt(dst, fi.FileInfo.ModTime().UnixNano(), 16)
	return append(dst, '"')
}

func appendInodeETag(dst []byte, ino uint64, size, mtimeNS int64) []byte {
	dst = append(dst, '"')
	dst = strconv.AppendUint(dst, ino, 16)
	dst = append(dst, '-')
	dst = strconv.AppendInt(dst, size, 16)
	dst = append(dst, '-')
	dst = strconv.AppendInt(dst, mtimeNS, 16)
	return append(dst, '"')
}

// ContentType returns an extension-based MIME type for regular files, falling back to
// application/octet-stream without sniffing contents. Directories return ErrNotImplemented.
func (fi *FileInfo) ContentType(context.Context) (string, error) {
	if fi.FileInfo.IsDir() {
		return "", ErrNotImplemented
	}
	return contentTypeForName(fi.Name()), nil
}

func contentTypeForName(name string) string {
	ext := filepath.Ext(name)
	if ext != "" {
		// Fast lowercase check without allocating when already lowercase ASCII.
		ext = lowerASCII(ext)
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
		if ct, ok := fallbackMIMETypes[ext]; ok {
			return ct
		}
	}
	return "application/octet-stream"
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

// statFileInfo implements os.FileInfo, ETager, and ContentTyper directly from
// a unix.Stat_t obtained via fstatat, avoiding double wrapper allocation.
type statFileInfo struct {
	name    string
	size    int64
	mode    fs.FileMode
	modTime time.Time
	ino     uint64
}

func makeStatFileInfo(name string, st *unix.Stat_t) statFileInfo {
	mode := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	return statFileInfo{
		name:    name,
		size:    st.Size,
		mode:    mode,
		modTime: statMtime(st),
		ino:     st.Ino,
	}
}

func (s *statFileInfo) Name() string       { return s.name }
func (s *statFileInfo) Size() int64        { return s.size }
func (s *statFileInfo) Mode() fs.FileMode  { return s.mode }
func (s *statFileInfo) ModTime() time.Time { return s.modTime }
func (s *statFileInfo) IsDir() bool        { return s.mode.IsDir() }
func (s *statFileInfo) Sys() any           { return nil }

func (s *statFileInfo) ETag(context.Context) (string, error) {
	var buf [64]byte
	return string(s.AppendETag(buf[:0])), nil
}

func (s *statFileInfo) AppendETag(dst []byte) []byte {
	return appendInodeETag(dst, s.ino, s.size, s.modTime.UnixNano())
}

func (s *statFileInfo) ContentType(context.Context) (string, error) {
	if s.mode.IsDir() {
		return "", ErrNotImplemented
	}
	return contentTypeForName(s.name), nil
}
