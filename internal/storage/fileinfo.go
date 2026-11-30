package storage

import (
	"context"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	if st, ok := fi.FileInfo.Sys().(*syscall.Stat_t); ok && st != nil {
		return fmt.Sprintf(`"%x-%x-%x"`, st.Ino, fi.FileInfo.Size(), fi.FileInfo.ModTime().UnixNano()), nil
	}
	return fmt.Sprintf(`"%x-%x"`, fi.FileInfo.Size(), fi.FileInfo.ModTime().UnixNano()), nil
}

// ContentType returns an extension-based MIME type for regular files, falling back to
// application/octet-stream without sniffing contents. Directories return ErrNotImplemented.
func (fi *FileInfo) ContentType(context.Context) (string, error) {
	if fi.FileInfo.IsDir() {
		return "", ErrNotImplemented
	}
	ext := strings.ToLower(filepath.Ext(fi.Name()))
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct, nil
		}
		if ct, ok := fallbackMIMETypes[ext]; ok {
			return ct, nil
		}
	}
	return "application/octet-stream", nil
}
