// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package webdav

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	iofs "io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// slashClean is equivalent to but slightly more efficient than
// path.Clean("/" + name).
func slashClean(name string) string {
	if name == "" || name[0] != '/' {
		name = "/" + name
	}
	return path.Clean(name)
}

// A FileSystem implements access to a collection of named files. The elements
// in a file path are separated by slash ('/', U+002F) characters, regardless
// of host operating system convention.
//
// Each method has the same semantics as the os package's function of the same
// name.
//
// Note that the os.Rename documentation says that "OS-specific restrictions
// might apply". In particular, whether or not renaming a file or directory
// overwriting another existing file or directory is an error is OS-dependent.
type FileSystem interface {
	Mkdir(ctx context.Context, name string, perm os.FileMode) error
	OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (File, error)
	RemoveAll(ctx context.Context, name string) error
	Rename(ctx context.Context, oldName, newName string) error
	Stat(ctx context.Context, name string) (os.FileInfo, error)
}

// A File is returned by a FileSystem's OpenFile method and can be served by a
// Handler.
//
// A File may optionally implement the DeadPropsHolder interface, if it can
// load and save dead properties.
type File interface {
	http.File
	io.Writer
}

// A Dir implements FileSystem using the native file system restricted to a
// specific directory tree.
//
// Dir does not prevent traversal of symbolic links within its directory tree,
// including links that reference locations outside of the tree.
//
// Dir does not prevent filesystem modifications which change the target
// of relative symbolic links. For example, moving a directory containing
// a symbolic link to "../target" may cause the link to point to a new target.
//
// While the FileSystem.OpenFile method takes '/'-separated paths, a Dir's
// string value is a filename on the native file system, not a URL, so it is
// separated by filepath.Separator, which isn't necessarily '/'.
//
// An empty Dir is treated as ".".
type Dir string

func (d Dir) resolve(name string) string {
	// This implementation is based on Dir.Open's code in the standard net/http package.
	if filepath.Separator != '/' && strings.IndexRune(name, filepath.Separator) >= 0 ||
		strings.Contains(name, "\x00") {
		return ""
	}
	dir := string(d)
	if dir == "" {
		dir = "."
	}
	return filepath.Join(dir, filepath.FromSlash(slashClean(name)))
}

func (d Dir) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	if name = d.resolve(name); name == "" {
		return os.ErrNotExist
	}
	return os.Mkdir(name, perm)
}

func (d Dir) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (File, error) {
	if name = d.resolve(name); name == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (d Dir) RemoveAll(ctx context.Context, name string) error {
	if name = d.resolve(name); name == "" {
		return os.ErrNotExist
	}
	if name == filepath.Clean(string(d)) {
		// Prohibit removing the virtual root directory.
		return os.ErrInvalid
	}
	return os.RemoveAll(name)
}

func (d Dir) Rename(ctx context.Context, oldName, newName string) error {
	if oldName = d.resolve(oldName); oldName == "" {
		return os.ErrNotExist
	}
	if newName = d.resolve(newName); newName == "" {
		return os.ErrNotExist
	}
	if root := filepath.Clean(string(d)); root == oldName || root == newName {
		// Prohibit renaming from or to the virtual root directory.
		return os.ErrInvalid
	}
	return os.Rename(oldName, newName)
}

func (d Dir) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if name = d.resolve(name); name == "" {
		return nil, os.ErrNotExist
	}
	return os.Stat(name)
}

// NewMemFS returns a new in-memory FileSystem implementation.
func NewMemFS() FileSystem {
	return &memFS{
		root: memFSNode{
			children: make(map[string]*memFSNode),
			mode:     0660 | os.ModeDir,
			modTime:  time.Now(),
		},
	}
}

// A memFS implements FileSystem, storing all metadata and actual file data
// in-memory. No limits on filesystem size are used, so it is not recommended
// this be used where the clients are untrusted.
//
// Concurrent access is permitted. The tree structure is protected by a mutex,
// and each node's contents and metadata are protected by a per-node mutex.
//
// TODO: Enforce file permissions.
type memFS struct {
	mu   sync.Mutex
	root memFSNode
}

// TODO: clean up and rationalize the walk/find code.

// walk walks the directory tree for the fullname, calling f at each step. If f
// returns an error, the walk will be aborted and return that same error.
//
// dir is the directory at that step, frag is the name fragment, and final is
// whether it is the final step. For example, walking "/foo/bar/x" will result
// in 3 calls to f:
//   - "/", "foo", false
//   - "/foo/", "bar", false
//   - "/foo/bar/", "x", true
//
// The frag argument will be empty only if dir is the root node and the walk
// ends at that root node.
func (fs *memFS) walk(op, fullname string, f func(dir *memFSNode, frag string, final bool) error) error {
	original := fullname
	fullname = slashClean(fullname)

	// Strip any leading "/"s to make fullname a relative path, as the walk
	// starts at fs.root.
	if fullname[0] == '/' {
		fullname = fullname[1:]
	}
	dir := &fs.root

	for {
		frag, remaining := fullname, ""
		i := strings.IndexRune(fullname, '/')
		final := i < 0
		if !final {
			frag, remaining = fullname[:i], fullname[i+1:]
		}
		if frag == "" && dir != &fs.root {
			panic("webdav: empty path fragment for a clean path")
		}
		if err := f(dir, frag, final); err != nil {
			return &os.PathError{
				Op:   op,
				Path: original,
				Err:  err,
			}
		}
		if final {
			break
		}
		child := dir.children[frag]
		if child == nil {
			return &os.PathError{
				Op:   op,
				Path: original,
				Err:  os.ErrNotExist,
			}
		}
		if !child.mode.IsDir() {
			return &os.PathError{
				Op:   op,
				Path: original,
				Err:  os.ErrInvalid,
			}
		}
		dir, fullname = child, remaining
	}
	return nil
}

// find returns the parent of the named node and the relative name fragment
// from the parent to the child. For example, if finding "/foo/bar/baz" then
// parent will be the node for "/foo/bar" and frag will be "baz".
//
// If the fullname names the root node, then parent, frag and err will be zero.
//
// find returns an error if the parent does not already exist or the parent
// isn't a directory, but it will not return an error per se if the child does
// not already exist. The error returned is either nil or an *os.PathError
// whose Op is op.
func (fs *memFS) find(op, fullname string) (parent *memFSNode, frag string, err error) {
	err = fs.walk(op, fullname, func(parent0 *memFSNode, frag0 string, final bool) error {
		if !final {
			return nil
		}
		if frag0 != "" {
			parent, frag = parent0, frag0
		}
		return nil
	})
	return parent, frag, err
}

func (fs *memFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	dir, frag, err := fs.find("mkdir", name)
	if err != nil {
		return err
	}
	if dir == nil {
		// We can't create the root.
		return os.ErrInvalid
	}
	if _, ok := dir.children[frag]; ok {
		return os.ErrExist
	}
	dir.children[frag] = &memFSNode{
		children: make(map[string]*memFSNode),
		mode:     perm.Perm() | os.ModeDir,
		modTime:  time.Now(),
	}
	return nil
}

func (fs *memFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (File, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	dir, frag, err := fs.find("open", name)
	if err != nil {
		return nil, err
	}
	var n *memFSNode
	if dir == nil {
		// We're opening the root.
		if runtime.GOOS == "zos" {
			if flag&os.O_WRONLY != 0 {
				return nil, os.ErrPermission
			}
		} else {
			if flag&(os.O_WRONLY|os.O_RDWR) != 0 {
				return nil, os.ErrPermission
			}
		}
		n, frag = &fs.root, "/"

	} else {
		n = dir.children[frag]
		if flag&(os.O_SYNC|os.O_APPEND) != 0 {
			// memFile doesn't support these flags yet.
			return nil, os.ErrInvalid
		}
		if flag&os.O_CREATE != 0 {
			if flag&os.O_EXCL != 0 && n != nil {
				return nil, os.ErrExist
			}
			if n == nil {
				n = &memFSNode{
					mode: perm.Perm(),
				}
				dir.children[frag] = n
			}
		}
		if n == nil {
			return nil, os.ErrNotExist
		}
		if flag&(os.O_WRONLY|os.O_RDWR) != 0 && flag&os.O_TRUNC != 0 {
			n.mu.Lock()
			n.data = nil
			n.mu.Unlock()
		}
	}

	children := make([]os.FileInfo, 0, len(n.children))
	for cName, c := range n.children {
		children = append(children, c.stat(cName))
	}
	return &memFile{
		n:                n,
		nameSnapshot:     frag,
		childrenSnapshot: children,
	}, nil
}

func (fs *memFS) RemoveAll(ctx context.Context, name string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	dir, frag, err := fs.find("remove", name)
	if err != nil {
		return err
	}
	if dir == nil {
		// We can't remove the root.
		return os.ErrInvalid
	}
	delete(dir.children, frag)
	return nil
}

func (fs *memFS) Rename(ctx context.Context, oldName, newName string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	oldName = slashClean(oldName)
	newName = slashClean(newName)
	if oldName == newName {
		return nil
	}
	if strings.HasPrefix(newName, oldName+"/") {
		// We can't rename oldName to be a sub-directory of itself.
		return os.ErrInvalid
	}

	oDir, oFrag, err := fs.find("rename", oldName)
	if err != nil {
		return err
	}
	if oDir == nil {
		// We can't rename from the root.
		return os.ErrInvalid
	}

	nDir, nFrag, err := fs.find("rename", newName)
	if err != nil {
		return err
	}
	if nDir == nil {
		// We can't rename to the root.
		return os.ErrInvalid
	}

	oNode, ok := oDir.children[oFrag]
	if !ok {
		return os.ErrNotExist
	}
	if oNode.children != nil {
		if nNode, ok := nDir.children[nFrag]; ok {
			if nNode.children == nil {
				return errNotADirectory
			}
			if len(nNode.children) != 0 {
				return errDirectoryNotEmpty
			}
		}
	}
	delete(oDir.children, oFrag)
	nDir.children[nFrag] = oNode
	return nil
}

func (fs *memFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	dir, frag, err := fs.find("stat", name)
	if err != nil {
		return nil, err
	}
	if dir == nil {
		// We're stat'ting the root.
		return fs.root.stat("/"), nil
	}
	if n, ok := dir.children[frag]; ok {
		return n.stat(path.Base(name)), nil
	}
	return nil, os.ErrNotExist
}

// A memFSNode represents a single entry in the in-memory filesystem and also
// implements os.FileInfo.
type memFSNode struct {
	// children is protected by memFS.mu.
	children map[string]*memFSNode

	mu        sync.Mutex
	data      []byte
	mode      os.FileMode
	modTime   time.Time
	deadProps map[xml.Name]Property
}

func (n *memFSNode) stat(name string) *memFileInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	return &memFileInfo{
		name:    name,
		size:    int64(len(n.data)),
		mode:    n.mode,
		modTime: n.modTime,
	}
}

func (n *memFSNode) DeadProps() (map[xml.Name]Property, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.deadProps) == 0 {
		return nil, nil
	}
	ret := make(map[xml.Name]Property, len(n.deadProps))
	for k, v := range n.deadProps {
		ret[k] = v
	}
	return ret, nil
}

func (n *memFSNode) Patch(patches []Proppatch) ([]Propstat, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	pstat := Propstat{Status: http.StatusOK}
	for _, patch := range patches {
		for _, p := range patch.Props {
			pstat.Props = append(pstat.Props, Property{XMLName: p.XMLName})
			if patch.Remove {
				delete(n.deadProps, p.XMLName)
				continue
			}
			if n.deadProps == nil {
				n.deadProps = map[xml.Name]Property{}
			}
			n.deadProps[p.XMLName] = p
		}
	}
	return []Propstat{pstat}, nil
}

type memFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
}

func (f *memFileInfo) Name() string       { return f.name }
func (f *memFileInfo) Size() int64        { return f.size }
func (f *memFileInfo) Mode() os.FileMode  { return f.mode }
func (f *memFileInfo) ModTime() time.Time { return f.modTime }
func (f *memFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f *memFileInfo) Sys() interface{}   { return nil }

// A memFile is a File implementation for a memFSNode. It is a per-file (not
// per-node) read/write position, and a snapshot of the memFS' tree structure
// (a node's name and children) for that node.
type memFile struct {
	n                *memFSNode
	nameSnapshot     string
	childrenSnapshot []os.FileInfo
	// pos is protected by n.mu.
	pos int
}

// A *memFile implements the optional DeadPropsHolder interface.
var _ DeadPropsHolder = (*memFile)(nil)

func (f *memFile) DeadProps() (map[xml.Name]Property, error)     { return f.n.DeadProps() }
func (f *memFile) Patch(patches []Proppatch) ([]Propstat, error) { return f.n.Patch(patches) }

func (f *memFile) Close() error {
	return nil
}

func (f *memFile) Read(p []byte) (int, error) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	if f.n.mode.IsDir() {
		return 0, os.ErrInvalid
	}
	if f.pos >= len(f.n.data) {
		return 0, io.EOF
	}
	n := copy(p, f.n.data[f.pos:])
	f.pos += n
	return n, nil
}

func (f *memFile) Readdir(count int) ([]os.FileInfo, error) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	if !f.n.mode.IsDir() {
		return nil, os.ErrInvalid
	}
	old := f.pos
	if old >= len(f.childrenSnapshot) {
		// The os.File Readdir docs say that at the end of a directory,
		// the error is io.EOF if count > 0 and nil if count <= 0.
		if count > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	if count > 0 {
		f.pos += count
		if f.pos > len(f.childrenSnapshot) {
			f.pos = len(f.childrenSnapshot)
		}
	} else {
		f.pos = len(f.childrenSnapshot)
		old = 0
	}
	return f.childrenSnapshot[old:f.pos], nil
}

func (f *memFile) Seek(offset int64, whence int) (int64, error) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	npos := f.pos
	// TODO: How to handle offsets greater than the size of system int?
	switch whence {
	case io.SeekStart:
		npos = int(offset)
	case io.SeekCurrent:
		npos += int(offset)
	case io.SeekEnd:
		npos = len(f.n.data) + int(offset)
	default:
		npos = -1
	}
	if npos < 0 {
		return 0, os.ErrInvalid
	}
	f.pos = npos
	return int64(f.pos), nil
}

func (f *memFile) Stat() (os.FileInfo, error) {
	return f.n.stat(f.nameSnapshot), nil
}

func (f *memFile) Write(p []byte) (int, error) {
	lenp := len(p)
	f.n.mu.Lock()
	defer f.n.mu.Unlock()

	if f.n.mode.IsDir() {
		return 0, os.ErrInvalid
	}
	if f.pos < len(f.n.data) {
		n := copy(f.n.data[f.pos:], p)
		f.pos += n
		p = p[n:]
	} else if f.pos > len(f.n.data) {
		// Write permits the creation of holes, if we've seek'ed past the
		// existing end of file.
		if f.pos <= cap(f.n.data) {
			oldLen := len(f.n.data)
			f.n.data = f.n.data[:f.pos]
			hole := f.n.data[oldLen:]
			for i := range hole {
				hole[i] = 0
			}
		} else {
			d := make([]byte, f.pos, f.pos+len(p))
			copy(d, f.n.data)
			f.n.data = d
		}
	}

	if len(p) > 0 {
		// We should only get here if f.pos == len(f.n.data).
		f.n.data = append(f.n.data, p...)
		f.pos = len(f.n.data)
	}
	f.n.modTime = time.Now()
	return lenp, nil
}

// isChildPath reports whether dst is inside src (e.g., src="/a", dst="/a/b").
func isChildPath(src, dst string) bool {
	s := slashClean(src)
	d := slashClean(dst)
	if s == "/" {
		return d != "/"
	}
	return strings.HasPrefix(d, s+"/")
}

func moveFiles(ctx context.Context, fs FileSystem, src, dst string, overwrite bool) (status int, err error) {
	return moveFilesWithLimit(ctx, fs, src, dst, overwrite, defaultMaxCopyEntries)
}

// moveFilesWithLimit moves files and/or directories from src to dst.
//
// See section 9.9.4 for when various HTTP status codes apply.
func moveFilesWithLimit(ctx context.Context, fs FileSystem, src, dst string, overwrite bool, maxCopyEntries int) (status int, err error) {
	if isChildPath(src, dst) {
		return http.StatusForbidden, errDestinationChildOfSource
	}

	srcFI, err := fs.Stat(ctx, src)
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusForbidden), err
	}

	// Verify destination parent collection exists (RFC 4918 §9.9.4 -> 409 Conflict).
	dstParent := path.Dir(slashClean(dst))
	if dstParent != "/" {
		pfi, err := fs.Stat(ctx, dstParent)
		if err != nil {
			if os.IsNotExist(err) {
				return http.StatusConflict, err
			}
			return mapFSError(err, http.StatusForbidden), err
		}
		if !pfi.IsDir() {
			return http.StatusConflict, os.ErrInvalid
		}
	}

	created := false
	if dstFI, err := fs.Stat(ctx, dst); err != nil {
		if !os.IsNotExist(err) {
			return mapFSError(err, http.StatusForbidden), err
		}
		created = true
	} else if !overwrite {
		return http.StatusPreconditionFailed, os.ErrExist
	} else if srcFI.IsDir() || dstFI.IsDir() {
		// Section 9.9.3 says that "If a resource exists at the destination
		// and the Overwrite header is "T", then prior to performing the move,
		// the server must perform a DELETE with "Depth: infinity" on the
		// destination resource.
		if err := fs.RemoveAll(ctx, dst); err != nil {
			return mapFSError(err, http.StatusForbidden), err
		}
	}
	// A non-collection destination is left in place: Rename replaces it atomically,
	// and the cross-mount fallback commits over it like PUT, so a failed MOVE never
	// loses the original destination.
	if err := fs.Rename(ctx, src, dst); err != nil {
		if errors.Is(err, ErrCrossMount) {
			// Cross-mount MOVE: copy + delete. Not atomic; partial delete failure returns 207 (§4.1).
			cStatus, cErr := copyFiles(ctx, fs, src, dst, true, infiniteDepth, maxCopyEntries)
			if cErr != nil {
				return cStatus, cErr
			}
			if delErr := fs.RemoveAll(ctx, src); delErr != nil {
				return StatusMulti, &partialError{
					failures: []memberFailure{{path: src, status: mapFSError(delErr, http.StatusForbidden)}},
					err:      delErr,
				}
			}
			if created {
				return http.StatusCreated, nil
			}
			return http.StatusNoContent, nil
		}
		if os.IsNotExist(err) {
			return http.StatusConflict, err
		}
		return mapFSError(err, http.StatusForbidden), err
	}
	if created {
		return http.StatusCreated, nil
	}
	return http.StatusNoContent, nil
}

func copyProps(dst, src File) error {
	d, ok := dst.(DeadPropsHolder)
	if !ok {
		return nil
	}
	s, ok := src.(DeadPropsHolder)
	if !ok {
		return nil
	}
	m, err := s.DeadProps()
	if err != nil {
		return err
	}
	if len(m) == 0 {
		return nil
	}
	props := make([]Property, 0, len(m))
	for _, prop := range m {
		props = append(props, prop)
	}
	_, err = d.Patch([]Proppatch{{Props: props}})
	return err
}

func copyDeadPropsByPath(ctx context.Context, fs FileSystem, src, dst string) error {
	dpfs, ok := fs.(DeadPropsFileSystem)
	if !ok {
		return nil
	}
	m, err := dpfs.DeadProps(ctx, src)
	if err != nil {
		return err
	}
	if len(m) == 0 {
		return nil
	}
	props := make([]Property, 0, len(m))
	for _, prop := range m {
		props = append(props, prop)
	}
	_, err = dpfs.PatchDeadProps(ctx, dst, []Proppatch{{Props: props}})
	return err
}

type copyLimiter struct {
	maxEntries int
	count      int
	// touched records that the copy modified the destination, so a failure can
	// no longer be reported as a plain error status (RFC 4918 §9.8.5).
	touched bool
}

func (c *copyLimiter) inc() error {
	c.count++
	if c.maxEntries > 0 && c.count > c.maxEntries {
		return errCopyEntryLimitExceeded
	}
	return nil
}

// copyFiles copies files and/or directories from src to dst, enforcing maxEntries
// and cleaning up newly-created partial destinations on failure.
//
// See section 9.8.5 for when various HTTP status codes apply.
func copyFiles(ctx context.Context, fs FileSystem, src, dst string, overwrite bool, depth int, maxEntries int) (status int, err error) {
	if isChildPath(src, dst) {
		return http.StatusForbidden, errDestinationChildOfSource
	}

	// Verify destination parent exists before removing or creating anything (RFC 4918 §9.8.5 -> 409).
	dstParent := path.Dir(slashClean(dst))
	if dstParent != "/" {
		pfi, err := fs.Stat(ctx, dstParent)
		if err != nil {
			if os.IsNotExist(err) {
				return http.StatusConflict, err
			}
			return mapFSError(err, http.StatusForbidden), err
		}
		if !pfi.IsDir() {
			return http.StatusConflict, os.ErrInvalid
		}
	}

	// Check whether top-level destination existed before COPY so we can clean up partial trees on failure.
	dstExisted := true
	if _, err := fs.Stat(ctx, dst); err != nil {
		if os.IsNotExist(err) {
			dstExisted = false
		} else {
			return mapFSError(err, http.StatusForbidden), err
		}
	}

	limiter := &copyLimiter{maxEntries: maxEntries}
	status, err = copyFilesRecursive(ctx, fs, src, dst, overwrite, depth, 0, limiter)
	if err == nil {
		return status, nil
	}
	failed := memberFailure{path: dst, status: status}
	var cme *copyMemberError
	if errors.As(err, &cme) {
		failed = memberFailure{path: cme.path, status: cme.status}
	}
	if !dstExisted {
		// A newly created destination that is fully removed leaves nothing changed.
		if cleanupErr := removeCreatedTree(ctx, fs, dst); cleanupErr == nil || os.IsNotExist(cleanupErr) {
			return status, err
		}
		return StatusMulti, &partialError{failures: []memberFailure{failed}, err: err}
	}
	if !limiter.touched {
		return status, err
	}
	return StatusMulti, &partialError{failures: []memberFailure{failed}, err: err}
}

// copyMemberError records which destination member a recursive COPY failed on.
type copyMemberError struct {
	path   string
	status int
	err    error
}

func (e *copyMemberError) Error() string { return e.err.Error() }
func (e *copyMemberError) Unwrap() error { return e.err }

func copyFilesRecursive(ctx context.Context, fs FileSystem, src, dst string, overwrite bool, depth int, recursion int, limiter *copyLimiter) (status int, err error) {
	if recursion == maxCopyDepth {
		// A resource limit like the entry cap, not a server fault.
		return StatusInsufficientStorage, errRecursionTooDeep
	}
	recursion++

	if err := limiter.inc(); err != nil {
		return StatusInsufficientStorage, err
	}

	srcFile, err := fs.OpenFile(ctx, src, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusInternalServerError), err
	}
	defer srcFile.Close()
	srcStat, err := srcFile.Stat()
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusInternalServerError), err
	}
	srcPerm := srcStat.Mode() & os.ModePerm

	created := false
	if dstFI, err := fs.Stat(ctx, dst); err != nil {
		if os.IsNotExist(err) {
			created = true
		} else {
			return mapFSError(err, http.StatusForbidden), err
		}
	} else {
		if !overwrite {
			return http.StatusPreconditionFailed, os.ErrExist
		}
		// A file replacing a file is committed atomically over the destination by
		// StagedFileSystem, so a failed copy leaves the original intact.
		_, staged := fs.(StagedFileSystem)
		if !staged || srcStat.IsDir() || dstFI.IsDir() {
			if err := fs.RemoveAll(ctx, dst); err != nil && !os.IsNotExist(err) {
				// A refusal removes nothing; any other failure may be partial.
				limiter.touched = limiter.touched || !isPolicyRefusal(err)
				return mapFSError(err, http.StatusForbidden), err
			}
			limiter.touched = true
		}
	}

	if srcStat.IsDir() {
		if err := fs.Mkdir(ctx, dst, srcPerm); err != nil {
			if os.IsNotExist(err) {
				return http.StatusConflict, err
			}
			return mapFSError(err, http.StatusForbidden), err
		}
		limiter.touched = true
		if err := copyDeadPropsByPath(ctx, fs, src, dst); err != nil {
			return mapFSError(err, http.StatusInternalServerError), err
		}
		if depth == infiniteDepth {
			children, err := srcFile.Readdir(-1)
			if err != nil {
				return mapFSError(err, http.StatusForbidden), err
			}
			for _, c := range children {
				name := c.Name()
				s := path.Join(src, name)
				d := path.Join(dst, name)
				cStatus, cErr := copyFilesRecursive(ctx, fs, s, d, overwrite, depth, recursion, limiter)
				if cErr != nil {
					var cme *copyMemberError
					if !errors.As(cErr, &cme) {
						cErr = &copyMemberError{path: d, status: cStatus, err: cErr}
					}
					return cStatus, cErr
				}
			}
		}
	} else {
		var quotaRes QuotaReservation
		if qr, ok := fs.(QuotaReserver); ok {
			rCtx, res, qErr := qr.ReserveQuota(ctx, dst, srcStat.Size())
			if qErr != nil {
				return mapFSError(qErr, StatusInsufficientStorage), qErr
			}
			ctx = rCtx
			quotaRes = res
		}
		releaseQuota := func() {
			if quotaRes != nil {
				quotaRes.Release()
				quotaRes = nil
			}
		}
		defer releaseQuota()

		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)

		if sfs, ok := fs.(StagedFileSystem); ok {
			staged, err := sfs.StageWrite(ctx, dst)
			if err != nil {
				if os.IsNotExist(err) {
					return http.StatusConflict, err
				}
				return mapFSError(err, http.StatusForbidden), err
			}
			if _, copyErr := io.CopyBuffer(staged, srcFile, *bufPtr); copyErr != nil {
				_ = staged.Close()
				return mapFSError(copyErr, http.StatusInternalServerError), copyErr
			}
			// Stage the source's dead properties on the new inode so content and properties
			// replace the destination atomically in one rename.
			propsStaged := false
			if ds, ok := staged.(DeadPropsStager); ok {
				props, propsErr := loadDeadProps(ctx, fs, src)
				if propsErr == nil {
					propsErr = ds.SetDeadProps(props)
				}
				if propsErr != nil {
					_ = staged.Close()
					return mapFSError(propsErr, http.StatusInternalServerError), propsErr
				}
				propsStaged = true
			}
			if _, _, commitErr := staged.Commit(ctx); commitErr != nil {
				_ = staged.Close()
				return mapFSError(commitErr, http.StatusInternalServerError), commitErr
			}
			limiter.touched = true
			if !propsStaged {
				if propsErr := copyDeadPropsByPath(ctx, fs, src, dst); propsErr != nil {
					return mapFSError(propsErr, http.StatusInternalServerError), propsErr
				}
			}
		} else {
			dstFile, err := fs.OpenFile(ctx, dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, srcPerm)
			if err != nil {
				if os.IsNotExist(err) {
					return http.StatusConflict, err
				}
				return mapFSError(err, http.StatusForbidden), err
			}
			limiter.touched = true
			_, copyErr := io.CopyBuffer(dstFile, srcFile, *bufPtr)
			propsErr := copyProps(dstFile, srcFile)
			closeErr := dstFile.Close()
			if copyErr != nil {
				return mapFSError(copyErr, http.StatusInternalServerError), copyErr
			}
			if propsErr != nil {
				return mapFSError(propsErr, http.StatusInternalServerError), propsErr
			}
			if closeErr != nil {
				return mapFSError(closeErr, http.StatusInternalServerError), closeErr
			}
			if propsErr := copyDeadPropsByPath(ctx, fs, src, dst); propsErr != nil {
				return mapFSError(propsErr, http.StatusInternalServerError), propsErr
			}
		}
	}

	if created {
		return http.StatusCreated, nil
	}
	return http.StatusNoContent, nil
}

// walkFS traverses filesystem fs starting at name up to depth levels.
//
// Allowed values for depth are 0, 1 or infiniteDepth. For each visited node,
// walkFS calls walkFn. If a visited file system node is a directory and
// walkFn returns filepath.SkipDir, walkFS will skip traversal of this node.
func walkFS(ctx context.Context, fs FileSystem, depth int, name string, info os.FileInfo, walkFn filepath.WalkFunc) error {
	info = wrapFileInfo(fs, info)
	err := walkFn(name, info, nil)
	if err != nil {
		if info.IsDir() && err == filepath.SkipDir {
			return nil
		}
		return err
	}
	if !info.IsDir() || depth == 0 {
		return nil
	}
	childDepth := depth
	if depth == 1 {
		childDepth = 0
	}

	f, err := fs.OpenFile(ctx, name, os.O_RDONLY, 0)
	if err != nil {
		return walkFn(name, info, err)
	}

	// Fast path: stream directory entries in batches via fs.ReadDirFile without
	// re-opening or re-statting each entry.
	if rdf, ok := f.(iofs.ReadDirFile); ok && childDepth == 0 {
		defer f.Close()
		for {
			entries, readErr := rdf.ReadDir(propfindDirBatchSize)
			for _, entry := range entries {
				filename := path.Join(name, entry.Name())
				childInfo, infoErr := entry.Info()
				if infoErr != nil {
					if os.IsNotExist(infoErr) {
						continue
					}
					if err := walkFn(filename, nil, infoErr); err != nil && err != filepath.SkipDir {
						return err
					}
					continue
				}
				childInfo = wrapFileInfo(fs, childInfo)
				if err := walkFn(filename, childInfo, nil); err != nil {
					if !childInfo.IsDir() || err != filepath.SkipDir {
						return err
					}
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				return walkFn(name, info, readErr)
			}
		}
		return nil
	}

	fileInfos, err := f.Readdir(0)
	f.Close()
	if err != nil {
		return walkFn(name, info, err)
	}

	for _, fileInfo := range fileInfos {
		filename := path.Join(name, fileInfo.Name())
		fileInfo = wrapFileInfo(fs, fileInfo)
		err = walkFS(ctx, fs, childDepth, filename, fileInfo, walkFn)
		if err != nil {
			if !fileInfo.IsDir() || err != filepath.SkipDir {
				return err
			}
		}
	}
	return nil
}
