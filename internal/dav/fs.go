package dav

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	iofs "io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/abraham/davd/internal/dav/webdav"
	"github.com/abraham/davd/internal/storage"
)

// Mount binds a virtual path prefix (e.g., "/home" or "/shared/team") to a storage.UserFS.
type Mount struct {
	Prefix   string
	RootKey  string
	FS       storage.UserFS
	ReadOnly bool
}

// CompositeFS routes WebDAV filesystem operations across virtual top-level collections
// ("/" and "/shared") and mounted storage.UserFS roots ("/home", "/shared/<name>"),
// optionally restricted to a segment-boundary pathPrefix scope (§4.1).
type CompositeFS struct {
	mounts       []Mount
	pathPrefix   string
	quotaMgr     *storage.QuotaManager
	hasShares    bool
	shareNames   []string
	virtualMtime time.Time
}

var (
	_ webdav.FileSystem          = (*CompositeFS)(nil)
	_ webdav.FileInfoWrapper     = (*CompositeFS)(nil)
	_ webdav.StagedFileSystem    = (*CompositeFS)(nil)
	_ webdav.DeadPropsFileSystem = (*CompositeFS)(nil)
	_ webdav.QuotaReserver       = (*CompositeFS)(nil)
)

// NewCompositeFS builds a CompositeFS from the request's mounted roots.
func NewCompositeFS(mounts []Mount) *CompositeFS {
	return NewScopedCompositeFS(mounts, "", nil)
}

// NewScopedCompositeFS builds a CompositeFS optionally constrained to pathPrefix
// (cleaned, NFC-normalized segment boundary) and optional QuotaManager. Ancestor
// collections expose only the single child leading toward pathPrefix for navigation;
// all other paths return 403.
func NewScopedCompositeFS(mounts []Mount, pathPrefix string, quotaMgr *storage.QuotaManager) *CompositeFS {
	cleaned := make([]Mount, len(mounts))
	var shareNames []string
	for i, m := range mounts {
		m.Prefix = cleanMountPath(m.Prefix)
		cleaned[i] = m
		if after, ok := strings.CutPrefix(m.Prefix, "/shared/"); ok {
			name := after
			if name != "" && !strings.Contains(name, "/") {
				shareNames = append(shareNames, name)
			}
		}
	}
	slices.Sort(shareNames)

	scope := ""
	if strings.TrimSpace(pathPrefix) != "" {
		sc := cleanMountPath(storage.NormalizePath(pathPrefix))
		if sc != "/" {
			scope = sc
		}
	}

	return &CompositeFS{
		mounts:       cleaned,
		pathPrefix:   scope,
		quotaMgr:     quotaMgr,
		hasShares:    len(shareNames) > 0,
		shareNames:   shareNames,
		virtualMtime: time.Unix(0, 0).UTC(),
	}
}

// ReserveQuota reserves expectedSize bytes against the destination mount's quota account
// before streaming a PUT or COPY body (enabling early 507 rejection on Expect: 100-continue).
func (c *CompositeFS) ReserveQuota(ctx context.Context, name string, expectedSize int64) (context.Context, webdav.QuotaReservation, error) {
	if c.quotaMgr == nil {
		return ctx, noopQuotaReservation{}, nil
	}
	if c.checkScope(name) != scopeAllowed {
		return ctx, nil, webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(name); ok {
		return ctx, nil, webdav.ErrMethodNotAllowed
	}
	m, rel, ok := c.resolve(name)
	if !ok || m.ReadOnly {
		return ctx, nil, webdav.ErrForbidden
	}
	if rel == "/" {
		return ctx, nil, webdav.ErrMethodNotAllowed
	}
	res, err := c.quotaMgr.Reserve(m.RootKey, expectedSize)
	if err != nil {
		return ctx, nil, mapStorageErr(err)
	}
	return storage.WithPreReservation(ctx, res), res, nil
}

type noopQuotaReservation struct{}

func (noopQuotaReservation) Release() {}

type scopeRelation int

const (
	scopeAllowed scopeRelation = iota
	scopeAncestor
	scopeDenied
)

func (c *CompositeFS) checkScope(name string) scopeRelation {
	if c.pathPrefix == "" {
		return scopeAllowed
	}
	clean := cleanMountPath(storage.NormalizePath(name))
	if clean == c.pathPrefix || strings.HasPrefix(clean, c.pathPrefix+"/") {
		return scopeAllowed
	}
	if clean == "/" || strings.HasPrefix(c.pathPrefix, clean+"/") {
		return scopeAncestor
	}
	return scopeDenied
}

// nextSegmentTowardScope returns the immediate child segment under ancestor leading toward c.pathPrefix.
func (c *CompositeFS) nextSegmentTowardScope(ancestor string) string {
	clean := cleanMountPath(storage.NormalizePath(ancestor))
	var rest string
	if clean == "/" {
		rest = strings.TrimPrefix(c.pathPrefix, "/")
	} else {
		rest = strings.TrimPrefix(c.pathPrefix, clean+"/")
	}
	seg, _, _ := strings.Cut(rest, "/")
	return seg
}

func (c *CompositeFS) resolve(name string) (mount *Mount, rel string, ok bool) {
	clean := cleanMountPath(storage.NormalizePath(name))
	for i := range c.mounts {
		m := &c.mounts[i]
		if clean == m.Prefix {
			return m, "/", true
		}
		if strings.HasPrefix(clean, m.Prefix+"/") {
			return m, strings.TrimPrefix(clean, m.Prefix), true
		}
	}
	return nil, "", false
}

func (c *CompositeFS) isVirtualDir(name string) (string, bool) {
	clean := cleanMountPath(storage.NormalizePath(name))
	if clean == "/" {
		return "/", true
	}
	if clean == "/shared" && c.hasShares {
		return "/shared", true
	}
	return "", false
}

// WrapFileInfo attaches ETag and ContentType to raw os.FileInfo from bare *os.File handles.
// Values already implementing ETager and ContentTyper (such as statFileInfo from ReadDir)
// are returned directly without allocating another wrapper.
func (c *CompositeFS) WrapFileInfo(fi os.FileInfo) os.FileInfo {
	if fi == nil {
		return nil
	}
	if _, ok := fi.(webdav.ETager); ok {
		if _, ok := fi.(webdav.ContentTyper); ok {
			return fi
		}
	}
	return storage.WrapFileInfo(fi)
}

func (c *CompositeFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	relScope := c.checkScope(name)
	if relScope == scopeDenied {
		return nil, webdav.ErrForbidden
	}
	if vpath, ok := c.isVirtualDir(name); ok {
		base := "/"
		if vpath != "/" {
			base = path.Base(vpath)
		}
		return &virtualDirInfo{name: base, modTime: c.virtualMtime}, nil
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	fi, err := m.FS.Stat(ctx, rel)
	if err != nil {
		return nil, mapStorageErr(err)
	}
	if rel == "/" {
		return storage.WrapFileInfoNamed(fi, path.Base(m.Prefix)), nil
	}
	return fi, nil
}

func (c *CompositeFS) OpenFile(ctx context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		// Writes must go through StageWrite; OpenFile is read-only.
		return nil, webdav.ErrForbidden
	}

	relScope := c.checkScope(name)
	if relScope == scopeDenied {
		return nil, webdav.ErrForbidden
	}

	if relScope == scopeAncestor {
		// Return a filtered directory view showing only the single child leading toward pathPrefix (§4.1),
		// never synthesizing entries for unauthorized/unmounted shares.
		clean := cleanMountPath(storage.NormalizePath(name))
		nextSeg := c.nextSegmentTowardScope(clean)
		dirName := "/"
		if clean != "/" {
			dirName = path.Base(clean)
		}
		var children []os.FileInfo
		if nextSeg != "" {
			childPath := path.Join(clean, nextSeg)
			if childFI, err := c.Stat(ctx, childPath); err == nil {
				children = append(children, childFI)
			} else if _, isVirt := c.isVirtualDir(childPath); isVirt {
				children = append(children, &virtualDirInfo{name: nextSeg, modTime: c.virtualMtime})
			} else if _, _, mounted := c.resolve(childPath); mounted {
				children = append(children, &virtualDirInfo{name: nextSeg, modTime: c.virtualMtime})
			}
		}
		return &virtualDirFile{
			info:     &virtualDirInfo{name: dirName, modTime: c.virtualMtime},
			children: children,
		}, nil
	}

	if vpath, ok := c.isVirtualDir(name); ok {
		return c.openVirtualDir(vpath), nil
	}

	m, rel, ok := c.resolve(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	rf, err := m.FS.OpenRead(ctx, rel)
	if err != nil {
		return nil, mapStorageErr(err)
	}
	// Preserve bare *os.File directly so net/http uses zero-copy sendfile!
	if f, isOSFile := rf.(*os.File); isOSFile {
		return f, nil
	}
	nameOverride := ""
	if rel == "/" {
		nameOverride = path.Base(m.Prefix)
	}
	return &readDirFileAdapter{ReadFile: rf, nameOverride: nameOverride}, nil
}

func (c *CompositeFS) StageWrite(ctx context.Context, name string) (webdav.StagedWriter, error) {
	if c.checkScope(name) != scopeAllowed {
		return nil, webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(name); ok {
		return nil, webdav.ErrMethodNotAllowed
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return nil, webdav.ErrForbidden
	}
	if m.ReadOnly {
		return nil, webdav.ErrForbidden
	}
	if rel == "/" {
		return nil, webdav.ErrMethodNotAllowed
	}
	u, err := m.FS.StageWrite(ctx, rel)
	if err != nil {
		return nil, mapStorageErr(err)
	}
	return &stagedWriterAdapter{StagedUpload: u}, nil
}

func (c *CompositeFS) Mkdir(ctx context.Context, name string, _ os.FileMode) error {
	if c.checkScope(name) != scopeAllowed {
		return webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(name); ok {
		return webdav.ErrMethodNotAllowed
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return webdav.ErrForbidden
	}
	if m.ReadOnly {
		return webdav.ErrForbidden
	}
	if rel == "/" {
		return webdav.ErrMethodNotAllowed
	}
	return mapStorageErr(m.FS.Mkdir(ctx, rel))
}

func (c *CompositeFS) RemoveAll(ctx context.Context, name string) error {
	if c.checkScope(name) != scopeAllowed {
		return webdav.ErrForbidden
	}
	if c.pathPrefix != "" && cleanMountPath(storage.NormalizePath(name)) == c.pathPrefix {
		return webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(name); ok {
		return webdav.ErrForbidden
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return os.ErrNotExist
	}
	if m.ReadOnly || rel == "/" {
		return webdav.ErrForbidden
	}
	if c.isVaultRoot(ctx, name) {
		return webdav.ErrForbidden
	}
	return mapStorageErr(m.FS.RemoveAll(ctx, rel))
}

// RemoveCreatedTree removes a destination created by the same failed COPY. It skips the
// vault-root guard because a vault created within this request has no credentials yet.
func (c *CompositeFS) RemoveCreatedTree(ctx context.Context, name string) error {
	if c.checkScope(name) != scopeAllowed {
		return webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(name); ok {
		return webdav.ErrForbidden
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return os.ErrNotExist
	}
	if m.ReadOnly || rel == "/" {
		return webdav.ErrForbidden
	}
	return mapStorageErr(m.FS.RemoveAll(ctx, rel))
}

func (c *CompositeFS) Rename(ctx context.Context, oldName, newName string) error {
	if c.checkScope(oldName) != scopeAllowed || c.checkScope(newName) != scopeAllowed {
		return webdav.ErrForbidden
	}
	if c.pathPrefix != "" && (cleanMountPath(storage.NormalizePath(oldName)) == c.pathPrefix || cleanMountPath(storage.NormalizePath(newName)) == c.pathPrefix) {
		return webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(oldName); ok {
		return webdav.ErrForbidden
	}
	if _, ok := c.isVirtualDir(newName); ok {
		return webdav.ErrForbidden
	}
	srcMount, srcRel, ok := c.resolve(oldName)
	if !ok {
		return os.ErrNotExist
	}
	dstMount, dstRel, ok := c.resolve(newName)
	if !ok {
		return webdav.ErrForbidden
	}
	if srcMount.ReadOnly || dstMount.ReadOnly || srcRel == "/" || dstRel == "/" {
		return webdav.ErrForbidden
	}
	// Checked before the cross-mount fallback so a vault MOVE never leaves a partial copy.
	if c.isVaultRoot(ctx, oldName) {
		return webdav.ErrForbidden
	}
	if srcMount.RootKey != dstMount.RootKey {
		return webdav.ErrCrossMount
	}
	return mapStorageErr(srcMount.FS.Rename(ctx, srcRel, dstRel))
}

// Quota implements webdav.QuotaReporter for the account owning name's mount.
// Targets the caller cannot write to report zero available bytes.
func (c *CompositeFS) Quota(ctx context.Context, name string) (available, used int64, ok bool) {
	if c.quotaMgr == nil || c.checkScope(name) == scopeDenied {
		return 0, 0, false
	}
	if _, virtual := c.isVirtualDir(name); virtual {
		return 0, 0, false
	}
	m, _, ok := c.resolve(name)
	if !ok {
		return 0, 0, false
	}
	used = c.quotaMgr.Used(m.RootKey)
	available = c.quotaMgr.Available(m.RootKey)
	if !c.Writable(ctx, name) {
		available = 0
	}
	return available, used, true
}

// Writable implements webdav.AccessReporter: name must be in scope, not a virtual
// collection, and on a writable mount.
func (c *CompositeFS) Writable(_ context.Context, name string) bool {
	if c.checkScope(name) != scopeAllowed {
		return false
	}
	if _, ok := c.isVirtualDir(name); ok {
		return false
	}
	m, _, ok := c.resolve(name)
	return ok && !m.ReadOnly
}

// Removable implements webdav.AccessReporter: mount roots, the path_prefix root,
// and vault roots cannot be deleted or moved.
func (c *CompositeFS) Removable(ctx context.Context, name string) bool {
	if !c.Writable(ctx, name) {
		return false
	}
	if _, rel, _ := c.resolve(name); rel == "/" {
		return false
	}
	if c.pathPrefix != "" && cleanMountPath(storage.NormalizePath(name)) == c.pathPrefix {
		return false
	}
	return !c.isVaultRoot(ctx, name)
}

// isVaultRoot reports whether name is a vault root: a non-hidden directory directly under
// /home. Vault-scoped credentials bind to the vault name, so a vault may only be deleted
// or replaced through the portal, which revokes those credentials first (§5.1).
func (c *CompositeFS) isVaultRoot(ctx context.Context, name string) bool {
	clean := cleanMountPath(storage.NormalizePath(name))
	vault, ok := strings.CutPrefix(clean, "/home/")
	if !ok || vault == "" || strings.Contains(vault, "/") || strings.HasPrefix(vault, ".") {
		return false
	}
	m, rel, ok := c.resolve(clean)
	if !ok || m.Prefix != "/home" {
		return false
	}
	fi, err := m.FS.Stat(ctx, rel)
	return err == nil && fi.IsDir()
}

func (c *CompositeFS) DeadProps(ctx context.Context, name string) (map[xml.Name]webdav.Property, error) {
	if c.checkScope(name) == scopeDenied {
		return nil, webdav.ErrForbidden
	}
	if c.checkScope(name) == scopeAncestor {
		return nil, nil
	}
	if _, ok := c.isVirtualDir(name); ok {
		return nil, nil
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	raw, err := m.FS.DeadProps(ctx, rel)
	if err != nil {
		return nil, mapStorageErr(err)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[xml.Name]webdav.Property, len(raw))
	for k, v := range raw {
		out[k] = webdav.Property{
			XMLName:  v.XMLName,
			Lang:     v.Lang,
			InnerXML: v.InnerXML,
		}
	}
	return out, nil
}

func (c *CompositeFS) PatchDeadProps(ctx context.Context, name string, patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	if c.checkScope(name) != scopeAllowed {
		return nil, webdav.ErrForbidden
	}
	m, rel, ok := c.resolve(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	if m.ReadOnly {
		return nil, webdav.ErrForbidden
	}

	var storagePatches []storage.DeadPropPatch
	var resultProps []webdav.Property
	for _, p := range patches {
		for _, prop := range p.Props {
			storagePatches = append(storagePatches, storage.DeadPropPatch{
				Remove: p.Remove,
				Prop: storage.DeadProp{
					XMLName:  prop.XMLName,
					Lang:     prop.Lang,
					InnerXML: prop.InnerXML,
				},
			})
			resultProps = append(resultProps, webdav.Property{XMLName: prop.XMLName})
		}
	}
	if err := m.FS.PatchDeadProps(ctx, rel, storagePatches); err != nil {
		return nil, mapStorageErr(err)
	}
	return []webdav.Propstat{{
		Status: http.StatusOK,
		Props:  resultProps,
	}}, nil
}

func (c *CompositeFS) openVirtualDir(vpath string) webdav.File {
	var children []os.FileInfo
	switch vpath {
	case "/":
		for _, m := range c.mounts {
			if m.Prefix == "/home" {
				children = append(children, &virtualDirInfo{name: "home", modTime: c.virtualMtime})
				break
			}
		}
		if c.hasShares {
			children = append(children, &virtualDirInfo{name: "shared", modTime: c.virtualMtime})
		}
	case "/shared":
		for _, name := range c.shareNames {
			children = append(children, &virtualDirInfo{name: name, modTime: c.virtualMtime})
		}
	}
	name := "/"
	if vpath != "/" {
		name = path.Base(vpath)
	}
	return &virtualDirFile{
		info:     &virtualDirInfo{name: name, modTime: c.virtualMtime},
		children: children,
	}
}

func mapStorageErr(err error) error {
	if err == nil {
		return nil
	}
	storage.ObserveError(err)
	switch {
	case errors.Is(err, storage.ErrDeadPropsTooLarge),
		errors.Is(err, storage.ErrQuotaExceeded),
		errors.Is(err, syscall.ENOSPC),
		errors.Is(err, syscall.EDQUOT):
		storage.RecordRejection(err)
		return fmtErrWrap(webdav.ErrInsufficientStorage, err)
	case errors.Is(err, syscall.ENAMETOOLONG):
		return fmtErrWrap(webdav.ErrBadRequest, err)
	case errors.Is(err, syscall.EROFS), errors.Is(err, syscall.EIO):
		return fmtErrWrap(webdav.ErrStorageFailure, err)
	case errors.Is(err, storage.ErrIsDir):
		return fmtErrWrap(webdav.ErrMethodNotAllowed, err)
	case errors.Is(err, storage.ErrSymlink),
		errors.Is(err, storage.ErrForbiddenPath),
		errors.Is(err, storage.ErrPathTraversal):
		return fmtErrWrap(webdav.ErrForbidden, err)
	default:
		return err
	}
}

func fmtErrWrap(sentinel, cause error) error {
	return errors.Join(sentinel, cause)
}

type stagedWriterAdapter struct {
	storage.StagedUpload
}

func (s *stagedWriterAdapter) Write(p []byte) (int, error) {
	n, err := s.StagedUpload.Write(p)
	if err != nil {
		return n, mapStorageErr(err)
	}
	return n, nil
}

// SetDeadProps stages the given WebDAV properties on the new inode (webdav.DeadPropsStager).
func (s *stagedWriterAdapter) SetDeadProps(props map[xml.Name]webdav.Property) error {
	converted := make(map[xml.Name]storage.DeadProp, len(props))
	for k, v := range props {
		converted[k] = storage.DeadProp{XMLName: v.XMLName, Lang: v.Lang, InnerXML: v.InnerXML}
	}
	return mapStorageErr(s.StagedUpload.SetDeadProps(converted))
}

func (s *stagedWriterAdapter) Commit(ctx context.Context) (os.FileInfo, bool, error) {
	fi, existed, err := s.StagedUpload.Commit(ctx)
	if err != nil {
		return nil, existed, mapStorageErr(err)
	}
	return fi, existed, nil
}

// readDirFileAdapter adapts a directory storage.ReadFile to webdav.File and fs.ReadDirFile.
type readDirFileAdapter struct {
	storage.ReadFile
	nameOverride string
}

func (d *readDirFileAdapter) Write([]byte) (int, error) {
	return 0, webdav.ErrForbidden
}

func (d *readDirFileAdapter) Stat() (os.FileInfo, error) {
	fi, err := d.ReadFile.Stat()
	if err != nil {
		return nil, err
	}
	if d.nameOverride != "" {
		return storage.WrapFileInfoNamed(fi, d.nameOverride), nil
	}
	return storage.WrapFileInfo(fi), nil
}

// Ensure readDirFileAdapter satisfies fs.ReadDirFile so walkFS takes the batched ReadDir fast path.
var _ iofs.ReadDirFile = (*readDirFileAdapter)(nil)

type virtualDirInfo struct {
	name    string
	modTime time.Time
}

func (v *virtualDirInfo) Name() string       { return v.name }
func (v *virtualDirInfo) Size() int64        { return 0 }
func (v *virtualDirInfo) Mode() os.FileMode  { return os.ModeDir | 0o555 }
func (v *virtualDirInfo) ModTime() time.Time { return v.modTime }
func (v *virtualDirInfo) IsDir() bool        { return true }
func (v *virtualDirInfo) Sys() any           { return nil }

type virtualDirFile struct {
	info     *virtualDirInfo
	children []os.FileInfo
	pos      int
}

func (v *virtualDirFile) Close() error                   { return nil }
func (v *virtualDirFile) Read([]byte) (int, error)       { return 0, io.EOF }
func (v *virtualDirFile) Write([]byte) (int, error)      { return 0, webdav.ErrForbidden }
func (v *virtualDirFile) Seek(int64, int) (int64, error) { return 0, os.ErrInvalid }
func (v *virtualDirFile) Stat() (os.FileInfo, error)     { return v.info, nil }
func (v *virtualDirFile) Readdir(count int) ([]os.FileInfo, error) {
	if count <= 0 {
		out := v.children[v.pos:]
		v.pos = len(v.children)
		return out, nil
	}
	if v.pos >= len(v.children) {
		return nil, io.EOF
	}
	end := min(v.pos+count, len(v.children))
	out := v.children[v.pos:end]
	v.pos = end
	return out, nil
}
