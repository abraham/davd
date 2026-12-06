package webdav

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// lockLimitRetryAfter is the Retry-After value (seconds) sent with 503 when a
	// principal holds too many locks.
	lockLimitRetryAfter = "60"
	// maxXMLBodyBytes caps XML request bodies on PROPFIND, PROPPATCH, and LOCK.
	maxXMLBodyBytes = 1 << 20 // 1 MiB
	// defaultMaxCopyEntries caps recursive COPY entry count.
	defaultMaxCopyEntries = 100_000
	// maxCopyDepth caps COPY directory recursion depth.
	maxCopyDepth = 1000
	// propfindDirBatchSize is the ReadDir batch size during PROPFIND walks.
	propfindDirBatchSize = 256
	// copyBufSize is the pooled streaming copy buffer size (64 KiB).
	copyBufSize = 64 << 10
	// xmlBufSize is the pooled bufio.Writer size for streaming multistatus XML.
	xmlBufSize = 32 << 10
)

var (
	// ErrInsufficientStorage maps to HTTP 507 Insufficient Storage.
	ErrInsufficientStorage = errors.New("webdav: insufficient storage")
	// ErrCrossMount signals that Rename cannot cross storage roots and MOVE should copy + delete.
	ErrCrossMount = errors.New("webdav: cross-mount rename")
	// ErrMethodNotAllowed maps to HTTP 405 Method Not Allowed.
	ErrMethodNotAllowed = errors.New("webdav: method not allowed")
	// ErrBadRequest maps to HTTP 400 Bad Request (e.g. a name longer than the filesystem allows).
	ErrBadRequest = errors.New("webdav: bad request")
	// ErrStorageFailure maps to HTTP 500 Internal Server Error for failing or read-only storage.
	ErrStorageFailure = errors.New("webdav: storage failure")
)

// FileInfoWrapper allows a FileSystem to attach ETager/ContentTyper wrappers to
// raw os.FileInfo values returned by bare *os.File handles without wrapping *os.File.
type FileInfoWrapper interface {
	WrapFileInfo(fi os.FileInfo) os.FileInfo
}

// StagedWriter represents an atomic staged upload targeting a single file.
// Close must discard any uncommitted temp file.
type StagedWriter interface {
	io.Writer
	Commit(ctx context.Context) (fi os.FileInfo, existed bool, err error)
	Close() error
	Size() int64
}

// DeadPropsStager is optionally implemented by a StagedWriter that can apply an explicit
// dead-property set to the staged resource so COPY replaces content and properties atomically.
type DeadPropsStager interface {
	SetDeadProps(props map[xml.Name]Property) error
}

// StagedFileSystem supports atomic committed PUT/COPY writes.
type StagedFileSystem interface {
	StageWrite(ctx context.Context, name string) (StagedWriter, error)
}

// DeadPropsFileSystem reads and patches WebDAV dead properties by path without
// requiring File handles to wrap bare *os.File.
type DeadPropsFileSystem interface {
	DeadProps(ctx context.Context, name string) (map[xml.Name]Property, error)
	PatchDeadProps(ctx context.Context, name string, patches []Proppatch) ([]Propstat, error)
}

// CreatedTreeRemover lets a FileSystem distinguish cleanup of a destination created by the
// same failed COPY (which never existed before the request) from a client-requested delete.
type CreatedTreeRemover interface {
	RemoveCreatedTree(ctx context.Context, name string) error
}

func removeCreatedTree(ctx context.Context, fs FileSystem, name string) error {
	if r, ok := fs.(CreatedTreeRemover); ok {
		return r.RemoveCreatedTree(ctx, name)
	}
	return fs.RemoveAll(ctx, name)
}

// QuotaReservation is acquired before streaming an upload. The FileSystem settles it when the
// upload commits; handlers only Release it (a no-op after settlement) and never settle it.
type QuotaReservation interface {
	Release()
}

// QuotaReserver allows a FileSystem to reserve quota before reading a PUT or COPY body,
// returning a context carrying the reservation for StageWrite to adopt.
type QuotaReserver interface {
	ReserveQuota(ctx context.Context, name string, expectedSize int64) (context.Context, QuotaReservation, error)
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

var xmlBufioPool = sync.Pool{
	New: func() any {
		return bufio.NewWriterSize(io.Discard, xmlBufSize)
	},
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		zw, err := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		if err != nil {
			panic(err)
		}
		return zw
	},
}

func wrapFileInfo(fs FileSystem, fi os.FileInfo) os.FileInfo {
	if fi == nil {
		return nil
	}
	if w, ok := fs.(FileInfoWrapper); ok {
		return w.WrapFileInfo(fi)
	}
	return fi
}

var activeMIMETypes = map[string]struct{}{
	"text/html":              {},
	"application/xhtml+xml":  {},
	"text/xml":               {},
	"application/xml":        {},
	"image/svg+xml":          {},
	"text/javascript":        {},
	"application/javascript": {},
	"application/ecmascript": {},
}

func isActiveMIMEType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.TrimSpace(strings.Split(contentType, ";")[0])
	}
	mt = strings.ToLower(mt)
	if _, ok := activeMIMETypes[mt]; ok {
		return true
	}
	return strings.HasSuffix(mt, "+xml")
}

func acceptsGzip(r *http.Request) bool {
	for _, hdr := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(hdr, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			enc, params, _ := strings.Cut(token, ";")
			if !strings.EqualFold(strings.TrimSpace(enc), "gzip") {
				continue
			}
			// Respect q=0 opt-out.
			rejected := false
			for _, p := range strings.Split(params, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
						rejected = true
					}
				}
			}
			if !rejected {
				return true
			}
		}
	}
	return false
}

func expectedPutSize(r *http.Request) int64 {
	if r.ContentLength >= 0 {
		return r.ContentLength
	}
	if hdr := strings.TrimSpace(r.Header.Get("X-Expected-Entity-Length")); hdr != "" {
		if n, err := strconv.ParseInt(hdr, 10, 64); err == nil && n >= 0 {
			return n
		}
	}
	return 0
}

func isMaxBytesError(err error) bool {
	_, ok := errors.AsType[*http.MaxBytesError](err)
	return ok
}

func mapFSError(err error, fallback int) int {
	switch {
	case err == nil:
		return 0
	case isMaxBytesError(err):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrInsufficientStorage):
		return StatusInsufficientStorage
	case errors.Is(err, ErrBadRequest):
		return http.StatusBadRequest
	case errors.Is(err, ErrStorageFailure):
		return http.StatusInternalServerError
	case errors.Is(err, ErrMethodNotAllowed):
		return http.StatusMethodNotAllowed
	case errors.Is(err, ErrForbidden), errors.Is(err, os.ErrPermission):
		return http.StatusForbidden
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, ErrLocked):
		return StatusLocked
	default:
		return fallback
	}
}

// checkPreconditions evaluates If-Match, If-Unmodified-Since, and If-None-Match
// against reqPath in RFC 9110 §13.2.2 order, before any state change. Collections
// have no entity tag, so only "*" matches them. When ignoreIfMissing is set and
// reqPath does not exist, the preconditions are ignored so the method can report
// 404 (RFC 9110 §13.2.1); PUT and LOCK may create the resource and leave it unset.
func (h *Handler) checkPreconditions(ctx context.Context, r *http.Request, reqPath string, ignoreIfMissing bool) (int, error) {
	ifMatch := r.Header.Get("If-Match")
	ifUnmodifiedSince := r.Header.Get("If-Unmodified-Since")
	ifNoneMatch := r.Header.Get("If-None-Match")
	if ifMatch == "" && ifUnmodifiedSince == "" && ifNoneMatch == "" {
		return 0, nil
	}

	fi, err := h.FileSystem.Stat(ctx, reqPath)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return mapFSError(err, http.StatusForbidden), err
	}
	if !exists && ignoreIfMissing {
		return 0, nil
	}

	var currentETag string
	if exists && !fi.IsDir() {
		currentETag, err = findETag(ctx, h.FileSystem, h.LockSystem, reqPath, wrapFileInfo(h.FileSystem, fi))
		if err != nil {
			return http.StatusInternalServerError, err
		}
	}

	if ifMatch != "" {
		if !exists {
			return http.StatusPreconditionFailed, errPreconditionFailed
		}
		if !etagHeaderMatches(ifMatch, currentETag, true) {
			return http.StatusPreconditionFailed, errPreconditionFailed
		}
	} else if ifUnmodifiedSince != "" && exists {
		// An unparsable date is ignored (RFC 9110 §13.1.4).
		if t, err := http.ParseTime(ifUnmodifiedSince); err == nil && fi.ModTime().Truncate(time.Second).After(t) {
			return http.StatusPreconditionFailed, errPreconditionFailed
		}
	}

	if ifNoneMatch != "" {
		if exists && etagHeaderMatches(ifNoneMatch, currentETag, false) {
			return http.StatusPreconditionFailed, errPreconditionFailed
		}
	}

	return 0, nil
}

// etagHeaderMatches evaluates an If-Match (strong=true) or If-None-Match (strong=false) header.
func etagHeaderMatches(header, current string, strong bool) bool {
	s := strings.TrimSpace(header)
	if s == "*" {
		return true
	}
	if current == "" {
		return false
	}
	curWeak := strings.HasPrefix(current, "W/")
	curOpaque := strings.TrimPrefix(current, "W/")

	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t,")
		if len(s) == 0 {
			break
		}
		var tag string
		if strings.HasPrefix(s, "W/\"") {
			end := strings.IndexByte(s[3:], '"')
			if end < 0 {
				break
			}
			tag = s[:3+end+1]
			s = s[3+end+1:]
		} else if s[0] == '"' {
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				break
			}
			tag = s[:1+end+1]
			s = s[1+end+1:]
		} else {
			// Skip unrecognized token up to next comma.
			if idx := strings.IndexByte(s, ','); idx >= 0 {
				s = s[idx+1:]
			} else {
				break
			}
			continue
		}

		tagWeak := strings.HasPrefix(tag, "W/")
		tagOpaque := strings.TrimPrefix(tag, "W/")
		if strong {
			if !tagWeak && !curWeak && tagOpaque == curOpaque {
				return true
			}
		} else {
			if tagOpaque == curOpaque {
				return true
			}
		}
	}
	return false
}

// ETagAppender is an optional zero-allocation interface for FileInfo ETags.
type ETagAppender interface {
	AppendETag(dst []byte) []byte
}

// writeLiveProps streams a <D:response> directly into mw.bw without reflection or per-entry
// Propstat/Property/URL heap allocations when all requested properties are known DAV: live props.
func (w *multistatusWriter) writeLiveProps(ctx context.Context, fs FileSystem, ls LockSystem, prefix, reqPath string, info os.FileInfo, pnames []xml.Name) error {
	if err := w.writeHeader(); err != nil {
		return err
	}

	bw := w.bw
	isDir := info.IsDir()

	_, _ = bw.WriteString("<D:response><D:href>")
	writeEscapedHref(bw, prefix, reqPath, isDir)
	_, _ = bw.WriteString("</D:href>")

	var numBuf [96]byte
	hasOK := false
	hasNotFound := false

	var unavailable []xml.Name
	for _, pn := range pnames {
		prop := liveProps[pn]
		if prop.findFn == nil || (isDir && !prop.dir) {
			hasNotFound = true
			continue
		}
		// Properties without a fast path are computed before opening the 200
		// propstat, since they may turn out to be unavailable (404).
		var val string
		switch pn.Local {
		case "resourcetype", "displayname", "getcontentlength", "getlastmodified", "getetag", "getcontenttype", "supportedlock":
		default:
			v, err := prop.findFn(ctx, fs, ls, reqPath, info)
			if errors.Is(err, errPropUnavailable) {
				unavailable = append(unavailable, pn)
				hasNotFound = true
				continue
			}
			if err != nil {
				return err
			}
			val = v
		}
		if !hasOK {
			_, _ = bw.WriteString("<D:propstat><D:prop>")
			hasOK = true
		}

		switch pn.Local {
		case "resourcetype":
			if isDir {
				_, _ = bw.WriteString(`<D:resourcetype><D:collection xmlns:D="DAV:"/></D:resourcetype>`)
			} else {
				_, _ = bw.WriteString(`<D:resourcetype></D:resourcetype>`)
			}
		case "displayname":
			_, _ = bw.WriteString("<D:displayname>")
			if slashClean(reqPath) != "/" {
				writeXMLText(bw, info.Name())
			}
			_, _ = bw.WriteString("</D:displayname>")
		case "getcontentlength":
			_, _ = bw.WriteString("<D:getcontentlength>")
			_, _ = bw.Write(strconv.AppendInt(numBuf[:0], info.Size(), 10))
			_, _ = bw.WriteString("</D:getcontentlength>")
		case "getlastmodified":
			_, _ = bw.WriteString("<D:getlastmodified>")
			_, _ = bw.Write(info.ModTime().UTC().AppendFormat(numBuf[:0], http.TimeFormat))
			_, _ = bw.WriteString("</D:getlastmodified>")
		case "getetag":
			_, _ = bw.WriteString("<D:getetag>")
			if ea, ok := info.(ETagAppender); ok {
				writeXMLBytes(bw, ea.AppendETag(numBuf[:0]))
			} else {
				etag, err := findETag(ctx, fs, ls, reqPath, info)
				if err != nil {
					return err
				}
				writeXMLText(bw, etag)
			}
			_, _ = bw.WriteString("</D:getetag>")
		case "getcontenttype":
			ctype, err := findContentType(ctx, fs, ls, reqPath, info)
			if err != nil {
				return err
			}
			_, _ = bw.WriteString("<D:getcontenttype>")
			writeXMLText(bw, ctype)
			_, _ = bw.WriteString("</D:getcontenttype>")
		case "supportedlock":
			if !fsWritable(ctx, fs, reqPath) {
				_, _ = bw.WriteString("<D:supportedlock></D:supportedlock>")
				break
			}
			_, _ = bw.WriteString(`<D:supportedlock><D:lockentry xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry><D:lockentry xmlns:D="DAV:"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>`)
		default:
			_, _ = bw.WriteString("<D:")
			_, _ = bw.WriteString(pn.Local)
			_, _ = bw.WriteString(">")
			_, _ = bw.WriteString(val)
			_, _ = bw.WriteString("</D:")
			_, _ = bw.WriteString(pn.Local)
			_, _ = bw.WriteString(">")
		}
	}

	if hasOK {
		_, _ = bw.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
	}
	if hasNotFound {
		_, _ = bw.WriteString("<D:propstat><D:prop>")
		for _, pn := range pnames {
			prop := liveProps[pn]
			if prop.findFn != nil && (!isDir || prop.dir) && !slices.Contains(unavailable, pn) {
				continue
			}
			_, _ = bw.WriteString("<D:")
			_, _ = bw.WriteString(pn.Local)
			_, _ = bw.WriteString("></D:")
			_, _ = bw.WriteString(pn.Local)
			_, _ = bw.WriteString(">")
		}
		_, _ = bw.WriteString("</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>")
	}
	if !hasOK && !hasNotFound {
		_, _ = bw.WriteString("<D:propstat><D:prop></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
	}

	_, err := bw.WriteString("</D:response>")
	return err
}

const upperHex = "0123456789ABCDEF"

// writeEscapedHref streams a percent-encoded + XML-escaped href path directly to bw without allocating.
func writeEscapedHref(bw *bufio.Writer, prefix, reqPath string, isDir bool) {
	writePart := func(s string) {
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '/' || c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == ':' || c == '@':
				_ = bw.WriteByte(c)
			case c == '&':
				_, _ = bw.WriteString("&amp;")
			default:
				var enc [3]byte
				enc[0] = '%'
				enc[1] = upperHex[c>>4]
				enc[2] = upperHex[c&0x0f]
				_, _ = bw.Write(enc[:])
			}
		}
	}

	p := strings.TrimSuffix(prefix, "/")
	if p != "" {
		writePart(p)
	}
	if reqPath == "" || reqPath == "/" {
		if p == "" {
			_ = bw.WriteByte('/')
		} else if isDir {
			_ = bw.WriteByte('/')
		}
		return
	}
	if reqPath[0] != '/' {
		_ = bw.WriteByte('/')
	}
	writePart(reqPath)
	if isDir && !strings.HasSuffix(reqPath, "/") {
		_ = bw.WriteByte('/')
	}
}

func writeXMLText(bw *bufio.Writer, s string) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '&':
			_, _ = bw.WriteString("&amp;")
		case '<':
			_, _ = bw.WriteString("&lt;")
		case '>':
			_, _ = bw.WriteString("&gt;")
		case '"':
			_, _ = bw.WriteString("&#34;")
		case '\'':
			_, _ = bw.WriteString("&#39;")
		default:
			_ = bw.WriteByte(c)
		}
	}
}

func writeXMLBytes(bw *bufio.Writer, b []byte) {
	for _, c := range b {
		switch c {
		case '&':
			_, _ = bw.WriteString("&amp;")
		case '<':
			_, _ = bw.WriteString("&lt;")
		case '>':
			_, _ = bw.WriteString("&gt;")
		case '"':
			_, _ = bw.WriteString("&#34;")
		case '\'':
			_, _ = bw.WriteString("&#39;")
		default:
			_ = bw.WriteByte(c)
		}
	}
}

var errPreconditionFailed = errors.New("webdav: precondition failed")
var errCopyEntryLimitExceeded = errors.New("webdav: copy entry limit exceeded")
var errInvalidOverwrite = errors.New("webdav: invalid Overwrite header")
var errDestinationChildOfSource = errors.New("webdav: destination is a child of source")

var errUnsupportedMkcolBody = errors.New("webdav: MKCOL request body is not supported")

// requestHasBody reports whether r carries at least one body byte. Requests of
// unknown length (chunked) are probed by reading a single byte.
func requestHasBody(r *http.Request) (bool, error) {
	if r.ContentLength > 0 {
		return true, nil
	}
	if r.ContentLength == 0 || r.Body == nil || r.Body == http.NoBody {
		return false, nil
	}
	var b [1]byte
	n, err := io.ReadFull(r.Body, b[:])
	if n > 0 {
		return true, nil
	}
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	return false, err
}

var errPartialPut = errors.New("webdav: partial PUT with Content-Range is not supported")

var errSourceChildOfDestination = errors.New("webdav: overwritten destination contains source")

// memberFailure is one resource that a DELETE, COPY, or MOVE could not process.
type memberFailure struct {
	path   string
	status int
}

// partialError reports a DELETE, COPY, or MOVE that changed some resources but
// failed on others; the handler answers 207 Multi-Status listing the failures.
type partialError struct {
	failures []memberFailure
	err      error
}

func (e *partialError) Error() string {
	return "webdav: operation partially failed: " + e.err.Error()
}

func (e *partialError) Unwrap() error { return e.err }

func (h *Handler) writePartialFailure(w http.ResponseWriter, pe *partialError) {
	mw := multistatusWriter{w: w}
	for _, f := range pe.failures {
		_ = mw.write(&response{
			Href:   []string{h.href(f.path)},
			Status: fmt.Sprintf("HTTP/1.1 %d %s", f.status, StatusText(f.status)),
		})
	}
	_ = mw.close()
}

// isPolicyRefusal reports whether err is a permission or method refusal that a
// FileSystem returns before changing anything, as opposed to an I/O failure that
// may have happened partway through.
func isPolicyRefusal(err error) bool {
	return errors.Is(err, ErrForbidden) || errors.Is(err, ErrMethodNotAllowed)
}

// deleteRemaining removes what is left of name after a failed RemoveAll, member
// by member. Members that still cannot be removed are returned; their ancestors
// are kept and not reported (RFC 4918 §9.6.1). removed reports whether name is gone.
func deleteRemaining(ctx context.Context, fs FileSystem, name string) (failed []memberFailure, removed bool) {
	fi, err := fs.Stat(ctx, name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true
		}
		return []memberFailure{{path: name, status: mapFSError(err, http.StatusInternalServerError)}}, false
	}
	if fi.IsDir() {
		f, err := fs.OpenFile(ctx, name, os.O_RDONLY, 0)
		if err != nil {
			return []memberFailure{{path: name, status: mapFSError(err, http.StatusInternalServerError)}}, false
		}
		children, err := f.Readdir(-1)
		_ = f.Close()
		if err != nil {
			return []memberFailure{{path: name, status: mapFSError(err, http.StatusInternalServerError)}}, false
		}
		allRemoved := true
		for _, c := range children {
			childFailed, childRemoved := deleteRemaining(ctx, fs, path.Join(name, c.Name()))
			failed = append(failed, childFailed...)
			allRemoved = allRemoved && childRemoved
		}
		if !allRemoved {
			return failed, false
		}
	}
	if err := fs.RemoveAll(ctx, name); err != nil && !os.IsNotExist(err) {
		return append(failed, memberFailure{path: name, status: mapFSError(err, http.StatusInternalServerError)}), false
	}
	return failed, true
}

// submittedTokens returns every positive lock token appearing anywhere in the If
// header. RFC 4918 treats a token as submitted regardless of which list carries it.
func (ih ifHeader) submittedTokens() []string {
	var tokens []string
	seen := make(map[string]struct{})
	for _, l := range ih.lists {
		for _, c := range l.conditions {
			if c.Token == "" || c.Not {
				continue
			}
			if _, dup := seen[c.Token]; dup {
				continue
			}
			seen[c.Token] = struct{}{}
			tokens = append(tokens, c.Token)
		}
	}
	return tokens
}

// confirmIfList evaluates an If list's token conditions and, when it matches,
// separately confirms the request's real targets (RFC 4918 §7, §10.4). A tagged
// list is evaluated against its tagged resource. An untagged list applies to the
// request: it matches when its tokens cover src, dst, or src and dst together, so
// a source token alone suffices for a MOVE to an unlocked destination. It returns
// ErrConfirmationFailed only when the list itself does not match, so the caller
// can try the next list; any other error is final.
func (h *Handler) confirmIfList(tagged bool, listResource, src, dst string, scope lockScope, conds []Condition, submitted []string) (func(), int, error) {
	now := time.Now()
	candidates := [][2]string{{listResource, ""}}
	if !tagged {
		candidates = [][2]string{{src, dst}, {src, ""}, {dst, ""}}
	}
	matched := false
	for _, c := range candidates {
		if c[0] == "" && c[1] == "" {
			continue
		}
		probe, err := h.LockSystem.Confirm(now, c[0], c[1], conds...)
		if err == nil {
			probe()
			matched = true
			break
		}
		if !errors.Is(err, ErrConfirmationFailed) {
			return nil, http.StatusInternalServerError, err
		}
	}
	if !matched {
		return nil, 0, ErrConfirmationFailed
	}
	return h.confirmSubmittedLocks(now, src, dst, scope, submitted)
}

// confirmSubmittedLocks requires each non-empty target to be either covered by one
// of the caller's submitted lock tokens or not locked at all; otherwise it fails
// with 423 Locked. The returned release func must be called when the request ends.
func (h *Handler) confirmSubmittedLocks(now time.Time, src, dst string, scope lockScope, submitted []string) (func(), int, error) {
	var lockedNames, unlockedNames []string
	var unlockedZeroDepth []bool
	var conds []Condition
	for i, name := range []string{src, dst} {
		if name == "" {
			continue
		}
		tok, err := h.coveringToken(now, name, submitted)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		if tok == "" {
			unlockedNames = append(unlockedNames, name)
			members := scope.srcMembers
			if i == 1 {
				members = scope.dstMembers
			}
			unlockedZeroDepth = append(unlockedZeroDepth, !members)
			continue
		}
		lockedNames = append(lockedNames, name)
		conds = append(conds, Condition{Token: tok})
	}

	release := func() {}
	if len(lockedNames) > 0 {
		name1 := ""
		if len(lockedNames) > 1 {
			name1 = lockedNames[1]
		}
		r, err := h.LockSystem.Confirm(now, lockedNames[0], name1, conds...)
		if err != nil {
			if errors.Is(err, ErrConfirmationFailed) {
				return nil, StatusLocked, ErrLocked
			}
			return nil, http.StatusInternalServerError, err
		}
		release = r
	}

	// Targets not covered by a submitted token must not be locked by anyone.
	var tempTokens []string
	releaseAll := func() {
		for _, t := range tempTokens {
			_ = h.LockSystem.Unlock(now, t)
		}
		release()
	}
	for i, name := range unlockedNames {
		tok, status, err := h.lock(now, name, unlockedZeroDepth[i])
		if err != nil {
			releaseAll()
			return nil, status, err
		}
		tempTokens = append(tempTokens, tok)
	}
	return releaseAll, 0, nil
}

// coveringToken returns the first submitted token whose lock covers name and is
// claimable by the caller, or "" if none does.
func (h *Handler) coveringToken(now time.Time, name string, submitted []string) (string, error) {
	for _, tok := range submitted {
		probe, err := h.LockSystem.Confirm(now, name, "", Condition{Token: tok})
		if err == nil {
			probe()
			return tok, nil
		}
		if !errors.Is(err, ErrConfirmationFailed) {
			return "", err
		}
	}
	return "", nil
}

// LockScopeChecker is optionally implemented by a LockSystem to enforce the parts
// of RFC 4918 lock protection that Confirm and temporary locks cannot express:
// locks on members of a collection being deleted, moved, or overwritten (§9.6.1,
// §9.9.2), and locks on a parent collection whose membership changes (§7.4).
type LockScopeChecker interface {
	// CheckScope returns ErrLocked if a non-temporary lock rooted strictly below
	// name (when members is true), or rooted at name's parent collection (when
	// parent is true), is not identified by one of the caller-owned submitted
	// tokens.
	CheckScope(now time.Time, name string, members, parent bool, submitted []string) error
}

// LockRemover is optionally implemented by a LockSystem to destroy locks whose
// resources were removed (RFC 4918 §9.6, §9.9).
type LockRemover interface {
	// RemoveLocks destroys every non-temporary lock rooted strictly below name,
	// and the lock rooted at name itself when includeRoot is true. Locks held by
	// an in-flight Confirm are destroyed when released. It returns the tokens of
	// the destroyed locks.
	RemoveLocks(now time.Time, name string, includeRoot bool) []string
}

func (h *Handler) removeLocks(name string, includeRoot bool) {
	if lr, ok := h.LockSystem.(LockRemover); ok {
		lr.RemoveLocks(time.Now(), name, includeRoot)
	}
}

// lockScope records which resources beyond src and dst themselves a request
// affects.
type lockScope struct {
	srcMembers, srcParent bool
	dstMembers, dstParent bool
}

func (h *Handler) lockScopeFor(r *http.Request, src, dst string) lockScope {
	switch r.Method {
	case "DELETE":
		return lockScope{srcMembers: true, srcParent: true}
	case "MOVE":
		return lockScope{srcMembers: true, srcParent: true, dstMembers: true, dstParent: true}
	case "COPY":
		return lockScope{dstMembers: true, dstParent: true}
	case "MKCOL":
		return lockScope{srcParent: true}
	case "PUT":
		// Only creating a member changes the parent's membership.
		_, err := h.FileSystem.Stat(r.Context(), src)
		return lockScope{srcParent: err != nil}
	}
	return lockScope{}
}

func (h *Handler) checkLockScope(now time.Time, src, dst string, scope lockScope, submitted []string) (int, error) {
	checker, ok := h.LockSystem.(LockScopeChecker)
	if !ok {
		return 0, nil
	}
	for _, t := range []struct {
		name            string
		members, parent bool
	}{
		{src, scope.srcMembers, scope.srcParent},
		{dst, scope.dstMembers, scope.dstParent},
	} {
		if t.name == "" || (!t.members && !t.parent) {
			continue
		}
		if err := checker.CheckScope(now, t.name, t.members, t.parent, submitted); err != nil {
			if errors.Is(err, ErrLocked) {
				return StatusLocked, err
			}
			return http.StatusInternalServerError, err
		}
	}
	return 0, nil
}

// ActiveLock describes an active lock whose scope covers a resource.
type ActiveLock struct {
	// Token is the lock token, or empty if it is not disclosed to the caller.
	Token string
	// Details describes the lock. Root is the lock root path and Duration is the
	// remaining timeout (negative means infinite).
	Details LockDetails
}

// LockLister is optionally implemented by a LockSystem to report the locks
// covering a resource, for DAV:lockdiscovery (RFC 4918 §15.8) and for the hrefs
// in RFC 4918 §16 lock error bodies.
type LockLister interface {
	// LocksFor returns the non-temporary locks rooted at name and the
	// depth-infinity locks rooted at its ancestors, plus, when members is true,
	// the locks rooted strictly below name.
	LocksFor(now time.Time, name string, members bool) []ActiveLock
	// LockCovers reports whether token identifies a non-temporary lock whose
	// scope covers name, regardless of which principal owns it.
	LockCovers(now time.Time, token, name string) bool
}

type hrefPrefixKey struct{}

// withHrefPrefix records the Handler prefix so property finders can render hrefs.
func withHrefPrefix(ctx context.Context, prefix string) context.Context {
	return context.WithValue(ctx, hrefPrefixKey{}, prefix)
}

func findLockDiscovery(ctx context.Context, fs FileSystem, ls LockSystem, name string, fi os.FileInfo) (string, error) {
	lister, ok := ls.(LockLister)
	if !ok {
		return "", nil
	}
	locks := lister.LocksFor(time.Now(), name, false)
	if len(locks) == 0 {
		return "", nil
	}
	prefix, _ := ctx.Value(hrefPrefixKey{}).(string)
	var b []byte
	for _, al := range locks {
		b = appendActiveLock(b, prefix, al)
	}
	return string(b), nil
}

// davError carries an RFC 4918 §16 precondition or postcondition element that
// ServeHTTP renders as an application/xml <D:error> body.
type davError struct {
	condition string
	hrefs     []string
	err       error
}

func (e *davError) Error() string { return e.err.Error() }
func (e *davError) Unwrap() error { return e.err }

func writeDAVError(w http.ResponseWriter, status int, e *davError) {
	b := []byte(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:error xmlns:D="DAV:"><D:`)
	b = append(b, e.condition...)
	if len(e.hrefs) == 0 {
		b = append(b, "/></D:error>"...)
	} else {
		b = append(b, '>')
		for _, href := range e.hrefs {
			b = append(b, "<D:href>"...)
			b = append(b, escape(href)...)
			b = append(b, "</D:href>"...)
		}
		b = append(b, "</D:"...)
		b = append(b, e.condition...)
		b = append(b, "></D:error>"...)
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (h *Handler) href(name string) string {
	return (&url.URL{Path: path.Join("/", h.Prefix, name)}).EscapedPath()
}

// lockTokenSubmittedError wraps a 423 from lock confirmation with a
// <D:lock-token-submitted> body listing the roots of the locks whose tokens the
// request did not submit. When none can be identified (for example, a conflict
// with another request's temporary lock), it names the request's targets.
func (h *Handler) lockTokenSubmittedError(src, dst string, scope lockScope, submitted []string, err error) error {
	var roots []string
	seen := make(map[string]bool)
	add := func(root string) {
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	if lister, ok := h.LockSystem.(LockLister); ok {
		now := time.Now()
		for _, t := range []struct {
			name            string
			members, parent bool
		}{
			{src, scope.srcMembers, scope.srcParent},
			{dst, scope.dstMembers, scope.dstParent},
		} {
			if t.name == "" {
				continue
			}
			for _, al := range lister.LocksFor(now, t.name, t.members) {
				if al.Token == "" || !slices.Contains(submitted, al.Token) {
					add(al.Details.Root)
				}
			}
			if parent := path.Dir(slashClean(t.name)); t.parent && parent != slashClean(t.name) {
				for _, al := range lister.LocksFor(now, parent, false) {
					if al.Details.Root == parent && (al.Token == "" || !slices.Contains(submitted, al.Token)) {
						add(al.Details.Root)
					}
				}
			}
		}
	}
	if len(roots) == 0 {
		for _, name := range []string{src, dst} {
			if name != "" {
				add(name)
			}
		}
	}
	hrefs := make([]string, len(roots))
	for i, root := range roots {
		hrefs[i] = h.href(root)
	}
	return &davError{condition: "lock-token-submitted", hrefs: hrefs, err: err}
}

// noConflictingLockError wraps a 423 from LOCK creation with a
// <D:no-conflicting-lock> body listing the roots of the conflicting locks.
func (h *Handler) noConflictingLockError(now time.Time, ld LockDetails, err error) error {
	var hrefs []string
	if lister, ok := h.LockSystem.(LockLister); ok {
		for _, al := range lister.LocksFor(now, ld.Root, !ld.ZeroDepth) {
			// Shared locks only conflict with exclusive ones.
			if ld.Shared && al.Details.Shared {
				continue
			}
			if href := h.href(al.Details.Root); !slices.Contains(hrefs, href) {
				hrefs = append(hrefs, href)
			}
		}
	}
	return &davError{condition: "no-conflicting-lock", hrefs: hrefs, err: err}
}

// AccessReporter is optionally implemented by a FileSystem to report the caller's
// effective permissions, so Allow and DAV:supportedlock advertise only what the
// caller can actually do.
type AccessReporter interface {
	// Writable reports whether the caller may create or modify name. It must be
	// cheap: PROPFIND calls it per entry for DAV:supportedlock.
	Writable(ctx context.Context, name string) bool
	// Removable reports whether the caller may DELETE name or MOVE it away.
	Removable(ctx context.Context, name string) bool
}

// fsWritable reports whether fs lets the caller modify name; file systems that do
// not implement AccessReporter are treated as fully writable.
func fsWritable(ctx context.Context, fs FileSystem, name string) bool {
	ar, ok := fs.(AccessReporter)
	return !ok || ar.Writable(ctx, name)
}

// allowedMethods returns the Allow header value for reqPath, as advertised by
// OPTIONS and required on every 405 response.
func (h *Handler) allowedMethods(ctx context.Context, reqPath string) string {
	writable, removable := true, true
	if ar, ok := h.FileSystem.(AccessReporter); ok {
		writable = ar.Writable(ctx, reqPath)
		removable = writable && ar.Removable(ctx, reqPath)
	}
	fi, err := h.FileSystem.Stat(ctx, reqPath)
	exists, isDir := err == nil, err == nil && fi.IsDir()

	methods := []string{"OPTIONS"}
	add := func(ok bool, names ...string) {
		if ok {
			methods = append(methods, names...)
		}
	}
	if !exists {
		add(writable, "LOCK", "PUT", "MKCOL")
		return strings.Join(methods, ", ")
	}
	add(writable, "LOCK")
	add(!isDir, "GET", "HEAD")
	add(removable, "DELETE")
	add(writable, "PROPPATCH")
	add(true, "COPY")
	add(removable, "MOVE")
	add(writable, "UNLOCK")
	add(true, "PROPFIND")
	add(writable && !isDir, "PUT")
	return strings.Join(methods, ", ")
}

// insufficientStoragePropstats reports an atomic PROPPATCH that could not be
// stored: each property being set gets 507 and every other property 424
// (RFC 4918 §9.2.1), instead of a bare top-level 507.
func insufficientStoragePropstats(patches []Proppatch) []Propstat {
	pstat507 := Propstat{Status: StatusInsufficientStorage}
	pstat424 := Propstat{Status: StatusFailedDependency}
	for _, patch := range patches {
		for _, p := range patch.Props {
			if patch.Remove {
				pstat424.Props = append(pstat424.Props, Property{XMLName: p.XMLName})
			} else {
				pstat507.Props = append(pstat507.Props, Property{XMLName: p.XMLName})
			}
		}
	}
	return makePropstats(pstat507, pstat424)
}

// errPropUnavailable is returned by a live property finder when the property has
// no value for a resource; the property is then reported as 404 Not Found.
var errPropUnavailable = errors.New("webdav: property unavailable")

// QuotaReporter is optionally implemented by a FileSystem to report the quota
// of the account that owns a resource, for the RFC 4331 quota properties.
type QuotaReporter interface {
	// Quota returns the bytes the caller can still write (negative if unknown)
	// and the bytes used by the owning account. ok is false when no quota
	// applies to name, such as on virtual collections.
	Quota(ctx context.Context, name string) (available, used int64, ok bool)
}

func findQuotaAvailableBytes(ctx context.Context, fs FileSystem, ls LockSystem, name string, fi os.FileInfo) (string, error) {
	if qr, ok := fs.(QuotaReporter); ok {
		if available, _, ok := qr.Quota(ctx, name); ok && available >= 0 {
			return strconv.FormatInt(available, 10), nil
		}
	}
	return "", errPropUnavailable
}

func findQuotaUsedBytes(ctx context.Context, fs FileSystem, ls LockSystem, name string, fi os.FileInfo) (string, error) {
	if qr, ok := fs.(QuotaReporter); ok {
		if _, used, ok := qr.Quota(ctx, name); ok && used >= 0 {
			return strconv.FormatInt(used, 10), nil
		}
	}
	return "", errPropUnavailable
}
