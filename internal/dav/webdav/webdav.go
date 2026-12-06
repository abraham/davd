// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type Handler struct {
	// Prefix is the URL path prefix to strip from WebDAV resource paths.
	Prefix string
	// FileSystem is the virtual file system.
	FileSystem FileSystem
	// LockSystem is the lock management system.
	LockSystem LockSystem
	// Logger is an optional error logger. If non-nil, it will be called
	// for all HTTP requests.
	Logger func(*http.Request, error)
	// MaxCopyEntries caps the total resources copied by a single COPY request.
	// Defaults to 100,000 when <= 0.
	MaxCopyEntries int
	// MaxLockDuration caps LOCK and refresh TTLs. Defaults to 1 hour when <= 0.
	MaxLockDuration time.Duration
	// PublicHost is the externally visible host (from public_url) allowed in
	// tagged If header resource URLs when a reverse proxy rewrites r.Host.
	PublicHost string
	// CanonicalizePath, if set, canonicalizes the path of a tagged If header
	// resource URL the same way request and Destination paths are (for example
	// Unicode normalization and traversal checks). It returns false to reject the
	// path, which makes that If list evaluate to false.
	CanonicalizePath func(string) (string, bool)
}

const defaultMaxLockDuration = time.Hour

func (h *Handler) maxCopyEntries() int {
	if h.MaxCopyEntries > 0 {
		return h.MaxCopyEntries
	}
	return defaultMaxCopyEntries
}

func (h *Handler) clampLockDuration(d time.Duration) time.Duration {
	maxD := h.MaxLockDuration
	if maxD <= 0 {
		maxD = defaultMaxLockDuration
	}
	if d < 0 || d > maxD {
		return maxD
	}
	return d
}

func (h *Handler) stripPrefix(p string) (string, int, error) {
	if h.Prefix == "" {
		return p, http.StatusOK, nil
	}
	if r := strings.TrimPrefix(p, h.Prefix); len(r) < len(p) {
		return r, http.StatusOK, nil
	}
	return p, http.StatusNotFound, errPrefixMismatch
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, err := http.StatusBadRequest, errUnsupportedMethod
	if h.FileSystem == nil {
		status, err = http.StatusInternalServerError, errNoFileSystem
	} else if h.LockSystem == nil {
		status, err = http.StatusInternalServerError, errNoLockSystem
	} else {
		switch r.Method {
		case "OPTIONS":
			status, err = h.handleOptions(w, r)
		case "GET", "HEAD":
			status, err = h.handleGetHead(w, r)
		case "POST":
			status, err = http.StatusMethodNotAllowed, errUnsupportedMethod
		case "DELETE":
			status, err = h.handleDelete(w, r)
		case "PUT":
			status, err = h.handlePut(w, r)
		case "MKCOL":
			status, err = h.handleMkcol(w, r)
		case "COPY", "MOVE":
			status, err = h.handleCopyMove(w, r)
		case "LOCK":
			status, err = h.handleLock(w, r)
		case "UNLOCK":
			status, err = h.handleUnlock(w, r)
		case "PROPFIND":
			status, err = h.handlePropfind(w, r)
		case "PROPPATCH":
			status, err = h.handleProppatch(w, r)
		default:
			// RFC 9110 §9.1: methods the server does not implement get 501, not 405.
			status, err = http.StatusNotImplemented, errUnsupportedMethod
		}
	}

	if status == http.StatusMethodNotAllowed {
		// RFC 9110 §15.5.6: a 405 response MUST list the target's allowed methods.
		if reqPath, _, err := h.stripPrefix(r.URL.Path); err == nil {
			w.Header().Set("Allow", h.allowedMethods(r.Context(), reqPath))
		}
	}
	if status != 0 {
		var de *davError
		if errors.As(err, &de) {
			writeDAVError(w, status, de)
		} else {
			w.WriteHeader(status)
			if status != http.StatusNoContent {
				w.Write([]byte(StatusText(status)))
			}
		}
	}
	if h.Logger != nil {
		h.Logger(r, err)
	}
}

func (h *Handler) lock(now time.Time, root string, zeroDepth bool) (token string, status int, err error) {
	token, err = h.LockSystem.Create(now, LockDetails{
		Root:      root,
		Duration:  infiniteTimeout,
		ZeroDepth: zeroDepth,
		Temporary: true,
	})
	if err != nil {
		if errors.Is(err, ErrLocked) {
			return "", StatusLocked, err
		}
		if errors.Is(err, ErrForbidden) {
			return "", http.StatusForbidden, err
		}
		return "", http.StatusInternalServerError, err
	}
	return token, 0, nil
}

func (h *Handler) confirmLocks(r *http.Request, src, dst string) (release func(), status int, err error) {
	scope := h.lockScopeFor(r, src, dst)
	var submitted []string
	if ih, ok := parseIfHeader(r.Header.Get("If")); ok {
		submitted = ih.submittedTokens()
	}
	release, status, err = h.confirmTargetLocks(r, src, dst, scope)
	if err != nil {
		if status == StatusLocked {
			err = h.lockTokenSubmittedError(src, dst, scope, submitted, err)
		}
		return nil, status, err
	}
	if status, err := h.checkLockScope(time.Now(), src, dst, scope, submitted); err != nil {
		release()
		if status == StatusLocked {
			err = h.lockTokenSubmittedError(src, dst, scope, submitted, err)
		}
		return nil, status, err
	}
	return release, 0, nil
}

// confirmTargetLocks evaluates the If header and confirms locks on src and dst
// themselves; checkLockScope then covers their members and parent collections.
func (h *Handler) confirmTargetLocks(r *http.Request, src, dst string, scope lockScope) (release func(), status int, err error) {
	hdr := r.Header.Get("If")
	if hdr == "" {
		// An empty If header means that the client hasn't previously created locks.
		// Even if this client doesn't care about locks, we still need to check that
		// the resources aren't locked by another client, so we create temporary
		// locks that would conflict with another client's locks. These temporary
		// locks are unlocked at the end of the HTTP request.
		now, srcToken, dstToken := time.Now(), "", ""
		if src != "" {
			srcToken, status, err = h.lock(now, src, !scope.srcMembers)
			if err != nil {
				return nil, status, err
			}
		}
		if dst != "" {
			dstToken, status, err = h.lock(now, dst, !scope.dstMembers)
			if err != nil {
				if srcToken != "" {
					h.LockSystem.Unlock(now, srcToken)
				}
				return nil, status, err
			}
		}

		return func() {
			if dstToken != "" {
				h.LockSystem.Unlock(now, dstToken)
			}
			if srcToken != "" {
				h.LockSystem.Unlock(now, srcToken)
			}
		}, 0, nil
	}

	ih, ok := parseIfHeader(hdr)
	if !ok {
		return nil, http.StatusBadRequest, errInvalidIfHeader
	}
	if len(ih.submittedTokens()) > 0 {
		// Submitted tokens may cover locks on members, which a depth-infinity
		// temporary lock would conflict with. Use zero-depth temporary locks and
		// leave members to checkLockScope, which honors submitted tokens.
		scope.srcMembers, scope.dstMembers = false, false
	}
	// ih is a disjunction (OR) of ifLists, so any ifList will do.
	ctx := r.Context()
	for _, l := range ih.lists {
		lsrc := l.resourceTag
		if lsrc == "" {
			lsrc = src
		} else {
			u, err := url.Parse(lsrc)
			if err != nil {
				continue
			}
			if u.Host != "" && u.Host != r.Host && (h.PublicHost == "" || !strings.EqualFold(u.Host, h.PublicHost)) {
				continue
			}
			tagPath := u.Path
			if h.CanonicalizePath != nil {
				var ok bool
				if tagPath, ok = h.CanonicalizePath(tagPath); !ok {
					continue
				}
			}
			// A tag outside the handler's namespace cannot name a resource here,
			// so its list is false rather than the whole request failing.
			if lsrc, _, err = h.stripPrefix(tagPath); err != nil {
				continue
			}
		}

		// Evaluate any ETag conditions in this ifList against its target resource.
		etagTarget := lsrc
		if etagTarget == "" {
			etagTarget = dst
		}
		if !h.checkIfListETags(ctx, etagTarget, l.conditions) {
			continue
		}

		hasPositiveToken := false
		for _, c := range l.conditions {
			if c.Token != "" && !c.Not {
				hasPositiveToken = true
				break
			}
		}

		if hasPositiveToken {
			// A matching list only proves the If header true; it must never stand in
			// for lock confirmation on src/dst, which confirmIfList does separately.
			release, status, err := h.confirmIfList(l.resourceTag != "", lsrc, src, dst, scope, l.conditions, ih.submittedTokens())
			if errors.Is(err, ErrConfirmationFailed) {
				continue
			}
			if err != nil {
				return nil, status, err
			}
			return release, 0, nil
		}

		// No positive lock tokens in this list (e.g., ETag-only or Not-only list):
		// verify the resources are not locked by acquiring temporary locks.
		now, srcToken, dstToken := time.Now(), "", ""
		if src != "" {
			srcToken, _, err = h.lock(now, src, !scope.srcMembers)
			if err != nil {
				continue
			}
		}
		if dst != "" {
			dstToken, _, err = h.lock(now, dst, !scope.dstMembers)
			if err != nil {
				if srcToken != "" {
					h.LockSystem.Unlock(now, srcToken)
				}
				continue
			}
		}
		return func() {
			if dstToken != "" {
				h.LockSystem.Unlock(now, dstToken)
			}
			if srcToken != "" {
				h.LockSystem.Unlock(now, srcToken)
			}
		}, 0, nil
	}
	// Section 10.4.1 says that "If this header is evaluated and all state lists
	// fail, then the request must fail with a 412 (Precondition Failed) status."
	// We follow the spec even though the cond_put_corrupt_token test case from
	// the litmus test warns on seeing a 412 instead of a 423 (Locked).
	return nil, http.StatusPreconditionFailed, ErrLocked
}

func (h *Handler) checkIfListETags(ctx context.Context, target string, conds []Condition) bool {
	hasETag := false
	for _, c := range conds {
		if c.ETag != "" {
			hasETag = true
			break
		}
	}
	if !hasETag {
		return true
	}
	var currentETag string
	exists := false
	if target != "" {
		if fi, err := h.FileSystem.Stat(ctx, target); err == nil {
			exists = true
			currentETag, _ = findETag(ctx, h.FileSystem, h.LockSystem, target, wrapFileInfo(h.FileSystem, fi))
		}
	}
	for _, c := range conds {
		if c.ETag == "" {
			continue
		}
		matched := exists && etagHeaderMatches(c.ETag, currentETag, true)
		if c.Not {
			matched = !matched
		}
		if !matched {
			return false
		}
	}
	return true
}

func (h *Handler) handleOptions(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	w.Header().Set("Allow", h.allowedMethods(r.Context(), reqPath))
	// http://www.webdav.org/specs/rfc4918.html#dav.compliance.classes
	w.Header().Set("DAV", "1, 2")
	// http://msdn.microsoft.com/en-au/library/cc250217.aspx
	w.Header().Set("MS-Author-Via", "DAV")
	return 0, nil
}

func (h *Handler) handleGetHead(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	ctx := r.Context()
	f, err := h.FileSystem.OpenFile(ctx, reqPath, os.O_RDONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusNotFound), err
	}
	defer f.Close()
	rawFI, err := f.Stat()
	if err != nil {
		return http.StatusNotFound, err
	}
	fi := wrapFileInfo(h.FileSystem, rawFI)
	if fi.IsDir() {
		return http.StatusMethodNotAllowed, nil
	}
	etag, err := findETag(ctx, h.FileSystem, h.LockSystem, reqPath, fi)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	// Browsers attach cached Basic credentials to cross-site no-cors requests;
	// CORP stops other origins from reading WebDAV content through them.
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

	if ct, ok := fi.(ContentTyper); ok {
		if ctype, ctErr := ct.ContentType(ctx); ctErr == nil && ctype != "" {
			w.Header().Set("Content-Type", ctype)
			if isActiveMIMEType(ctype) {
				w.Header().Set("Content-Disposition", "attachment")
			}
		}
	}
	// Pass bare *os.File straight to http.ServeContent to preserve zero-copy sendfile.
	http.ServeContent(w, r, reqPath, fi.ModTime(), f)
	return 0, nil
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	release, status, err := h.confirmLocks(r, reqPath, "")
	if err != nil {
		return status, err
	}
	defer release()

	ctx := r.Context()

	// "godoc os RemoveAll" says that "If the path does not exist, RemoveAll
	// returns nil (no error)." WebDAV semantics are that it should return a
	// "404 Not Found". We therefore have to Stat before we RemoveAll.
	if _, err := h.FileSystem.Stat(ctx, reqPath); err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusMethodNotAllowed), err
	}
	if pStatus, pErr := h.checkPreconditions(ctx, r, reqPath, true); pErr != nil {
		return pStatus, pErr
	}
	if err := h.FileSystem.RemoveAll(ctx, reqPath); err != nil {
		// A policy refusal (vault root, scope, read-only mount) happens before
		// anything is removed and must not fall back to deleting members.
		if isPolicyRefusal(err) {
			return mapFSError(err, http.StatusMethodNotAllowed), err
		}
		// Retry member by member so a collection DELETE reports exactly which
		// members could not be removed (RFC 4918 §9.6.1).
		failed, removed := deleteRemaining(ctx, h.FileSystem, reqPath)
		switch {
		case removed:
			// The retry removed everything; fall through to success.
		case len(failed) == 1 && failed[0].path == reqPath:
			return failed[0].status, err
		case len(failed) == 0:
			return mapFSError(err, http.StatusMethodNotAllowed), err
		default:
			h.writePartialFailure(w, &partialError{failures: failed, err: err})
			return 0, err
		}
	}
	h.removeLocks(reqPath, true)
	return http.StatusNoContent, nil
}

func (h *Handler) handlePut(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	ctx := r.Context()
	if existingFI, statErr := h.FileSystem.Stat(ctx, reqPath); statErr == nil && existingFI.IsDir() {
		return http.StatusMethodNotAllowed, ErrMethodNotAllowed
	}
	// Partial PUT is unsupported; storing the fragment as the whole representation
	// would truncate the resource (RFC 9110 §14.5).
	if _, ok := r.Header["Content-Range"]; ok {
		return http.StatusBadRequest, errPartialPut
	}
	release, status, err := h.confirmLocks(r, reqPath, "")
	if err != nil {
		return status, err
	}
	defer release()

	if pStatus, pErr := h.checkPreconditions(ctx, r, reqPath, false); pErr != nil {
		return pStatus, pErr
	}

	var quotaRes QuotaReservation
	if qr, ok := h.FileSystem.(QuotaReserver); ok {
		rCtx, res, qErr := qr.ReserveQuota(ctx, reqPath, expectedPutSize(r))
		if qErr != nil {
			return mapFSError(qErr, StatusInsufficientStorage), qErr
		}
		ctx = rCtx
		quotaRes = res
		defer func() {
			if quotaRes != nil {
				quotaRes.Release()
			}
		}()
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)

	if sfs, ok := h.FileSystem.(StagedFileSystem); ok {
		staged, err := sfs.StageWrite(ctx, reqPath)
		if err != nil {
			if os.IsNotExist(err) {
				return http.StatusConflict, err
			}
			return mapFSError(err, http.StatusNotFound), err
		}
		defer staged.Close()

		written, copyErr := io.CopyBuffer(staged, r.Body, *bufPtr)
		if copyErr != nil {
			if isMaxBytesError(copyErr) {
				return http.StatusRequestEntityTooLarge, copyErr
			}
			if errors.Is(copyErr, ErrInsufficientStorage) {
				return StatusInsufficientStorage, copyErr
			}
			if ctx.Err() != nil {
				return http.StatusBadRequest, copyErr
			}
			return mapFSError(copyErr, http.StatusBadRequest), copyErr
		}
		if r.ContentLength >= 0 && written != r.ContentLength {
			return http.StatusBadRequest, io.ErrUnexpectedEOF
		}

		fi, existed, commitErr := staged.Commit(ctx)
		if commitErr != nil {
			if os.IsNotExist(commitErr) {
				return http.StatusConflict, commitErr
			}
			return mapFSError(commitErr, http.StatusInternalServerError), commitErr
		}
		if quotaRes != nil {
			quotaRes.Settle(written)
			quotaRes = nil
		}

		etag, err := findETag(ctx, h.FileSystem, h.LockSystem, reqPath, wrapFileInfo(h.FileSystem, fi))
		if err != nil {
			return http.StatusInternalServerError, err
		}
		w.Header().Set("ETag", etag)
		if existed {
			return http.StatusNoContent, nil
		}
		return http.StatusCreated, nil
	}

	// Fallback path for non-staged FileSystems (e.g., memFS in upstream tests).
	statBeforeFI, statBeforeErr := h.FileSystem.Stat(ctx, reqPath)
	existed := statBeforeErr == nil
	if existed && statBeforeFI.IsDir() {
		return http.StatusMethodNotAllowed, ErrMethodNotAllowed
	}

	f, err := h.FileSystem.OpenFile(ctx, reqPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusConflict, err
		}
		return mapFSError(err, http.StatusNotFound), err
	}
	written, copyErr := io.CopyBuffer(f, r.Body, *bufPtr)
	fi, statErr := f.Stat()
	closeErr := f.Close()
	if copyErr != nil {
		return mapFSError(copyErr, http.StatusBadRequest), copyErr
	}
	if statErr != nil {
		return http.StatusInternalServerError, statErr
	}
	if closeErr != nil {
		return mapFSError(closeErr, http.StatusInternalServerError), closeErr
	}
	if quotaRes != nil {
		quotaRes.Settle(written)
		quotaRes = nil
	}
	etag, err := findETag(ctx, h.FileSystem, h.LockSystem, reqPath, wrapFileInfo(h.FileSystem, fi))
	if err != nil {
		return http.StatusInternalServerError, err
	}
	w.Header().Set("ETag", etag)
	if existed {
		return http.StatusNoContent, nil
	}
	return http.StatusCreated, nil
}

func (h *Handler) handleMkcol(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	release, status, err := h.confirmLocks(r, reqPath, "")
	if err != nil {
		return status, err
	}
	defer release()

	ctx := r.Context()

	// RFC 4918 §9.3: davd supports no MKCOL request body, including chunked ones.
	hasBody, err := requestHasBody(r)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if hasBody {
		return http.StatusUnsupportedMediaType, errUnsupportedMkcolBody
	}
	if err := h.FileSystem.Mkdir(ctx, reqPath, 0777); err != nil {
		if os.IsNotExist(err) {
			return http.StatusConflict, err
		}
		return mapFSError(err, http.StatusMethodNotAllowed), err
	}
	return http.StatusCreated, nil
}

func (h *Handler) handleCopyMove(w http.ResponseWriter, r *http.Request) (status int, err error) {
	hdr := r.Header.Get("Destination")
	if hdr == "" {
		return http.StatusBadRequest, errInvalidDestination
	}
	u, err := url.Parse(hdr)
	if err != nil {
		return http.StatusBadRequest, errInvalidDestination
	}
	if u.Host != "" && u.Host != r.Host {
		return http.StatusBadGateway, errInvalidDestination
	}

	src, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}

	dst, status, err := h.stripPrefix(u.Path)
	if err != nil {
		return status, err
	}

	if dst == "" {
		return http.StatusBadGateway, errInvalidDestination
	}
	if dst == src {
		return http.StatusForbidden, errDestinationEqualsSource
	}

	overwriteHdr := r.Header.Get("Overwrite")
	if overwriteHdr != "" && overwriteHdr != "T" && overwriteHdr != "F" {
		return http.StatusBadRequest, errInvalidOverwrite
	}
	overwrite := overwriteHdr != "F"

	// Reject before confirming locks: the depth-infinity temporary locks on src and
	// dst would otherwise conflict with each other and report 423 instead of 403.
	// Overwriting an ancestor of src would also delete src before it is copied.
	if isChildPath(src, dst) {
		return http.StatusForbidden, errDestinationChildOfSource
	}
	if overwrite && isChildPath(dst, src) {
		return http.StatusForbidden, errSourceChildOfDestination
	}

	ctx := r.Context()

	if r.Method == "COPY" {
		// Section 7.5.1 says that a COPY only needs to lock the destination,
		// not both destination and source. Strictly speaking, this is racy,
		// even though a COPY doesn't modify the source, if a concurrent
		// operation modifies the source. However, the litmus test explicitly
		// checks that COPYing a locked-by-another source is OK.
		release, status, err := h.confirmLocks(r, "", dst)
		if err != nil {
			return status, err
		}
		defer release()
		if pStatus, pErr := h.checkPreconditions(ctx, r, src, true); pErr != nil {
			return pStatus, pErr
		}

		// Section 9.8.3 says that "The COPY method on a collection without a Depth
		// header must act as if a Depth header with value "infinity" was included".
		depth := infiniteDepth
		if hdr := r.Header.Get("Depth"); hdr != "" {
			depth = parseDepth(hdr)
			if depth != 0 && depth != infiniteDepth {
				// Section 9.8.3 says that "A client may submit a Depth header on a
				// COPY on a collection with a value of "0" or "infinity"."
				return http.StatusBadRequest, errInvalidDepth
			}
		}
		st, err := copyFiles(ctx, h.FileSystem, src, dst, overwrite, depth, h.maxCopyEntries())
		var pe *partialError
		if st == StatusMulti && errors.As(err, &pe) {
			h.writePartialFailure(w, pe)
			return 0, err
		}
		if err == nil && (st == http.StatusCreated || st == http.StatusNoContent) {
			// Locks rooted at dst survive and cover the copy (RFC 4918 §7.5); locks
			// on members of an overwritten destination went away with them.
			h.removeLocks(dst, false)
		}
		return st, err
	}

	release, status, err := h.confirmLocks(r, src, dst)
	if err != nil {
		return status, err
	}
	defer release()
	if pStatus, pErr := h.checkPreconditions(ctx, r, src, true); pErr != nil {
		return pStatus, pErr
	}

	// Section 9.9.2 says that "The MOVE method on a collection must act as if
	// a "Depth: infinity" header was used on it. A client must not submit a
	// Depth header on a MOVE on a collection with any value but "infinity"."
	if hdr := r.Header.Get("Depth"); hdr != "" {
		if parseDepth(hdr) != infiniteDepth {
			return http.StatusBadRequest, errInvalidDepth
		}
	}
	// RFC 4918 §9.9.3: omitted Overwrite defaults to "T".
	st, mvErr := moveFilesWithLimit(ctx, h.FileSystem, src, dst, overwrite, h.maxCopyEntries())
	var pe *partialError
	if st == StatusMulti && errors.As(mvErr, &pe) {
		h.writePartialFailure(w, pe)
		return 0, mvErr
	}
	if mvErr == nil && (st == http.StatusCreated || st == http.StatusNoContent) {
		// Locks never move with a resource (RFC 4918 §7.5, §9.9); a lock rooted at
		// dst survives and covers the moved resource.
		h.removeLocks(src, true)
		h.removeLocks(dst, false)
	}
	return st, mvErr
}

func (h *Handler) handleLock(w http.ResponseWriter, r *http.Request) (retStatus int, retErr error) {
	duration, err := parseTimeout(r.Header.Get("Timeout"))
	if err != nil {
		return http.StatusBadRequest, err
	}
	duration = h.clampLockDuration(duration)
	li, status, err := readLockInfo(http.MaxBytesReader(w, r.Body, maxXMLBodyBytes))
	if err != nil {
		return status, err
	}

	ctx := r.Context()
	lockPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	if pStatus, pErr := h.checkPreconditions(ctx, r, lockPath, false); pErr != nil {
		return pStatus, pErr
	}
	token, ld, now, created := "", LockDetails{}, time.Now(), false
	if li == (lockInfo{}) {
		// An empty lockInfo means to refresh the lock.
		ih, ok := parseIfHeader(r.Header.Get("If"))
		if !ok {
			return http.StatusBadRequest, errInvalidIfHeader
		}
		if len(ih.lists) == 1 && len(ih.lists[0].conditions) == 1 {
			token = ih.lists[0].conditions[0].Token
		}
		if token == "" {
			return http.StatusBadRequest, errInvalidLockToken
		}
		ld, err = h.LockSystem.Refresh(now, token, duration)
		if err != nil {
			if err == ErrNoSuchLock {
				return http.StatusPreconditionFailed, err
			}
			return http.StatusInternalServerError, err
		}

	} else {
		// Section 9.10.3 says that "If no Depth header is submitted on a LOCK request,
		// then the request MUST act as if a "Depth:infinity" had been submitted."
		depth := infiniteDepth
		if hdr := r.Header.Get("Depth"); hdr != "" {
			depth = parseDepth(hdr)
			if depth != 0 && depth != infiniteDepth {
				// Section 9.10.3 says that "Values other than 0 or infinity must not be
				// used with the Depth header on a LOCK method".
				return http.StatusBadRequest, errInvalidDepth
			}
		}
		reqPath, status, err := h.stripPrefix(r.URL.Path)
		if err != nil {
			return status, err
		}
		// Locking an unmapped URL creates a member of the parent collection (RFC 4918 §7.4).
		if _, statErr := h.FileSystem.Stat(ctx, reqPath); statErr != nil {
			var submitted []string
			if ih, ok := parseIfHeader(r.Header.Get("If")); ok {
				submitted = ih.submittedTokens()
			}
			if status, err := h.checkLockScope(now, reqPath, "", lockScope{srcParent: true}, submitted); err != nil {
				if status == StatusLocked {
					err = h.lockTokenSubmittedError(reqPath, "", lockScope{srcParent: true}, submitted, err)
				}
				return status, err
			}
		}
		ld = LockDetails{
			Root:      reqPath,
			Duration:  duration,
			OwnerXML:  li.Owner.InnerXML,
			ZeroDepth: depth == 0,
			Shared:    li.Shared != nil,
		}
		token, err = h.LockSystem.Create(now, ld)
		if err != nil {
			if errors.Is(err, ErrTooManyLocks) {
				// A per-principal lock cap is a capacity limit, not a lock conflict.
				w.Header().Set("Retry-After", lockLimitRetryAfter)
				return http.StatusServiceUnavailable, err
			}
			if errors.Is(err, ErrLocked) {
				return StatusLocked, h.noConflictingLockError(now, ld, err)
			}
			if errors.Is(err, ErrForbidden) {
				return http.StatusForbidden, err
			}
			return http.StatusInternalServerError, err
		}
		defer func() {
			if retErr != nil {
				h.LockSystem.Unlock(now, token)
			}
		}()

		// Create the resource if it didn't previously exist.
		if _, err := h.FileSystem.Stat(ctx, reqPath); err != nil {
			if !os.IsNotExist(err) {
				return mapFSError(err, http.StatusForbidden), err
			}
			if sfs, ok := h.FileSystem.(StagedFileSystem); ok {
				staged, err := sfs.StageWrite(ctx, reqPath)
				if err != nil {
					if os.IsNotExist(err) {
						return http.StatusConflict, err
					}
					return mapFSError(err, http.StatusInternalServerError), err
				}
				if _, _, err := staged.Commit(ctx); err != nil {
					_ = staged.Close()
					if os.IsNotExist(err) {
						return http.StatusConflict, err
					}
					return mapFSError(err, http.StatusInternalServerError), err
				}
			} else {
				f, err := h.FileSystem.OpenFile(ctx, reqPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0666)
				if err != nil {
					if os.IsNotExist(err) {
						return http.StatusConflict, err
					}
					return mapFSError(err, http.StatusInternalServerError), err
				}
				f.Close()
			}
			created = true
		}

		// http://www.webdav.org/specs/rfc4918.html#HEADER_Lock-Token says that the
		// Lock-Token value is a Coded-URL. We add angle brackets.
		w.Header().Set("Lock-Token", "<"+token+">")
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	if created {
		// This is "w.WriteHeader(http.StatusCreated)" and not "return
		// http.StatusCreated, nil" because we write our own (XML) response to w
		// and Handler.ServeHTTP would otherwise write "Created".
		w.WriteHeader(http.StatusCreated)
	}
	writeLockInfo(w, h.Prefix, token, ld)
	return 0, nil
}

func (h *Handler) handleUnlock(w http.ResponseWriter, r *http.Request) (status int, err error) {
	// http://www.webdav.org/specs/rfc4918.html#HEADER_Lock-Token says that the
	// Lock-Token value is a Coded-URL. We strip its angle brackets.
	t := r.Header.Get("Lock-Token")
	if len(t) < 2 || t[0] != '<' || t[len(t)-1] != '>' {
		return http.StatusBadRequest, errInvalidLockToken
	}
	t = t[1 : len(t)-1]
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}

	// RFC 4918 §9.11.1: the Request-URI must be within the scope of the lock.
	now := time.Now()
	if lister, ok := h.LockSystem.(LockLister); ok && !lister.LockCovers(now, t, reqPath) {
		return http.StatusConflict, &davError{condition: "lock-token-matches-request-uri", err: ErrNoSuchLock}
	}
	switch err = h.LockSystem.Unlock(now, t); err {
	case nil:
		return http.StatusNoContent, err
	case ErrForbidden:
		return http.StatusForbidden, err
	case ErrLocked:
		return StatusLocked, err
	case ErrNoSuchLock:
		return http.StatusConflict, &davError{condition: "lock-token-matches-request-uri", err: err}
	default:
		return http.StatusInternalServerError, err
	}
}

func (h *Handler) handlePropfind(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	ctx := withHrefPrefix(r.Context(), h.Prefix)
	fi, err := h.FileSystem.Stat(ctx, reqPath)
	if err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusMethodNotAllowed), err
	}
	depth := infiniteDepth
	if hdr := r.Header.Get("Depth"); hdr != "" {
		depth = parseDepth(hdr)
		if depth == invalidDepth {
			return http.StatusBadRequest, errInvalidDepth
		}
	}
	if depth == infiniteDepth {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`))
		return 0, errInvalidDepth
	}
	pf, status, err := readPropfind(http.MaxBytesReader(w, r.Body, maxXMLBodyBytes))
	if err != nil {
		return status, err
	}

	mw := multistatusWriter{w: w, useGzip: acceptsGzip(r)}
	liveOnly := pf.Prop != nil && !needsDeadProps(pf.Prop)

	walkFn := func(reqPath string, info os.FileInfo, err error) error {
		if err != nil {
			return handlePropfindError(err, info)
		}

		if liveOnly {
			return mw.writeLiveProps(ctx, h.FileSystem, h.LockSystem, h.Prefix, reqPath, info, pf.Prop)
		}

		var pstats []Propstat
		if pf.Propname != nil {
			pnames, err := propnamesWithInfo(ctx, h.FileSystem, h.LockSystem, reqPath, info)
			if err != nil {
				return handlePropfindError(err, info)
			}
			pstat := Propstat{Status: http.StatusOK}
			for _, xmlname := range pnames {
				pstat.Props = append(pstat.Props, Property{XMLName: xmlname})
			}
			pstats = append(pstats, pstat)
		} else if pf.Allprop != nil {
			pstats, err = allpropWithInfo(ctx, h.FileSystem, h.LockSystem, reqPath, info, pf.Include)
		} else {
			pstats, err = propsWithInfo(ctx, h.FileSystem, h.LockSystem, reqPath, info, pf.Prop)
		}
		if err != nil {
			return handlePropfindError(err, info)
		}
		href := path.Join(h.Prefix, reqPath)
		if href != "/" && info.IsDir() {
			href += "/"
		}
		return mw.write(makePropstatResponse(href, pstats))
	}

	walkErr := walkFS(ctx, h.FileSystem, depth, reqPath, fi, walkFn)
	closeErr := mw.close()
	if walkErr != nil {
		return http.StatusInternalServerError, walkErr
	}
	if closeErr != nil {
		return http.StatusInternalServerError, closeErr
	}
	return 0, nil
}

func (h *Handler) handleProppatch(w http.ResponseWriter, r *http.Request) (status int, err error) {
	reqPath, status, err := h.stripPrefix(r.URL.Path)
	if err != nil {
		return status, err
	}
	release, status, err := h.confirmLocks(r, reqPath, "")
	if err != nil {
		return status, err
	}
	defer release()

	ctx := r.Context()

	if _, err := h.FileSystem.Stat(ctx, reqPath); err != nil {
		if os.IsNotExist(err) {
			return http.StatusNotFound, err
		}
		return mapFSError(err, http.StatusMethodNotAllowed), err
	}
	if pStatus, pErr := h.checkPreconditions(ctx, r, reqPath, true); pErr != nil {
		return pStatus, pErr
	}
	patches, status, err := readProppatch(http.MaxBytesReader(w, r.Body, maxXMLBodyBytes))
	if err != nil {
		return status, err
	}
	pstats, err := patch(ctx, h.FileSystem, h.LockSystem, reqPath, patches)
	if err != nil {
		return mapFSError(err, http.StatusInternalServerError), err
	}
	mw := multistatusWriter{w: w}
	writeErr := mw.write(makePropstatResponse(r.URL.Path, pstats))
	closeErr := mw.close()
	if writeErr != nil {
		return http.StatusInternalServerError, writeErr
	}
	if closeErr != nil {
		return http.StatusInternalServerError, closeErr
	}
	return 0, nil
}

func makePropstatResponse(href string, pstats []Propstat) *response {
	resp := response{
		Href:     []string{(&url.URL{Path: href}).EscapedPath()},
		Propstat: make([]propstat, 0, len(pstats)),
	}
	for _, p := range pstats {
		var xmlErr *xmlError
		if p.XMLError != "" {
			xmlErr = &xmlError{InnerXML: []byte(p.XMLError)}
		}
		resp.Propstat = append(resp.Propstat, propstat{
			Status:              fmt.Sprintf("HTTP/1.1 %d %s", p.Status, StatusText(p.Status)),
			Prop:                p.Props,
			ResponseDescription: p.ResponseDescription,
			Error:               xmlErr,
		})
	}
	return &resp
}

func handlePropfindError(err error, info os.FileInfo) error {
	var skipResp error = nil
	if info != nil && info.IsDir() {
		skipResp = filepath.SkipDir
	}

	if errors.Is(err, os.ErrPermission) {
		// If the server cannot recurse into a directory because it is not allowed,
		// then there is nothing more to say about it. Just skip sending anything.
		return skipResp
	}

	if _, ok := err.(*os.PathError); ok {
		// If the file is just bad, it couldn't be a proper WebDAV resource. Skip it.
		return skipResp
	}

	// We need to be careful with other errors: there is no way to abort the xml stream
	// part way through while returning a valid PROPFIND response. Returning only half
	// the data would be misleading, but so would be returning results tainted by errors.
	// The current behaviour by returning an error here leads to the stream being aborted,
	// and the parent http server complaining about writing a spurious header. We should
	// consider further enhancing this error handling to more gracefully fail, or perhaps
	// buffer the entire response until we've walked the tree.
	return err
}

const (
	infiniteDepth = -1
	invalidDepth  = -2
)

// parseDepth maps the strings "0", "1" and "infinity" to 0, 1 and
// infiniteDepth. Parsing any other string returns invalidDepth.
//
// Different WebDAV methods have further constraints on valid depths:
//   - PROPFIND has no further restrictions, as per section 9.1.
//   - COPY accepts only "0" or "infinity", as per section 9.8.3.
//   - MOVE accepts only "infinity", as per section 9.9.2.
//   - LOCK accepts only "0" or "infinity", as per section 9.10.3.
//
// These constraints are enforced by the handleXxx methods.
func parseDepth(s string) int {
	switch s {
	case "0":
		return 0
	case "1":
		return 1
	case "infinity":
		return infiniteDepth
	}
	return invalidDepth
}

// http://www.webdav.org/specs/rfc4918.html#status.code.extensions.to.http11
const (
	StatusMulti               = 207
	StatusUnprocessableEntity = 422
	StatusLocked              = 423
	StatusFailedDependency    = 424
	StatusInsufficientStorage = 507
)

func StatusText(code int) string {
	switch code {
	case StatusMulti:
		return "Multi-Status"
	case StatusUnprocessableEntity:
		return "Unprocessable Entity"
	case StatusLocked:
		return "Locked"
	case StatusFailedDependency:
		return "Failed Dependency"
	case StatusInsufficientStorage:
		return "Insufficient Storage"
	}
	return http.StatusText(code)
}

var (
	errDestinationEqualsSource = errors.New("webdav: destination equals source")
	errDirectoryNotEmpty       = errors.New("webdav: directory not empty")
	errInvalidDepth            = errors.New("webdav: invalid depth")
	errInvalidDestination      = errors.New("webdav: invalid destination")
	errInvalidIfHeader         = errors.New("webdav: invalid If header")
	errInvalidLockInfo         = errors.New("webdav: invalid lock info")
	errInvalidLockToken        = errors.New("webdav: invalid lock token")
	errInvalidPropfind         = errors.New("webdav: invalid propfind")
	errInvalidProppatch        = errors.New("webdav: invalid proppatch")
	errInvalidResponse         = errors.New("webdav: invalid response")
	errInvalidTimeout          = errors.New("webdav: invalid timeout")
	errNoFileSystem            = errors.New("webdav: no file system")
	errNoLockSystem            = errors.New("webdav: no lock system")
	errNotADirectory           = errors.New("webdav: not a directory")
	errPrefixMismatch          = errors.New("webdav: prefix mismatch")
	errRecursionTooDeep        = errors.New("webdav: recursion too deep")
	errUnsupportedLockInfo     = errors.New("webdav: unsupported lock info")
	errUnsupportedMethod       = errors.New("webdav: unsupported method")
)
