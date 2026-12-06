package dav

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/abraham/davd/internal/dav/webdav"
	"github.com/abraham/davd/internal/storage"
)

const DefaultPrefix = "/dav"

// RequestMounts holds the per-request mounted roots opened for an authenticated principal.
type RequestMounts struct {
	PrincipalID  string
	Mounts       []Mount
	PathPrefix   string
	QuotaManager *storage.QuotaManager
	Close        func() error
}

// MountResolver resolves the authenticated principal's storage roots for a single request.
type MountResolver func(r *http.Request) (*RequestMounts, error)

// Handler wraps the forked WebDAV engine with davd's security hardening:
// NFC path normalization, Destination validation against public_url and path-only rewrite,
// per-request os.Root lifecycle management, and per-root lock isolation.
type Handler struct {
	publicURL      *url.URL
	prefix         string
	locks          *LockManager
	resolve        MountResolver
	logger         *slog.Logger
	maxCopyEntries int
}

// HandlerOption configures optional Handler settings.
type HandlerOption func(*Handler)

// WithMaxCopyEntries overrides the default 100,000-entry COPY cap (primarily for tests).
func WithMaxCopyEntries(n int) HandlerOption {
	return func(h *Handler) {
		h.maxCopyEntries = n
	}
}

// NewHandler creates a hardened WebDAV HTTP handler mounted at /dav.
func NewHandler(publicURL *url.URL, locks *LockManager, resolve MountResolver, logger *slog.Logger, opts ...HandlerOption) *Handler {
	if locks == nil {
		locks = NewLockManager()
	}
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		publicURL: publicURL,
		prefix:    DefaultPrefix,
		locks:     locks,
		resolve:   resolve,
		logger:    logger,
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// POST is rejected by the WebDAV engine, which can compute the 405 Allow header.
	req := r.Clone(r.Context())

	// Normalize the request path to Unicode NFC first, then reject traversal, NUL
	// bytes, and staging segments in the form that will actually be resolved.
	req.URL.Path = storage.NormalizePath(req.URL.Path)
	if err := validateRawPath(req.URL.Path); err != nil {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	// Validate and normalize Destination header on COPY/MOVE against public_url,
	// then rewrite to a path-only value so upstream's r.Host comparison never fails
	// behind proxies that rewrite Host.
	if req.Method == "COPY" || req.Method == "MOVE" {
		if status, ok := h.validateAndRewriteDestination(req); !ok {
			http.Error(w, http.StatusText(status), status)
			return
		}
	}

	rm, err := h.resolve(req)
	if err != nil {
		h.logger.ErrorContext(req.Context(), "failed to resolve storage mounts", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if rm.Close != nil {
		defer func() {
			if closeErr := rm.Close(); closeErr != nil {
				h.logger.WarnContext(req.Context(), "failed to close storage mounts", "error", closeErr)
			}
		}()
	}

	cfs := NewScopedCompositeFS(rm.Mounts, rm.PathPrefix, rm.QuotaManager)
	lockMounts := make([]LockMount, len(rm.Mounts))
	for i, m := range rm.Mounts {
		lockMounts[i] = LockMount{Prefix: m.Prefix, RootKey: m.RootKey, ReadOnly: m.ReadOnly}
	}
	cls := h.locks.ForRequest(rm.PrincipalID, lockMounts, rm.PathPrefix)

	wh := &webdav.Handler{
		Prefix:           h.prefix,
		FileSystem:       cfs,
		LockSystem:       cls,
		MaxCopyEntries:   h.maxCopyEntries,
		MaxLockDuration:  MaxLockTTL,
		PublicHost:       h.publicURL.Host,
		CanonicalizePath: h.canonicalPath,
	}
	wh.ServeHTTP(w, req)
}

// canonicalPath applies the request-path rules to a tagged If header URL path:
// NFC normalization, traversal/NUL/staging validation, cleaning, and confinement
// to the /dav prefix.
func (h *Handler) canonicalPath(p string) (string, bool) {
	norm := storage.NormalizePath(p)
	if validateRawPath(norm) != nil {
		return "", false
	}
	clean := path.Clean(norm)
	if clean != h.prefix && !strings.HasPrefix(clean, h.prefix+"/") {
		return "", false
	}
	return clean, true
}

func (h *Handler) validateAndRewriteDestination(r *http.Request) (int, bool) {
	rawDst := r.Header.Get("Destination")
	if rawDst == "" {
		return http.StatusBadRequest, false
	}
	u, err := url.Parse(rawDst)
	if err != nil {
		return http.StatusBadRequest, false
	}
	// A literal '?' or '#' always starts a query or fragment ('%3F'/'%23' are
	// path characters). Dropping them would silently change the target, and
	// userinfo is meaningless in a WebDAV Destination.
	if u.User != nil || strings.ContainsAny(rawDst, "?#") {
		return http.StatusBadRequest, false
	}

	// If an origin is specified (standard for WebDAV clients), it MUST match public_url.
	if u.Scheme != "" || u.Host != "" {
		if !strings.EqualFold(u.Scheme, h.publicURL.Scheme) || !sameHTTPSHost(u.Host, h.publicURL.Host) {
			return http.StatusBadGateway, false
		}
	}

	normPath := storage.NormalizePath(u.Path)
	if err := validateRawPath(normPath); err != nil {
		return http.StatusForbidden, false
	}
	cleanPath := path.Clean(normPath)
	if cleanPath != h.prefix && !strings.HasPrefix(cleanPath, h.prefix+"/") {
		return http.StatusForbidden, false
	}

	// Rewrite to path-only escaped URL so webdav.Handler parses the exact normalized path
	// without failing if a reverse proxy modified r.Host.
	r.Header.Set("Destination", (&url.URL{Path: cleanPath}).EscapedPath())
	return 0, true
}

func sameHTTPSHost(a, b string) bool {
	return normalizeHTTPSHost(a) == normalizeHTTPSHost(b)
}

func normalizeHTTPSHost(host string) string {
	h := strings.ToLower(host)
	if hostOnly, port, err := net.SplitHostPort(h); err == nil && port == "443" {
		if strings.Contains(hostOnly, ":") {
			return "[" + hostOnly + "]"
		}
		return hostOnly
	}
	return h
}

func validateRawPath(p string) error {
	if strings.ContainsRune(p, 0) {
		return storage.ErrInvalidPath
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == ".." {
			return storage.ErrPathTraversal
		}
		if storage.IsStagingDirName(seg) {
			return storage.ErrForbiddenPath
		}
	}
	return nil
}
