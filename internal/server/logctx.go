package server

import (
	"context"
	"log/slog"
	"strings"
)

// ContextHandler is an slog.Handler decorator that appends request_id and client_ip from
// the context of every *Context log call made while serving an HTTP request, so operational,
// access, and audit records all join on request_id (docs/OBSERVABILITY.md §2.2). Callers
// must not pass request_id or client_ip themselves.
type ContextHandler struct {
	next slog.Handler
}

// NewContextHandler wraps next in a ContextHandler unless it already is one.
func NewContextHandler(next slog.Handler) slog.Handler {
	if _, ok := next.(*ContextHandler); ok {
		return next
	}
	return &ContextHandler{next: next}
}

// WithRequestContext returns logger with its handler wrapped in a ContextHandler.
func WithRequestContext(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		logger = slog.Default()
	}
	if _, ok := logger.Handler().(*ContextHandler); ok {
		return logger
	}
	return slog.New(&ContextHandler{next: logger.Handler()})
}

// Enabled implements slog.Handler.
func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

// Handle implements slog.Handler.
func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx != nil {
		id := RequestIDFromContext(ctx)
		ci := ClientInfoFromContext(ctx)
		if id != "" || ci.IP.IsValid() {
			r = r.Clone()
			if id != "" {
				r.AddAttrs(slog.String("request_id", id))
			}
			if ci.IP.IsValid() {
				r.AddAttrs(slog.String("client_ip", ci.IP.String()))
			}
		}
	}
	return h.next.Handle(ctx, r)
}

// WithAttrs implements slog.Handler.
func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{next: h.next.WithAttrs(attrs)}
}

// WithGroup implements slog.Handler.
func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{next: h.next.WithGroup(name)}
}

// Route classes used as the handler label on HTTP metrics (docs/OBSERVABILITY.md §4.2).
const (
	RouteDAV    = "dav"
	RouteOAuth  = "oauth"
	RoutePortal = "portal"
	RouteProbe  = "probe"
	RouteOther  = "other"
)

// RouteClass maps a request path onto the bounded handler label.
func RouteClass(path string) string {
	switch {
	case path == "/healthz" || path == "/readyz":
		return RouteProbe
	case path == "/dav" || strings.HasPrefix(path, "/dav/"):
		return RouteDAV
	case strings.HasPrefix(path, "/_/oauth/") || strings.HasPrefix(path, "/.well-known/oauth-"):
		return RouteOAuth
	case path == "/" || path == "/_" || strings.HasPrefix(path, "/_/"):
		return RoutePortal
	default:
		return RouteOther
	}
}
