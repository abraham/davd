package main

import (
	"context"
	"io"
	"log/slog"

	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
)

// newLogger builds a logger on w honoring cfg's log_level and log_format (cfg may be nil
// before the configuration is loaded). Records carry request_id/client_ip from their
// context, and audit=true records are never suppressed by log_level
// (docs/OBSERVABILITY.md §2.1–§2.2).
func newLogger(w io.Writer, cfg *config.Config) *slog.Logger {
	return slog.New(server.NewContextHandler(newBaseHandler(w, cfg)))
}

func newBaseHandler(w io.Writer, cfg *config.Config) slog.Handler {
	level, format := slog.LevelInfo, config.LogFormatAuto
	if cfg != nil {
		level = cfg.LogLevel
		if cfg.LogFormat != "" {
			format = cfg.LogFormat
		}
	}
	// Audit events are INFO or WARN, so the underlying handler must admit INFO even when
	// log_level is stricter; auditBypassHandler drops the non-audit records instead.
	opts := &slog.HandlerOptions{Level: min(level, slog.LevelInfo)}
	var h slog.Handler
	if format == config.LogFormatText || (format == config.LogFormatAuto && isTerminal(w)) {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}
	if level > slog.LevelInfo {
		h = &auditBypassHandler{next: h, min: level}
	}
	return h
}

// auditBypassHandler filters records below min unless they are audit=true events.
type auditBypassHandler struct {
	next slog.Handler
	min  slog.Level
}

func (h *auditBypassHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *auditBypassHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < h.min && !isAuditRecord(r) {
		return nil
	}
	return h.next.Handle(ctx, r)
}

func (h *auditBypassHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &auditBypassHandler{next: h.next.WithAttrs(attrs), min: h.min}
}

func (h *auditBypassHandler) WithGroup(name string) slog.Handler {
	return &auditBypassHandler{next: h.next.WithGroup(name), min: h.min}
}

func isAuditRecord(r slog.Record) bool {
	audit := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "audit" && a.Value.Kind() == slog.KindBool && a.Value.Bool() {
			audit = true
			return false
		}
		return true
	})
	return audit
}
