package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/config"
	"github.com/abraham/davd/internal/server"
	"github.com/abraham/davd/internal/store"
)

// auditPersistTimeout bounds persisting one admin audit event into audit_events.
const auditPersistTimeout = 5 * time.Second

type adminRunKey struct{}

// adminRun carries per-invocation admin CLI state so audit logging can attribute and
// persist events once a subcommand has loaded its configuration.
type adminRun struct {
	stderr io.Writer
	cfg    *config.Config
}

func withAdminRun(ctx context.Context, stderr io.Writer) (context.Context, *adminRun) {
	run := &adminRun{stderr: stderr}
	return context.WithValue(ctx, adminRunKey{}, run), run
}

// loadAdminConfig loads the configuration and remembers it for adminLogger.
func loadAdminConfig(ctx context.Context, path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if run, ok := ctx.Value(adminRunKey{}).(*adminRun); ok {
		run.cfg = cfg
	}
	return cfg, nil
}

// adminLogger returns the admin CLI logger: stderr output honoring log_level/log_format,
// actor attribution on every record, and persistence of audit=true records into
// audit_events so the server re-emits them onto its own stream (docs/OBSERVABILITY.md §3.6).
func adminLogger(ctx context.Context, stderr io.Writer) *slog.Logger {
	var cfg *config.Config
	if run, ok := ctx.Value(adminRunKey{}).(*adminRun); ok {
		stderr = run.stderr
		cfg = run.cfg
	}
	h := newBaseHandler(stderr, cfg)
	if cfg != nil {
		h = &auditPersistHandler{next: h, dbPath: filepath.Join(cfg.DataDir, "davd.db")}
	}
	return slog.New(server.NewContextHandler(h)).With(actorAttrs()...)
}

func actorAttrs() []any {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	host, _ := os.Hostname()
	return []any{"actor_uid", os.Getuid(), "actor_user", name, "hostname", host}
}

// mutatingAdminCommand returns the fixed command path of a mutating admin subcommand
// (used in admin_command_failed), or "" for read-only commands.
func mutatingAdminCommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch args[0] {
	case "users":
		if sub == "disable" || sub == "enable" || sub == "delete" {
			return "users " + sub
		}
	case "tokens":
		if sub == "revoke" || sub == "revoke-grant" {
			return "tokens " + sub
		}
	case "quota":
		if sub == "set" {
			return "quota set"
		}
	case "migrate":
		if sub == "up" {
			return "migrate up"
		}
	case "reconcile", "restore", "rotate-key":
		return args[0]
	}
	return ""
}

// lastLineWriter forwards writes and remembers the last non-empty line, which admin
// commands use for their final error message.
type lastLineWriter struct {
	w    io.Writer
	last string
}

func (l *lastLineWriter) Write(p []byte) (int, error) {
	for line := range bytes.SplitSeq(p, []byte("\n")) {
		if s := strings.TrimSpace(string(line)); s != "" {
			l.last = s
		}
	}
	return l.w.Write(p)
}

// auditPersistHandler inserts every audit=true record into audit_events before passing it on.
type auditPersistHandler struct {
	next   slog.Handler
	dbPath string
	attrs  []slog.Attr
}

func (h *auditPersistHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *auditPersistHandler) Handle(ctx context.Context, r slog.Record) error {
	if isAuditRecord(r) {
		if err := h.persist(ctx, r); err != nil {
			warn := slog.NewRecord(time.Now(), slog.LevelWarn, "failed to persist admin audit event; it will not reach the server log stream", 0)
			warn.AddAttrs(slog.String("error", err.Error()))
			_ = h.next.Handle(ctx, warn)
		}
	}
	return h.next.Handle(ctx, r)
}

func (h *auditPersistHandler) persist(ctx context.Context, r slog.Record) error {
	ev := audit.StoredEvent{OccurredAt: r.Time, Level: r.Level, Attrs: make(map[string]any)}
	add := func(a slog.Attr) bool {
		switch a.Key {
		case "audit":
		case "event":
			ev.Event = a.Value.String()
		default:
			ev.Attrs[a.Key] = jsonValue(a.Value)
		}
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditPersistTimeout)
	defer cancel()
	_, err := store.AppendAuditEvent(ctx, h.dbPath, ev)
	return err
}

func (h *auditPersistHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &auditPersistHandler{next: h.next.WithAttrs(attrs), dbPath: h.dbPath, attrs: append(append([]slog.Attr(nil), h.attrs...), attrs...)}
}

func (h *auditPersistHandler) WithGroup(name string) slog.Handler {
	return &auditPersistHandler{next: h.next.WithGroup(name), dbPath: h.dbPath, attrs: h.attrs}
}

// jsonValue converts an slog value into a JSON-encodable value.
func jsonValue(v slog.Value) any {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	case slog.KindGroup:
		m := make(map[string]any)
		for _, a := range v.Group() {
			m[a.Key] = jsonValue(a.Value)
		}
		return m
	default:
		switch x := v.Any().(type) {
		case error:
			return x.Error()
		case fmt.Stringer:
			return x.String()
		case []string:
			return x
		default:
			return fmt.Sprint(x)
		}
	}
}

// emitAdminCommandFailed reports a mutating admin command that exited with an operational error.
func emitAdminCommandFailed(ctx context.Context, stderr io.Writer, command, lastErr string) {
	if lastErr == "" {
		lastErr = "exit status 1"
	}
	audit.Warn(ctx, adminLogger(ctx, stderr), audit.EventAdminCommandFailed,
		"command", command,
		"error", lastErr,
	)
}
