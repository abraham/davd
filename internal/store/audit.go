package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/abraham/davd/internal/audit"
)

var _ audit.Outbox = (*SQLiteStore)(nil)

// PendingAuditEvents returns up to limit audit_events rows not yet re-emitted, oldest first.
func (s *SQLiteStore) PendingAuditEvents(ctx context.Context, limit int) ([]audit.StoredEvent, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, occurred_at, event, level, attrs_json
		FROM audit_events
		WHERE emitted_at IS NULL
		ORDER BY id
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending audit events: %w", err)
	}
	defer rows.Close()

	var out []audit.StoredEvent
	for rows.Next() {
		var (
			ev         audit.StoredEvent
			occurredMs int64
			level      string
			attrsJSON  string
		)
		if err := rows.Scan(&ev.ID, &occurredMs, &ev.Event, &level, &attrsJSON); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		ev.OccurredAt = time.UnixMilli(occurredMs).UTC()
		if err := ev.Level.UnmarshalText([]byte(level)); err != nil {
			ev.Level = slog.LevelInfo
		}
		if err := json.Unmarshal([]byte(attrsJSON), &ev.Attrs); err != nil {
			// A corrupt row must not block the queue; re-emit it without attributes.
			ev.Attrs = map[string]any{"attrs_decode_error": err.Error()}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return out, nil
}

// MarkAuditEventEmitted records that the server re-emitted audit event id.
func (s *SQLiteStore) MarkAuditEventEmitted(ctx context.Context, id int64, at time.Time) error {
	if _, err := s.writer.ExecContext(ctx, `UPDATE audit_events SET emitted_at = ? WHERE id = ?`, at.UnixMilli(), id); err != nil {
		return fmt.Errorf("mark audit event %d emitted: %w", id, err)
	}
	return nil
}

// PruneAuditEvents deletes re-emitted audit events emitted before cutoff.
func (s *SQLiteStore) PruneAuditEvents(ctx context.Context, emittedBefore time.Time) (int64, error) {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM audit_events WHERE emitted_at IS NOT NULL AND emitted_at < ?`, emittedBefore.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("prune audit events: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// AppendAuditEvent persists ev into the audit_events table of the existing database at
// dbPath for re-emission by the server. It reports false (with no error) when the database
// does not exist or predates the audit_events migration; it never creates a database.
func AppendAuditEvent(ctx context.Context, dbPath string, ev audit.StoredEvent) (bool, error) {
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return false, fmt.Errorf("resolve sqlite path: %w", err)
	}
	if _, err := os.Stat(absPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("stat sqlite db: %w", err)
	}
	attrs := ev.Attrs
	if attrs == nil {
		attrs = map[string]any{}
	}
	attrsJSON, err := json.Marshal(attrs)
	if err != nil {
		return false, fmt.Errorf("encode audit attributes: %w", err)
	}

	db, err := sql.Open("sqlite", sqliteDSN(absPath, false))
	if err != nil {
		return false, fmt.Errorf("open sqlite %q: %w", absPath, err)
	}
	defer func() { _ = db.Close() }()

	var present int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'`).Scan(&present); err != nil {
		return false, fmt.Errorf("probe audit_events table: %w", err)
	}
	if present == 0 {
		return false, nil
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO audit_events (occurred_at, event, level, attrs_json)
		VALUES (?, ?, ?, ?)
	`, ev.OccurredAt.UnixMilli(), ev.Event, ev.Level.String(), string(attrsJSON)); err != nil {
		return false, fmt.Errorf("insert audit event: %w", err)
	}
	return true, nil
}
