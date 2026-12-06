package audit

import (
	"context"
	"log/slog"
	"slices"
	"time"
)

const (
	// RelayRetention is how long re-emitted rows are kept in audit_events.
	RelayRetention = 90 * 24 * time.Hour
	// relayBatch bounds the rows re-emitted per drain.
	relayBatch = 256
	// relayPruneInterval is how often emitted rows past RelayRetention are deleted.
	relayPruneInterval = 24 * time.Hour
)

// StoredEvent is an audit event persisted by a process other than the server (davd admin)
// for re-emission onto the server's log stream (docs/OBSERVABILITY.md §3.6).
type StoredEvent struct {
	ID         int64
	OccurredAt time.Time
	Event      string
	Level      slog.Level
	Attrs      map[string]any
}

// Outbox is the persistent queue of StoredEvents awaiting re-emission.
type Outbox interface {
	PendingAuditEvents(ctx context.Context, limit int) ([]StoredEvent, error)
	MarkAuditEventEmitted(ctx context.Context, id int64, at time.Time) error
	PruneAuditEvents(ctx context.Context, emittedBefore time.Time) (int64, error)
}

// Relay re-emits every pending StoredEvent with source="admin_cli" and occurred_at, then
// marks it emitted. Delivery is at-least-once: a row whose mark fails is emitted again.
func Relay(ctx context.Context, ob Outbox, logger *slog.Logger, now func() time.Time) (int, error) {
	emitted := 0
	for {
		events, err := ob.PendingAuditEvents(ctx, relayBatch)
		if err != nil {
			return emitted, err
		}
		for _, ev := range events {
			keys := make([]string, 0, len(ev.Attrs))
			for k := range ev.Attrs {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			attrs := make([]any, 0, 4+2*len(keys))
			attrs = append(attrs, "source", "admin_cli", "occurred_at", ev.OccurredAt.UTC().Format(time.RFC3339Nano))
			for _, k := range keys {
				attrs = append(attrs, k, ev.Attrs[k])
			}
			Emit(ctx, logger, ev.Level, ev.Event, attrs...)
			if err := ob.MarkAuditEventEmitted(ctx, ev.ID, now()); err != nil {
				return emitted, err
			}
			emitted++
		}
		if len(events) < relayBatch {
			return emitted, nil
		}
	}
}

// RunRelay drains ob at startup and every interval until ctx is cancelled, and prunes
// emitted rows older than RelayRetention daily.
func RunRelay(ctx context.Context, ob Outbox, logger *slog.Logger, interval time.Duration) {
	if logger == nil {
		logger = slog.Default()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var (
		lastPrune time.Time
		failing   bool
	)
	for {
		_, err := Relay(ctx, ob, logger, time.Now)
		switch {
		case err != nil && ctx.Err() == nil && !failing:
			logger.WarnContext(ctx, "audit relay failed; admin audit events will be retried", "error", err)
			failing = true
		case err == nil && failing:
			logger.InfoContext(ctx, "audit relay recovered")
			failing = false
		}
		if now := time.Now(); now.Sub(lastPrune) >= relayPruneInterval {
			if _, err := ob.PruneAuditEvents(ctx, now.Add(-RelayRetention)); err != nil && ctx.Err() == nil {
				logger.WarnContext(ctx, "audit relay prune failed", "error", err)
			} else {
				lastPrune = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
