package store_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/abraham/davd/internal/audit"
	"github.com/abraham/davd/internal/store"
)

func TestAuditOutboxRoundTripAndRelay(t *testing.T) {
	t.Parallel()

	// A missing database is never created by AppendAuditEvent.
	missing := filepath.Join(t.TempDir(), "davd.db")
	if ok, err := store.AppendAuditEvent(t.Context(), missing, audit.StoredEvent{Event: "x"}); ok || err != nil {
		t.Fatalf("append to missing db = (%v, %v), want (false, nil)", ok, err)
	}

	st, dbPath := openTestDB(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.UTC)
	for _, ev := range []audit.StoredEvent{
		{OccurredAt: at, Event: audit.EventAdminUserDisable, Level: slog.LevelInfo, Attrs: map[string]any{"user_id": "u1", "actor_uid": 0}},
		{OccurredAt: at.Add(time.Second), Event: audit.EventAdminCommandFailed, Level: slog.LevelWarn, Attrs: map[string]any{"command": "users enable"}},
	} {
		if ok, err := store.AppendAuditEvent(t.Context(), dbPath, ev); !ok || err != nil {
			t.Fatalf("AppendAuditEvent = (%v, %v)", ok, err)
		}
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	now := at.Add(time.Hour)
	if n, err := audit.Relay(t.Context(), st, logger, func() time.Time { return now }); err != nil || n != 2 {
		t.Fatalf("Relay = (%d, %v), want 2", n, err)
	}
	dec := json.NewDecoder(&buf)
	var first, second map[string]any
	if err := dec.Decode(&first); err != nil {
		t.Fatal(err)
	}
	if err := dec.Decode(&second); err != nil {
		t.Fatal(err)
	}
	if first["event"] != audit.EventAdminUserDisable || first["level"] != "INFO" || first["user_id"] != "u1" ||
		first["source"] != "admin_cli" || first["occurred_at"] != "2026-01-02T03:04:05.006Z" || first["audit"] != true {
		t.Errorf("first re-emitted record = %v", first)
	}
	if second["event"] != audit.EventAdminCommandFailed || second["level"] != "WARN" {
		t.Errorf("second re-emitted record = %v", second)
	}

	// Emitted rows are not re-emitted, and are pruned only once past the cutoff.
	if n, err := audit.Relay(t.Context(), st, logger, func() time.Time { return now }); err != nil || n != 0 {
		t.Fatalf("second Relay = (%d, %v), want 0", n, err)
	}
	if n, err := st.PruneAuditEvents(t.Context(), now); err != nil || n != 0 {
		t.Fatalf("prune at emit time = (%d, %v), want 0", n, err)
	}
	if n, err := st.PruneAuditEvents(t.Context(), now.Add(time.Millisecond)); err != nil || n != 2 {
		t.Fatalf("prune after emit time = (%d, %v), want 2", n, err)
	}
}
