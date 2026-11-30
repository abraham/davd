package audit_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/abraham/davd/internal/audit"
)

func TestLogAndWarnEmitStructuredAuditFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		emit      func(logger *slog.Logger)
		wantLevel string
		wantEvent string
	}{
		{
			name: "Log emits INFO with audit=true and event",
			emit: func(l *slog.Logger) {
				audit.Log(t.Context(), l, audit.EventPortalLogin, "user_id", "u-1")
			},
			wantLevel: "INFO",
			wantEvent: audit.EventPortalLogin,
		},
		{
			name: "Warn emits WARN with audit=true and event",
			emit: func(l *slog.Logger) {
				audit.Warn(t.Context(), l, audit.EventAuthFailure, "user_id", "u-1")
			},
			wantLevel: "WARN",
			wantEvent: audit.EventAuthFailure,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))

			tt.emit(logger)

			var rec map[string]any
			if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
				t.Fatalf("unmarshal log JSON: %v (raw=%q)", err, buf.String())
			}
			if rec["level"] != tt.wantLevel {
				t.Errorf("level = %v, want %s", rec["level"], tt.wantLevel)
			}
			if rec["audit"] != true {
				t.Errorf("audit = %v, want true", rec["audit"])
			}
			if rec["event"] != tt.wantEvent {
				t.Errorf("event = %v, want %s", rec["event"], tt.wantEvent)
			}
			if rec["user_id"] != "u-1" {
				t.Errorf("user_id = %v, want u-1", rec["user_id"])
			}
		})
	}
}
