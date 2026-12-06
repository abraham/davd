-- +goose Up
-- audit_events holds audit records produced by `davd admin` (a separate process whose stderr
-- never reaches the server's log stream). The running server re-emits pending rows onto its
-- own slog stream and sets emitted_at (docs/OBSERVABILITY.md §3.6). Timestamps are Unix
-- milliseconds so re-emitted records keep sub-second ordering.
CREATE TABLE audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at INTEGER NOT NULL,
    event       TEXT    NOT NULL,
    level       TEXT    NOT NULL,
    attrs_json  TEXT    NOT NULL,
    emitted_at  INTEGER
);

CREATE INDEX audit_events_pending ON audit_events (id) WHERE emitted_at IS NULL;
CREATE INDEX audit_events_emitted ON audit_events (emitted_at) WHERE emitted_at IS NOT NULL;
