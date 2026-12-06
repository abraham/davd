-- +goose Up
-- quota_epoch is bumped whenever a per-user quota override changes, so a running davd can
-- reload in-memory quota limits after `davd admin quota set` without querying SQLite per request.
CREATE TABLE quota_epoch (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL
);

INSERT INTO quota_epoch (id, epoch) VALUES (1, 0);

-- +goose StatementBegin
CREATE TRIGGER quota_epoch_users_quota AFTER UPDATE OF quota_bytes ON users
WHEN OLD.quota_bytes IS NOT NEW.quota_bytes
BEGIN
    UPDATE quota_epoch SET epoch = epoch + 1 WHERE id = 1;
END;
-- +goose StatementEnd
