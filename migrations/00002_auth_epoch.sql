-- +goose Up
-- auth_epoch is bumped by triggers whenever a credential or account loses (or regains)
-- access, so a running davd can invalidate its in-memory auth caches after writes made
-- by another process (e.g. `davd admin tokens revoke`).
CREATE TABLE auth_epoch (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL
);

INSERT INTO auth_epoch (id, epoch) VALUES (1, 0);

-- +goose StatementBegin
CREATE TRIGGER auth_epoch_users_status AFTER UPDATE OF disabled, deleted_at ON users
WHEN OLD.disabled IS NOT NEW.disabled OR OLD.deleted_at IS NOT NEW.deleted_at
BEGIN
    UPDATE auth_epoch SET epoch = epoch + 1 WHERE id = 1;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER auth_epoch_users_delete AFTER DELETE ON users
BEGIN
    UPDATE auth_epoch SET epoch = epoch + 1 WHERE id = 1;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER auth_epoch_app_tokens_revoke AFTER UPDATE OF revoked_at ON app_tokens
WHEN OLD.revoked_at IS NOT NEW.revoked_at
BEGIN
    UPDATE auth_epoch SET epoch = epoch + 1 WHERE id = 1;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER auth_epoch_app_tokens_delete AFTER DELETE ON app_tokens
BEGIN
    UPDATE auth_epoch SET epoch = epoch + 1 WHERE id = 1;
END;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER IF EXISTS auth_epoch_app_tokens_delete;
DROP TRIGGER IF EXISTS auth_epoch_app_tokens_revoke;
DROP TRIGGER IF EXISTS auth_epoch_users_delete;
DROP TRIGGER IF EXISTS auth_epoch_users_status;
DROP TABLE IF EXISTS auth_epoch;
