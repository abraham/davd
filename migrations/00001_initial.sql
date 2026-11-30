-- +goose Up
CREATE TABLE users (
    id                    TEXT PRIMARY KEY,
    issuer                TEXT NOT NULL,
    subject               TEXT NOT NULL,
    display_name          TEXT NOT NULL DEFAULT '',
    email                 TEXT NOT NULL DEFAULT '',
    quota_bytes           INTEGER,
    used_bytes            INTEGER NOT NULL DEFAULT 0,
    disabled              INTEGER NOT NULL DEFAULT 0,
    groups_snapshot       TEXT NOT NULL DEFAULT '[]',
    identity_validated_at INTEGER,
    refresh_token_enc     BLOB,
    deleted_at            INTEGER,
    created_at            INTEGER NOT NULL,
    last_seen_at          INTEGER NOT NULL,
    UNIQUE (issuer, subject)
);

CREATE TABLE app_tokens (
    key_id       TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    secret_hash  BLOB NOT NULL,
    read_only    INTEGER NOT NULL DEFAULT 0,
    path_prefix  TEXT NOT NULL DEFAULT '',
    expires_at   INTEGER NOT NULL,
    revoked_at   INTEGER,
    last_used_at INTEGER,
    created_at   INTEGER NOT NULL
);

CREATE INDEX idx_app_tokens_user_id ON app_tokens(user_id);

CREATE TABLE shares (
    name       TEXT PRIMARY KEY,
    used_bytes INTEGER NOT NULL DEFAULT 0
);

-- +goose Down
DROP TABLE IF EXISTS shares;
DROP INDEX IF EXISTS idx_app_tokens_user_id;
DROP TABLE IF EXISTS app_tokens;
DROP TABLE IF EXISTS users;
