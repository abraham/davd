-- +goose Up
-- Vault-scoped OAuth broker (docs/AUTH.md §2). Access and refresh tokens are rows in
-- app_tokens so they share scoping, verification, caching, listing, and revocation
-- with app passwords.
CREATE TABLE oauth_clients (
    client_id     TEXT PRIMARY KEY,
    client_name   TEXT NOT NULL,
    redirect_uris TEXT NOT NULL, -- JSON array
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);

ALTER TABLE app_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'app_password'; -- 'app_password' | 'oauth_access' | 'oauth_refresh'
ALTER TABLE app_tokens ADD COLUMN grant_id TEXT;      -- groups an access/refresh family; NULL for app passwords
ALTER TABLE app_tokens ADD COLUMN client_id TEXT;     -- oauth_clients.client_id; NULL for app passwords
ALTER TABLE app_tokens ADD COLUMN parent_key_id TEXT; -- refresh token that minted this row (rotation lineage)
ALTER TABLE app_tokens ADD COLUMN used_at INTEGER;    -- refresh tokens: set when rotated

CREATE INDEX idx_app_tokens_grant_id ON app_tokens(grant_id);
CREATE INDEX idx_app_tokens_parent_key_id ON app_tokens(parent_key_id);
CREATE INDEX idx_app_tokens_client_id ON app_tokens(client_id);

CREATE TABLE oauth_codes (
    code_hash      BLOB PRIMARY KEY, -- HMAC-SHA256, same pepper as tokens
    client_id      TEXT NOT NULL,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource       TEXT NOT NULL,
    path_prefix    TEXT NOT NULL,
    read_only      INTEGER NOT NULL,
    scope          TEXT NOT NULL,
    grant_id       TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    redeemed_at    INTEGER
);

CREATE INDEX idx_oauth_codes_client_id ON oauth_codes(client_id);

-- +goose Down
DROP INDEX IF EXISTS idx_oauth_codes_client_id;
DROP TABLE IF EXISTS oauth_codes;
DROP INDEX IF EXISTS idx_app_tokens_client_id;
DROP INDEX IF EXISTS idx_app_tokens_parent_key_id;
DROP INDEX IF EXISTS idx_app_tokens_grant_id;
ALTER TABLE app_tokens DROP COLUMN used_at;
ALTER TABLE app_tokens DROP COLUMN parent_key_id;
ALTER TABLE app_tokens DROP COLUMN client_id;
ALTER TABLE app_tokens DROP COLUMN grant_id;
ALTER TABLE app_tokens DROP COLUMN kind;
DROP TABLE IF EXISTS oauth_clients;
