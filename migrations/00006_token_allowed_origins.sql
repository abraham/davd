-- +goose Up
-- Browser origins (CORS) an app password may be used from, as a JSON array of serialized
-- origins such as ["https://app.example.com"]. Empty means native clients only: requests
-- carrying a cross-origin Origin header are rejected (docs/AUTH.md §3.5).
ALTER TABLE app_tokens ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '[]';

-- +goose Down
ALTER TABLE app_tokens DROP COLUMN allowed_origins;
