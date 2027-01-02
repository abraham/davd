# `davd` Observability, Audit Logging & Operations Specification

This document specifies `davd`'s structured logging and redaction contract, complete audit event catalog, Prometheus metrics surface, alerting signals, and administrative CLI behavior. It defines the production contract for `davd`; §8 records implementation status.

---

## 1. Overview & Observability Invariants

`davd` follows a minimal, single-node observability model built on two signals—**one structured `log/slog` stream** (carrying operational logs, HTTP access logs, and `audit=true` security/admin events) and an **optional isolated Prometheus `/metrics` listener** (`metrics_listen`)—paired with local-only health probes and an audited `davd admin` CLI whose events are persisted and re-emitted by the server. Distributed tracing (OpenTelemetry) and HTTP `pprof` listeners are intentionally out of scope for v1 to keep dependencies and exposed surfaces minimal.

| Capability | Mechanism | Status |
| --- | --- | --- |
| **`log/slog` stream** | JSON on non-TTY, text on TTY by default; optional `log_level` / `log_format` overrides | Implemented |
| **Request-correlated logging** | `server.ContextHandler` appends `request_id` / `client_ip` from `ctx` to every `*Context` log record | Implemented |
| **HTTP access logs + `X-Request-Id`** | `server.RequestID` + `server.AccessLog` with byte counts, latency, status-based level, and abort reason | Implemented |
| **Secret & PII redaction** | Never logs headers, query strings, token plaintexts, `OIDCConfig.ClientSecret`, or raw IdP `sub`/email | Implemented |
| **Unified `audit=true` event stream** | 42 typed security, lifecycle, and admin events on the same `slog` stream | Implemented |
| **Durable admin audit trail** | `davd admin` writes events to the SQLite `audit_events` table; the server re-emits them onto its stream | Implemented |
| **Isolated Prometheus `/metrics`** | Dedicated `metrics_listen` HTTP/1.1 server & custom `prometheus.Registry` | Implemented |
| **Bounded-cardinality metrics** | Fixed `handler`, `method`, `status`, `outcome`, `event`, `reason` enums; top-10 quota accounts (`rank`, `kind`); no PII labels | Implemented |
| **Audited `davd admin` CLI** | Local SQLite/storage operations (`stdout` = result, `stderr` = audit/errors), with operator `actor_*` attribution | Implemented |

### Core Invariants

1. **One log pipeline**: Access logs, operational logs, and security/admin audit events are emitted through `log/slog` on the server's stream (audit events tagged `audit=true`), so operators configure a single log shipper and filter on `audit=true` for SIEM ingestion. Audit events produced by `davd admin` (which runs in a separate process, e.g. `docker exec`) are persisted to `audit_events` and re-emitted by the server (§3.6) so they reach the same pipeline.
2. **Fail-safe secret redaction**: Credentials, cookies, query strings, master keys, and encrypted refresh tokens MUST NEVER appear in any log message, attribute, panic trace, or metric label.
3. **No raw IdP identifiers in logs**: Raw OIDC `sub`, `email`, and display names MUST NOT be logged. Events that occur before (or without) a `users` row log the canonical `user_id` computed from `issuer` + `sub`.
4. **Strict metric cardinality bounds**: Prometheus labels MUST come exclusively from small, fixed enumerations. Unbounded or sensitive identifiers (`user_id`, `path`, `key_id`, `grant_id`, `client_id`, `client_ip`, vault/share names) are strictly forbidden as metric labels.
5. **Metrics never share the public listener**: `/metrics` is disabled unless `metrics_listen` is configured, and is served solely on that dedicated listener (never exposed through the reverse proxy).
6. **Every security and administrative state change is audited**: Login outcomes, user provisioning, token/grant lifecycle and token-endpoint failures, vault creation/deletion, identity revalidation decisions, user purges, and all mutating `davd admin` commands (including failed attempts) MUST emit a named `audit=true` event.
7. **Every alertable audit event is also a metric**: Each emitted audit event increments `davd_audit_events_total{event}` so security alerts work from Prometheus alone, without log-based alerting.

---

## 2. Structured Logging & Secret Redaction (`log/slog`)

### 2.1 Format, Level & Output Streams

| Process | Default format | `stdout` | `stderr` |
| --- | --- | --- | --- |
| **`davd` server** | JSON if `stdout` is not a char device (Docker/systemd); `slog.TextHandler` if TTY | Operational logs, HTTP access logs, and `audit=true` events (including re-emitted `davd admin` events) | Flag/startup usage errors |
| **`davd admin ...`** | JSON if `stderr` is not a char device; `slog.TextHandler` if TTY | Command output (tables, status lines) so shell pipelines stay clean | Operational errors and `audit=true` events |

Two optional config keys override the defaults for both processes (see [DEPLOYMENT.md](./DEPLOYMENT.md) §2.1):

| Key | Values | Default | Notes |
| --- | --- | --- | --- |
| `log_level` | `debug`, `info`, `warn`, `error` | `info` | Minimum level emitted. Never suppresses `audit=true` events: audit records bypass the level filter. |
| `log_format` | `auto`, `json`, `text` | `auto` | `auto` applies the TTY detection above; `json` is useful under `docker run -t`, where `stdout` is a TTY but logs are still shipped. |

### 2.2 Request Correlation (`server.ContextHandler`)

The process logger is wrapped in `server.ContextHandler`, an `slog.Handler` decorator that, on every `*Context` call whose `ctx` carries an HTTP request, appends:

- `request_id`: the 32-char lowercase hex ID from `server.RequestID`.
- `client_ip`: the trusted-proxy resolved client IP (omitted when not valid, e.g. direct Unix-socket probes).

Callers MUST NOT pass `request_id` or `client_ip` explicitly (doing so duplicates JSON keys). Background work (revalidation, reconciliation, purge) runs on non-request contexts and therefore carries neither field. Log calls on HTTP paths MUST use the `*Context` variants (`InfoContext`, `WarnContext`, …) so correlation is never lost.

### 2.3 HTTP Access Log Schema

Every incoming HTTP request receives a 128-bit cryptographically random hex ID (`X-Request-Id` response header and request context). `server.AccessLog` emits one record (`msg="http request"`) on completion with these fixed fields:

| Field | Type | Description |
| --- | --- | --- |
| `request_id` | string | 32-char lowercase hex correlation ID (matches `X-Request-Id`; added by `ContextHandler`) |
| `client_ip` | string | Trusted-proxy resolved client IP (added by `ContextHandler`; absent for direct Unix-socket probes without `X-Forwarded-For`) |
| `user_id` | string | Canonical `hex(SHA-256(issuer + "\x00" + sub))` for authenticated `/dav/*` **and** `/_/*` session requests; empty when unauthenticated |
| `auth_method` | string | `app_password`, `oauth_bearer`, `session`, or empty when unauthenticated |
| `dav_method` | string | HTTP/WebDAV method (`GET`, `PUT`, `PROPFIND`, `COPY`, …) |
| `path` | string | `r.URL.Path` **only** (never `r.URL.RawQuery`) |
| `status` | int | Final HTTP status code |
| `bytes_in` | int64 | Request body bytes read |
| `bytes_out` | int64 | Response body bytes written (including `sendfile` bytes via `ReadFrom`) |
| `duration_ms` | int64 | Total handler wall-clock duration in milliseconds |
| `abort_reason` | string | Present only when the transfer did not complete: `client_disconnect` (request context canceled or write failed) or `inactivity_timeout` (body read/write inactivity deadline hit) |

**Log level by outcome**:

| Condition | Level |
| --- | --- |
| `200 OK` on `/healthz` or `/readyz` | *(not logged)* — 30-second container healthchecks must not flood log pipelines |
| Non-`200` on `/healthz` or `/readyz` | `WARN` |
| Status `< 500` (including aborted transfers) | `INFO` |
| `507 Insufficient Storage` | `WARN` (capacity signal, not a server fault) |
| Any other `5xx` | `ERROR` |

**Panic recovery (`server.Recoverer`)**: Catches non-`http.ErrAbortHandler` panics, logs an `ERROR` entry (`msg="panic recovered"`, `dav_method`, `path`, `panic`, `stack` from `runtime/debug.Stack()`, plus `request_id`/`client_ip` from `ContextHandler`), and returns a generic `500 Internal Server Error` without leaking internals to the client. Go stack traces contain code locations and raw argument words only, never formatted request values.

### 2.4 Secret & PII Redaction Contract

The following values MUST NEVER be logged or exposed in error responses:

- `Authorization`, `Cookie`, and `Set-Cookie` HTTP headers.
- URL query strings (`r.URL.RawQuery`), which carry OAuth/OIDC `code`, `state`, and `code_challenge` parameters.
- Plaintext App Passwords (`davd_...`), OAuth access/refresh tokens (`davd_oa_...`, `davd_or_...`), authorization codes, PKCE `code_verifier` values, and IdP access/refresh/ID tokens.
- `<data_dir>/davd.key` bytes and HKDF-derived subkeys.
- `oidc.client_secret` (enforced programmatically via `config.OIDCConfig.LogValue()` returning `"[REDACTED]"`).
- Raw OIDC `sub`, `email`, and display names (log the canonical `user_id` instead, computable from `issuer` + `sub` before a `users` row exists).

Safe identifiers that **may** be logged for correlation and incident response: `user_id` (canonical hash), `key_id` (12-char non-secret token index), `grant_id`, `client_id`, `request_id`, `client_ip`, master-key fingerprints (§3.5), and the local operator attribution fields `actor_uid`, `actor_user`, and `hostname` (§3.5).

---

## 3. Structured Audit Event Catalog (`audit=true`)

Every audit entry is emitted with `msg="audit event"`, `audit=true`, and `event=<name>` via `internal/audit`:
- **`INFO`** (`audit.Log`): Expected security/lifecycle/admin state transitions.
- **`WARN`** (`audit.Warn`): Failures, anomalies, replay/reuse detections, or degraded IdP/revalidation states.
- **HTTP request correlation**: Audit events emitted on HTTP paths pass `r.Context()`, so `ContextHandler` (§2.2) appends `request_id` and `client_ip` and every audit record joins directly to its access log line. The "Key Attributes" columns below list only event-specific attributes.
- **Metric**: Every `audit.Log` / `audit.Warn` call increments `davd_audit_events_total{event}` (§4.2). The `event` label is restricted to the constants declared in `internal/audit` (`audit.Events`); anything else is recorded as `other`.

### 3.1 `/dav/*` Authentication & Background Revalidation

| Event | Level | Key Attributes | Trigger |
| --- | --- | --- | --- |
| `auth_failure` | `WARN` | `auth_method`, `key_id` | Invalid/malformed/expired/revoked credential on `/dav/*` (excludes credential-less `401` probes) |
| `auth_stale_identity` | `WARN` | `auth_method`, `key_id` | Credential rejected because user's `identity_validated_at` exceeds `24 h` |
| `auth_origin_denied` | `WARN` | `auth_method`, `key_id`, `origin` | Valid credential used from a browser origin (cross-origin `Origin` header) not in its allowed web origins; answered `403` ([AUTH.md](./AUTH.md) §3.5) |
| `revalidation_success` | `INFO` | `user_id` | Hourly background IdP refresh + group snapshot update succeeded |
| `revalidation_invalid_grant` | `INFO` | `user_id` | IdP returned `invalid_grant`; user disabled and all tokens invalidated |
| `revalidation_group_removed` | `INFO` | `user_id`, `idp_error` (only when the IdP refused the refresh) | User no longer belongs to `required_group`, or the IdP answered the refresh with `access_denied` (Pocket ID: removed from the client's allowed groups); user disabled immediately |
| `revalidation_error` | `WARN` | `user_id`, `stage` / `error` | Transient IdP refresh failure, refresh-token decryption failure, or failure to store a rotated refresh token (`stage=store_refresh_token`) |
| `revalidation_userinfo_error` | `WARN` | `user_id`, `error` | `userinfo` fetch failed during revalidation (falls back to existing groups until 24 h staleness) |

### 3.2 Browser Portal & OIDC Login (`/_/*`)

| Event | Level | Key Attributes | Trigger |
| --- | --- | --- | --- |
| `portal_login` | `INFO` | `user_id` | Successful interactive OIDC Authorization Code + PKCE login |
| `user_provisioned` | `INFO` | `user_id` | First successful login created the `users` row (just-in-time provisioning); emitted before `portal_login` |
| `login_provider_error` | `WARN` | `oidc_error` | IdP redirected back to `/_/callback` with `error=...` |
| `login_exchange_failed` | `WARN` | `error` | OIDC authorization-code token exchange failed |
| `login_id_token_invalid` | `WARN` | `error` | ID token signature, algorithm, `iss`, `aud`, or `exp` check failed |
| `login_nonce_mismatch` | `WARN` | *(request context only)* | ID token `nonce` did not match `__Host-davd-login` cookie |
| `login_userinfo_failed` | `WARN` | `user_id`, `error` | `userinfo` call failed when groups were absent from ID token |
| `login_group_denied` | `INFO` | `user_id` | Authenticated IdP user lacked `required_group` |
| `login_stepup_not_fresh` | `WARN` | `user_id`, `auth_time_present` | Step-up login (`max_age=600`) returned missing or stale `auth_time` |
| `login_no_refresh_token` | `WARN` | `user_id` | IdP issued no refresh token (e.g. `offline_access` not enabled for the client), so background revalidation cannot run and the user's credentials go stale 24 h after this login |

`user_id` in `login_userinfo_failed`, `login_group_denied`, and `login_stepup_not_fresh` is the canonical hash computed from the validated ID token's `iss` + `sub`; the user may not have a `users` row.

### 3.3 Vault-Scoped OAuth 2.0 Broker (`/_/oauth/*`)

| Event | Level | Key Attributes | Trigger |
| --- | --- | --- | --- |
| `oauth_client_registered` | `INFO` | `client_id`, `client_name`, `redirect_uris` | Public client registered via `POST /_/oauth/register` |
| `oauth_grant_approved` | `INFO` | `user_id`, `client_id`, `grant_id`, `path_prefix`, `read_only` | User approved vault consent form |
| `oauth_grant_denied` | `INFO` | `user_id`, `client_id` | User denied vault consent form |
| `oauth_token_issued` | `INFO` | `user_id`, `client_id`, `grant_id`, `grant_type` | Access (+ optional refresh) token issued via `authorization_code` or `refresh_token` |
| `oauth_token_failed` | `WARN` | `client_id`, `grant_type`, `error`, `reason` | Token endpoint rejected a request. `error` is the RFC 6749 code (`invalid_request`, `invalid_client`, `invalid_grant`, `invalid_scope`, `invalid_target`, `unsupported_grant_type`); `reason` ∈ `{malformed, unknown_client, unsupported_grant_type, code_unknown, code_expired, client_mismatch, redirect_mismatch, pkce_mismatch, target_mismatch, scope_invalid, account_inactive, vault_missing, refresh_unknown, refresh_revoked, refresh_expired, grant_expired}`; `grant_type` ∈ `{authorization_code, refresh_token, other}` or empty. `client_id` is empty for `unknown_client` (an unregistered value is attacker-controlled). Replays and reuse use the dedicated events below instead |
| `oauth_grant_revoked` | `INFO` | `user_id`, `grant_id`, `via`, `client_id` (optional), `tokens_revoked` (`admin_cli` only) | Grant revoked via `revocation_endpoint`, `portal`, or `admin_cli` |
| `oauth_code_replay` | `WARN` | `client_id`, `grant_id`, `tokens_revoked` | Already-redeemed authorization code presented again; whole grant revoked |
| `oauth_refresh_reuse` | `WARN` | `user_id`, `client_id`, `grant_id`, `tokens_revoked` | Rotated refresh token replayed outside retry grace window; whole grant revoked |

### 3.4 Vaults & App Passwords

| Event | Level | Key Attributes | Trigger |
| --- | --- | --- | --- |
| `vault_created` | `INFO` | `user_id`, `vault` | Vault directory created via `POST /_/vaults` |
| `vault_deleted` | `INFO` | `user_id`, `vault`, `tokens_revoked` | Vault deleted via `POST /_/vaults/{name}/delete` after double-sweep credential revocation |
| `token_minted` | `INFO` | `user_id`, `key_id`, `name`, `path_prefix`, `read_only`, `allowed_origins`, `expires_at` | New App Password minted in portal |
| `token_revoked` | `INFO` | `user_id`, `key_id` | App Password revoked by user in portal |

### 3.5 Storage Maintenance, Upgrades & Admin CLI

Every `admin_*` event (and `admin_command_failed`) additionally carries operator attribution: `actor_uid` (`os.Getuid()`), `actor_user` (`os/user` lookup; empty if unresolvable), and `hostname`.

| Event | Level | Key Attributes | Trigger |
| --- | --- | --- | --- |
| `reconcile_completed` | `INFO` | `users_scanned`, `shares_scanned`, `total_bytes`, `non_nfc_count` | Startup, daily, or CLI quota/NFC reconciliation finished |
| `user_purged` | `INFO` | `user_id`, `deleted_at` | Soft-deleted user past 30-day retention permanently purged |
| `admin_user_disable` | `INFO` | `user_id` | `davd admin users disable` |
| `admin_user_enable` | `INFO` | `user_id` | `davd admin users enable` |
| `admin_user_delete` | `INFO` | `user_id`, `purge_after` | `davd admin users delete` |
| `admin_quota_set` | `INFO` | `user_id`, `quota` | `davd admin quota set` |
| `admin_token_revoke` | `INFO` | `key_id` | `davd admin tokens revoke` |
| `admin_reconcile` | `INFO` | `users_scanned`, `shares_scanned`, `total_bytes`, `non_nfc_count` | `davd admin reconcile` |
| `admin_backup` | `INFO` | `dest`, `key_backed_up`, `previous_key_backed_up`, `format_backed_up` | `davd admin backup` |
| `admin_restore` | `INFO` | `source`, `restored_schema_version`, `key_restored`, `key_changed`, `previous_key_restored` | `davd admin restore` |
| `admin_migrate_up` | `INFO` | `from_version`, `to_version`, `applied_count`, `from_storage_format`, `to_storage_format`, `duration_ms` | `davd admin migrate up` |
| `auto_migrate_up` | `INFO` | *(same as `admin_migrate_up`, without `actor_*`)* | Startup migration applied under `auto_migrate: true` |
| `admin_rotate_key` | `INFO` | `data_dir`, `mode`, `old_key_fingerprint`, `new_key_fingerprint`; `stale_credentials`, `stale_refresh_tokens` when `mode=drop_previous` | `davd admin rotate-key`. `mode` is `invalidate_all` (default), `keep_previous`, or `drop_previous`; for `drop_previous`, `old_key_fingerprint` is the dropped previous key, `new_key_fingerprint` the unchanged active key, and the counts are the credentials and refresh tokens that `--force` invalidated. Fingerprint = first 16 hex chars of `SHA-256("davd-key-fingerprint\x00" ‖ key)`; non-secret, lets responders confirm which key a backup or host holds |
| `admin_command_failed` | `WARN` | `command`, `error` | A mutating `davd admin` command (`users disable`/`enable`/`delete`, `tokens revoke`/`revoke-grant`, `quota set`, `reconcile`, `restore`, `migrate up`, `rotate-key`) exited with an operational error (exit code `1`; usage errors exit `2` and are not audited). `command` is the fixed subcommand path (e.g. `users disable`), never raw argv; `error` is the command's final `stderr` error line |

### 3.6 Durable Admin Audit Trail (`audit_events`)

`davd admin` runs in its own process, so its `stderr` audit records do not reach the server's log stream (e.g. `docker exec` output is not part of the container log). To keep invariant 1:

- **Schema**: SQLite table `audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at INTEGER NOT NULL, event TEXT NOT NULL, level TEXT NOT NULL, attrs_json TEXT NOT NULL, emitted_at INTEGER)` (migration `00005`; timestamps are Unix milliseconds).
- **Writers**: Only `davd admin` writes rows (server-originated events are already on the server stream). The admin logger wraps its handler so every `audit=true` record it emits—including `reconcile_completed` and `oauth_grant_revoked` (`via=admin_cli`) produced inside admin commands—is written to `stderr` **and** inserted into `audit_events` with its attributes (including `actor_*`). The insert happens immediately after the mutation commits, on a separate connection; if it fails, the command still reports its result and writes a `WARN` to `stderr`. `restore` writes its row into the restored database after the swap; `migrate up` writes after migrations apply. If the database does not exist or predates the `audit_events` migration (e.g. `backup` against an unmigrated database), the event is emitted on `stderr` only; the CLI never creates a database to hold an audit row.
- **Re-emission**: The server drains rows `WHERE emitted_at IS NULL ORDER BY id` at startup and every `auth_epoch` poll interval (`1 s`), emits each as a normal audit record with the stored `level`, `event`, and attributes plus `source="admin_cli"` and `occurred_at`, increments `davd_audit_events_total`, then sets `emitted_at`. Delivery is at-least-once: a row whose `emitted_at` update fails is emitted again on the next drain. Events from offline commands (`reconcile`, `restore`, `migrate up`, `rotate-key`) are therefore emitted when the server next starts.
- **Retention**: Rows with `emitted_at` older than 90 days are deleted daily by the same relay worker.
- **Attributes** stored in `attrs_json` obey §2.4 exactly as log attributes do.

---

## 4. Prometheus Metrics Contract (`metrics_listen`)

### 4.1 Isolation & Scrape Server

- Disabled completely when `metrics_listen` is unset.
- Uses an isolated `prometheus.NewRegistry()` (never the global `DefaultRegisterer`) registering Go runtime (`collectors.NewGoCollector()`), process (`collectors.NewProcessCollector`), and `davd_*` instruments.
- Served exclusively at `GET /metrics` on `metrics_listen` with `ReadHeaderTimeout: 10s`, `WriteTimeout: 15s`, `IdleTimeout: 60s`, and `MaxHeaderBytes: 16 KiB` (see [DEPLOYMENT.md](./DEPLOYMENT.md) §4.1).

### 4.2 Complete Metric Catalog

**Shared label enumerations**:

| Label | Values |
| --- | --- |
| `handler` | `dav` (`/dav`, `/dav/*`), `oauth` (`/_/oauth/*`, `/.well-known/oauth-*`), `portal` (other `/_/*` and `/`), `probe` (`/healthz`, `/readyz`), `other` (everything else, e.g. unmatched `404`s) |
| `method` (HTTP) | `GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `POST`, `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, `OTHER` |
| `status` | 3-digit HTTP status code |
| `status_class` | `1xx`, `2xx`, `3xx`, `4xx`, `5xx` |

#### Build & Runtime

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `davd_build_info` | Gauge | `version`, `schema_version`, `storage_format` | Constant `1` exposing running release, SQLite target schema, and storage format |
| `go_*`, `process_*` | Standard | Standard | Go runtime (GC, goroutines, heap) and OS process (RSS, FDs, CPU) collectors |

#### HTTP & WebDAV Traffic

| Metric | Type | Labels (Bounded) | Description |
| --- | --- | --- | --- |
| `davd_http_requests_total` | Counter | `handler`, `method`, `status` | Total HTTP/WebDAV requests |
| `davd_http_request_duration_seconds` | Histogram | `handler`, `method`, `status_class` | Request latency. `status_class` (not `status`) keeps series count bounded (5 handlers × 14 methods × 5 classes × 16 buckets worst case, far fewer in practice). Buckets span fast auth/`PROPFIND` hot paths through multi-minute transfers: `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300]` |
| `davd_http_requests_in_flight` | Gauge | `handler` | Currently active requests (tracks transfer load and shutdown drain) |
| `davd_bytes_uploaded_total` | Counter | *(none)* | Total bytes received via `PUT` request bodies on `handler="dav"` |
| `davd_bytes_downloaded_total` | Counter | *(none)* | Total bytes written via `GET` responses on `handler="dav"` (portal assets and probes excluded) |

#### Authentication, OIDC, Rate Limiting & Audit

| Metric | Type | Labels (Bounded) | Description |
| --- | --- | --- | --- |
| `davd_auth_total` | Counter | `method`, `outcome` | Auth attempts. `method` ∈ `{app_password, oauth_bearer, oauth_token, session}`; `outcome` ∈ `{success, failure, stale, forbidden, rate_limited}`; any other value is recorded as `other` |
| `davd_rate_limited_total` | Counter | `limiter` | Requests rejected with `429` by limiter (`ip`, `principal`, `auth_failure_ip`, `auth_failure_key`, `oauth_register`, `concurrency`; all pre-initialized to `0`). Each limiter tags the request and `AccessLog` records the metric |
| `davd_audit_events_total` | Counter | `event` | Audit events emitted, by `event` name (§3; 42 values plus `other`, all pre-initialized to `0` so `increase()` alerts fire on the first occurrence). Includes `davd admin` events re-emitted from `audit_events` (§3.6) |
| `davd_jwks_ready` | Gauge | *(none)* | `1` once initial OIDC discovery & JWKS warm-up has succeeded; `0` beforehand |
| `davd_jwks_fetch_errors_total` | Counter | *(none)* | Total failed upstream OIDC/JWKS fetches |
| `davd_jwks_rate_limited_refetches_total` | Counter | *(none)* | Total unknown-`kid` JWKS refetch attempts suppressed by the 1-minute cooldown |
| `davd_revalidation_total` | Counter | `outcome` | Background revalidation outcomes for users with active App Passwords or OAuth grants (`success`, `invalid_grant`, `group_removed`, `error`) |
| `davd_revalidation_lagging_users` | Gauge | *(none)* | Active-credential users whose last confirmed revalidation is `> 2 h` old (early warning before 24 h fail-closed cutoff) |
| `davd_revalidation_stale_users` | Gauge | *(none)* | Active-credential users whose last confirmed revalidation is `> 24 h` old (credentials currently rejected with `401`) |
| `davd_auth_epoch_poll_errors_total` | Counter | *(none)* | Failed 1-second `auth_epoch` SQLite polls |

#### Storage, Locks & Quotas

| Metric | Type | Labels (Bounded) | Description |
| --- | --- | --- | --- |
| `davd_active_locks` | Gauge | *(none)* | Current active non-expired WebDAV locks across all roots |
| `davd_storage_rejections_total` | Counter | `reason` | WebDAV storage operations rejected with `507`, by `reason`: `quota` (user/share quota), `disk_floor` (1% free-space/inode floor, `ENOSPC`, `EDQUOT`), `xattr_limit` (3 KiB dead-property cap). Separates expected user quota exhaustion from operator-actionable disk pressure |
| `davd_data_dir_free_ratio` | Gauge | *(none)* | Free fraction (`0`–`1`) of the filesystem backing `data_dir`, from `statfs` at scrape time (`f_bavail / f_blocks`); the write floor is `0.01` |
| `davd_quota_used_bytes_total` | Gauge | *(none)* | Aggregate committed bytes across all tracked user and share accounts |
| `davd_quota_reserved_bytes_total` | Gauge | *(none)* | Aggregate in-flight reserved bytes across all accounts |
| `davd_quota_accounts_total` | Gauge | *(none)* | Total tracked user and share quota accounts |
| `davd_quota_top_account_used_bytes` | Gauge | `rank`, `kind` | Committed bytes for top `10` highest-usage accounts (`rank` ∈ `1..10`, `kind` ∈ `{user, share}`) |
| `davd_reconcile_last_success_timestamp_seconds` | Gauge | *(none)* | Unix timestamp of the server's last successful quota/NFC reconciliation (absent until the startup reconciliation completes) |
| `davd_reconcile_non_nfc_paths` | Gauge | *(none)* | Non-NFC filenames detected during the most recent reconciliation |

---

## 5. Recommended Alerting Signals

Operators scraping `metrics_listen` should alert on the following conditions. All security signals are available as metrics via `davd_audit_events_total`; `audit=true` logs provide the investigation detail (`user_id`, `client_id`, `grant_id`, `key_id`, `request_id`). Thresholds marked *N* are deployment-specific baselines.

| Severity | Condition / Signal | Meaning | Recommended Action |
| --- | --- | --- | --- |
| **Critical** | `up{job="davd"} == 0` for `2m` | `davd` (or its metrics listener) is down or unreachable | Check process/container status and the last `ERROR` logs |
| **Critical** | `davd_jwks_ready == 0` for `2m` | Initial OIDC discovery has not succeeded; `/readyz` is `503` and browser logins fail | Verify `oidc.issuer`, DNS/egress, and CA certificates (`SSL_CERT_FILE`) |
| **Critical** | `davd_revalidation_stale_users > 0` for `10m` | One or more active users crossed the 24 h fail-closed staleness boundary and are receiving `401` on `/dav/*` | Check upstream IdP availability, refresh-token lifetime policy, and `revalidation_error` logs |
| **Critical** | `davd_data_dir_free_ratio < 0.02` for `5m` | Approaching the `1%` free-space floor at which all writes fail with `507` | Free or grow the `data_dir` filesystem immediately |
| **Warning** | `davd_revalidation_lagging_users > 0` for `15m` | Revalidation is falling behind (`> 2 h` since confirmation); ~22 h before users are locked out | Investigate IdP reachability or `userinfo` errors before the 24 h cutoff |
| **Warning** | `increase(davd_jwks_fetch_errors_total[15m]) > 0` | Upstream IdP JWKS endpoint returning errors | Inspect IdP health and TLS certificate expiry |
| **Warning** | `sum(rate(davd_http_requests_total{handler!="probe",status=~"5..",status!="507"}[5m])) / sum(rate(davd_http_requests_total{handler!="probe"}[5m])) > 0.01` for `10m` | More than 1% of real traffic is failing with server errors (probe `503`s are covered by the readiness alerts above) | Inspect `ERROR` / `panic recovered` logs by `request_id` |
| **Warning** | `davd_data_dir_free_ratio < 0.10` for `30m`, or `increase(davd_storage_rejections_total{reason="disk_floor"}[15m]) > 0` | Disk pressure on `data_dir`; writes are being or will soon be rejected | Check host disk usage and growth |
| **Warning** | `time() - davd_reconcile_last_success_timestamp_seconds > 129600` (36 h) | Daily reconciliation worker stalled or failing | Inspect `reconcile` warnings in logs |
| **Security** | `increase(davd_audit_events_total{event=~"oauth_code_replay\|oauth_refresh_reuse\|login_stepup_not_fresh"}[5m]) > 0` | Potential credential theft, replay, or misconfigured IdP step-up handling | Review the matching audit records (davd automatically revokes the affected OAuth grant on replay/reuse) |
| **Security** | `sum(rate(davd_auth_total{outcome="failure"}[5m])) > N`, or sustained `davd_auth_total{outcome="rate_limited"}` / `davd_rate_limited_total` | Credential-stuffing attempt or misconfigured/looping WebDAV client | Inspect `auth_failure` audit logs by `client_ip` and `key_id` |
| **Security** | `increase(davd_audit_events_total{event="oauth_token_failed"}[15m]) > N` | Repeated token-endpoint failures (PKCE mismatches, unknown codes) suggest code interception attempts or a broken client | Group `oauth_token_failed` records by `client_id` and `reason` |
| **Info** | `increase(davd_storage_rejections_total{reason="quota"}[1h]) > 0` | Users or shares hitting quota (expected user behavior, not a fault) | Review quota headroom if persistent; no paging |

---

## 6. Operational CLI Reference (`davd admin`, `version`, `healthcheck`)

### 6.1 Global Subcommands & Exit Codes

```text
davd [--config PATH] [--auto-migrate]
davd version
davd healthcheck [--config PATH] [--ready]
davd admin [--config PATH] <subcommand> ...
```

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (including `migrate status --check` when database is up to date) |
| `1` | Operational error (bad config, `davd.lock` held, schema mismatch, SQL/IO error, unhealthy probe) |
| `2` | Invalid CLI usage, unknown subcommand, or bad flags |
| `3` | `davd admin migrate status --check`: pending migrations exist |

### 6.2 `davd admin` Subcommand Matrix

All mutating subcommands emit their audit event on `stderr`, persist it to `audit_events` (§3.6), attach `actor_*` attribution (§3.5), and emit `admin_command_failed` when they fail after argument validation.

| Subcommand | Acquires `davd.lock`? | SQLite Mode | Audit Event | Notes & Live-Server Interaction |
| --- | --- | --- | --- | --- |
| `users list` | No (online safe) | `Strict` | *(read-only)* | Tabular list: `ID`, `EMAIL`, `DISPLAY_NAME`, `DISABLED`, `USED_BYTES`, `LAST_SEEN` |
| `users show <user-id>` | No (online safe) | `Strict` | *(read-only)* | Full account metadata including quota, groups, `identity_validated_at`, and `deleted_at`/`purge_after` when soft-deleted |
| `users disable <user-id>` | No (online safe) | `Strict` | `admin_user_disable` | Disables account immediately; `auth_epoch` trigger invalidates live server cache within `1 s` |
| `users enable <user-id>` | No (online safe) | `Strict` | `admin_user_enable` | Re-enables account (and cancels pending 30-day deletion); bumps `auth_epoch` |
| `users delete <user-id>` | No (online safe) | `Strict` | `admin_user_delete` | Soft-deletes (`deleted_at = now`), disables account, revokes all tokens, bumps `auth_epoch`; purged after 30 days |
| `tokens list [--user <id>]` | No (online safe) | `Strict` | *(read-only)* | Lists App Passwords & OAuth tokens (`KEY_ID`, `KIND`, `GRANT_ID`, `USER_ID`, `NAME`, `READ_ONLY`, `PATH_PREFIX`, `EXPIRES`, `REVOKED`, `ORIGINS`) |
| `tokens revoke <key-id>` | No (online safe) | `Strict` | `admin_token_revoke` | Revokes one token by `key_id`; bumps `auth_epoch` (`≤ 1 s` server invalidation) |
| `tokens revoke-grant <grant-id>` | No (online safe) | `Strict` | `oauth_grant_revoked` (`via=admin_cli`) | Revokes an entire OAuth grant family (all access + refresh tokens sharing `grant_id`); bumps `auth_epoch` |
| `quota set <user-id> <size\|default>` | No (online safe) | `Strict` | `admin_quota_set` | Sets or resets per-user `users.quota_bytes` override (applied immediately on next request via `MountResolver`) |
| `reconcile` | **Yes (offline only)** | `Strict` | `reconcile_completed`, `admin_reconcile` | Must run with server stopped so in-memory server counters do not overwrite reconciled `used_bytes`; reports non-NFC filenames |
| `backup <dest-dir>` | No (online safe) | `Raw` | `admin_backup` | Online `VACUUM INTO` snapshot of `davd.db` + `davd.key` (+ `davd.key.previous` during a routine rotation) + `davd.format` (works regardless of schema version) |
| `restore [--keep-existing-key] <dir>` | **Yes (offline only)** | `Raw` | `admin_restore` | Integrity-checks backup, enforces `davd.key` pairing (restoring the backup's `davd.key.previous`, or removing a stale one), removes stale `-wal`/`-shm`, atomically restores (see [UPGRADES.md](./UPGRADES.md) §7.3) |
| `migrate status [--check]` | No (read-only) | `Inspect` | *(read-only)* | Zero-mutation inspection of SQLite schema and `davd.format` versions |
| `migrate up` | **Yes (offline only)** | `Migrate` | `admin_migrate_up` | Applies pending forward SQLite and `davd.format` migrations |
| `rotate-key [--keep-previous \| --drop-previous [--force]]` | **Yes (offline only)** | `Raw` (audit row only); `Strict` reads for `--drop-previous` | `admin_rotate_key` | Default: deletes any `davd.key.previous`, then atomically replaces `<data_dir>/davd.key`, invalidating all sessions, App Passwords, OAuth grants, and stored IdP refresh tokens on next start. `--keep-previous` retains the current key as `davd.key.previous` so existing credentials keep working and re-key on use; `--drop-previous` deletes it once no live credential depends on it (or with `--force`) ([SECURITY.md](./SECURITY.md) §3.1, §6.6). Every mode requires the server to be stopped: a running server keeps its keys in memory and would keep accepting old credentials (and sealing new rows with the old key) until restart, which defeats rotation during incident response |

---

## 7. Verification Requirements

Changes to `internal/audit/`, `internal/server/metrics.go`, `internal/server/middleware.go`, `cmd/davd/admin.go`, or this document MUST satisfy:

1. **Spec/code drift tests**:
   - Every audit event name in §3 matches a constant in `internal/audit` and vice versa (parse this document's event tables in a test).
   - Every `davd_*` metric name in §4.2 not marked *(Planned)* is registered and scrapes cleanly, and every registered `davd_*` metric is documented.
2. **Logging, access log & redaction tests (`internal/server/server_test.go`, `internal/config/config_test.go`)**:
   - `ContextHandler` appends `request_id` and `client_ip` to `*Context` records on HTTP paths and adds neither on background contexts; no record contains duplicate keys.
   - All access-log fields are populated for authenticated `/dav/*` and `/_/*` requests, with `auth_method` limited to the §2.3 enum; `abort_reason` appears only for client disconnects and inactivity timeouts.
   - Access-log levels follow §2.3: `200` probes emit nothing, non-`200` probes and `507` log at `WARN`, other `5xx` at `ERROR`.
   - Recovered panics log `stack` and return a generic `500`.
   - `log_level` filters non-audit records but never `audit=true` records; `log_format` forces the handler type.
   - Query strings, `Authorization`, `Cookie`, token plaintexts, `OIDCConfig.ClientSecret`, raw `sub`, and email never appear in log output.
3. **Audit tests (`internal/audit/audit_test.go`, `internal/auth/*_test.go`)**:
   - `audit=true` and `event` are set on all `audit.Log` / `audit.Warn` records, HTTP-triggered audit events carry `request_id` and `client_ip`, and each call increments `davd_audit_events_total{event}` (unknown names → `other`).
   - Pre-provisioning login events log the canonical `user_id`, not `sub`; `oauth_token_failed` emits only enumerated `error` / `reason` values.
4. **Prometheus metrics & cardinality tests (`internal/server/metrics_test.go`)**:
   - `/metrics` is served on `metrics_listen` and returns `404` on the main listener.
   - `davd_auth_total` uses only the normalized `method` and `outcome` enums; `davd_http_requests_total` normalizes unknown HTTP methods to `OTHER` and maps paths to the `handler` enum (probes → `probe`); the duration histogram uses `status_class`; byte counters ignore non-`dav` traffic; `davd_quota_top_account_used_bytes` caps cardinality at `10`.
5. **Admin CLI tests (`cmd/davd/admin_test.go`)**:
   - `stdout`/`stderr` separation (command output vs `audit=true` logs), exit codes (`0`/`1`/`2`/`3`), and `actor_*` attribution on admin events.
   - `davd.lock` enforcement on offline-only commands (`reconcile`, `migrate up`, `restore`, `rotate-key`).
   - `auth_epoch` cache invalidation for online mutations (`users disable/delete`, `tokens revoke`, `tokens revoke-grant`).
   - Mutating commands insert an `audit_events` row carrying `actor_*`; operational failures emit `admin_command_failed`; the server re-emits undelivered rows with `source="admin_cli"` and `occurred_at` and does not re-emit rows already marked emitted.

---

## 8. Implementation Status

Every capability in §1–§7 is implemented; there is no outstanding planned work. Changes that leave part of this contract unimplemented MUST list the gap here (and mark the affected rows *(Planned)*) until it lands. The drift tests in §7.1 fail when documented event or metric names and the code disagree.
