# `davd` Server Upgrades & Migrations Specification

This document specifies how `davd` servers are versioned, upgraded, migrated, backed up, and rolled back across releases. It defines the persistent state contracts, SQLite schema migration rules, single-instance locking, CLI semantics, graceful restart lifecycle, and operator runbooks.

---

## 1. Overview & Compatibility Invariants

`davd` is a single-node WebDAV server backed by a local POSIX `data_dir` (with `user.*` extended attributes) and an embedded SQLite database (`<data_dir>/davd.db`). Upgrades follow a **stop → backup → migrate → start** model with explicit, forward-only schema migrations.

| Capability | Mechanism | Status |
| --- | --- | --- |
| **Graceful server drain** | `SIGTERM`/`SIGINT` drains in-flight requests (30 s), flushes coalesced counters, closes SQLite | Implemented |
| **Single-instance guard** | Advisory exclusive lock (`<data_dir>/davd.lock` via `flock(2)`) | Implemented |
| **Fresh-install bootstrap** | First start on a brand-new `data_dir` (no `davd.db`) initializes the schema at target version | Implemented |
| **Explicit schema migrations (default)** | `davd admin migrate status` / `davd admin migrate up`; server refuses to start on pending migrations by default | Implemented |
| **Opt-in startup auto-migration** | `auto_migrate: true` in `config.yaml` (or `--auto-migrate`) for single-node GitOps/Compose deployments (operator-managed backups) | Implemented |
| **Forward-only schema guard** | Fail closed when `davd.db` schema version is newer than the running binary (`current > target`) | Implemented |
| **Non-mutating `davd admin`** | Admin commands never apply schema migrations implicitly; `backup` works regardless of schema version | Implemented |
| **Online metadata backup** | `davd admin backup <dest-dir>` (`VACUUM INTO` snapshot of `davd.db` + `davd.key` (+ `davd.key.previous`) + `davd.format`) | Implemented |
| **Offline backup restore** | `davd admin restore <backup-dir>` (integrity check, WAL cleanup, atomic replace) | Implemented |
| **Quota & NFC reconciliation** | Startup + daily `storage.Reconcile`, plus offline `davd admin reconcile` (server stopped) | Implemented |
| **Build & schema version CLI** | `davd version` reporting release version, commit, schema target, and storage format | Implemented |
| **Storage format version marker** | `<data_dir>/davd.format` tracking on-disk layout and xattr schema (`version: 1`) | Implemented |

### Core Invariants

1. **Single-instance, single-writer topology**: Exactly one `davd` server process MAY run against a given `data_dir` at any time. Running two server instances concurrently against the same `data_dir` corrupts in-memory WebDAV locks (`LockManager`), races in-memory quota reservations (`QuotaManager`), and causes startup orphan cleanup (`CleanupOrphans`) to delete another instance's in-flight staged uploads in `.davd-tmp`. Rolling updates and blue/green deployments sharing one `data_dir` are **not supported**.
2. **Manual-only migrations by default; explicit opt-in for unattended deploys**: By default (`auto_migrate: false`), an existing `davd.db` is **never** migrated implicitly by starting `davd` or running unrelated `davd admin` commands—operators run `davd admin migrate up` explicitly after stopping the old server. For single-node container-orchestrated / GitOps deployments (e.g., Docker Compose with Renovate/Arcane), operators may explicitly opt in via `auto_migrate: true` in `config.yaml` (or `--auto-migrate`) so `davd` runs pending forward migrations on startup after acquiring `davd.lock`. Backups are always the service operator's responsibility; `davd` never creates or manages automatic pre-migration snapshots. Only a brand-new `data_dir` where `davd.db` does not yet exist bootstraps the initial schema automatically on first start regardless of `auto_migrate`.
3. **Forward-only schema; rollback via backup restore**: Schema migrations are strictly forward-only. `davd` fails closed if `davd.db` is ahead of the binary's compiled target schema version (`current > target`)—even when `auto_migrate: true`—and fails closed when behind (`current < target`) unless `auto_migrate: true` is configured or `davd admin migrate up` is run. Rolling back a release that applied a schema migration ALWAYS requires restoring the operator's pre-upgrade backup (`davd.db` + `davd.key` + `davd.format`) rather than executing down migrations.
4. **Zero-loss data preservation**: User files, vaults, WebDAV dead properties (`user.davd.props`), canonical user IDs (`hex(SHA-256(issuer + "\x00" + sub))`), App Passwords, OAuth broker grants, encrypted IdP refresh tokens, and per-user quota overrides MUST be preserved across upgrades unless a major-version release note explicitly documents a breaking change.
5. **Fail-closed configuration**: Configuration YAML is decoded strictly (`KnownFields(true)`). Unknown keys, invalid values, or missing secret files abort startup before touching `data_dir` or `davd.db`.

### Migration Notes

- Shipped `migrations/00001_initial.sql` through `00003_oauth.sql` retain their `-- +goose Down` blocks untouched to preserve immutability (§2.3); production CLI commands never expose down migrations, and `00004+` MUST omit `-- +goose Down` (§4.1).
- Existing deployments upgrading from builds prior to this specification will not yet have `<data_dir>/davd.format`. Running `davd admin migrate up` (or starting with `auto_migrate: true`) writes `{"version":1}` atomically.

---

## 2. Versioning Policy & Upgrade Paths

### 2.1 Semantic Versioning & Container Tags

`davd` follows **Semantic Versioning** (`vMAJOR.MINOR.PATCH`). Tagged releases (`v*`) build multi-arch container images (`linux/amd64`, `linux/arm64`) published to `ghcr.io/abraham/davd` (`.github/workflows/release.yml`):

| Tag | Meaning | Production Guidance |
| --- | --- | --- |
| `vX.Y.Z` (e.g. `1.2.3`) | Immutable patch release | **Recommended**: pin an exact tag (or image digest) |
| `X.Y` (e.g. `1.2`) | Moving tag for latest patch in minor `X.Y` | Safe for patch-only automated updates (no schema migrations) |
| `latest` | Latest build from the default branch | **Avoid in production**; may introduce pending migrations that halt restart |

The `davd version` command prints binary metadata without requiring a config file or `data_dir`:

```text
davd v1.2.0 (commit abcdef1, built 2026-12-05T18:00:00Z, go1.27.4)
schema_version: 3
storage_format: 1
```

### 2.2 Supported Upgrade Jumps

| Upgrade Path | Direct Jump Supported? | Schema Migrations Allowed? | Config Breaking Changes? | Rollback Without DB Restore? |
| --- | --- | --- | --- | --- |
| **Patch** (`vX.Y.Z → vX.Y.(Z+n)`) | Yes | **No** (bug & security fixes only) | No | **Yes** (drop-in binary rollback) |
| **Minor within major** (`vX.Y → vX.(Y+n)`) | **Yes** (any span within `vX`, e.g. `v1.0 → v1.5`) | Yes (additive, data-preserving) | Additive only; deprecated keys stay accepted with `WARN` | Only if `target` schema version did not change; otherwise restore backup |
| **Major** (`vX.* → v(X+1).0`) | **Step via latest `vX.Y` first** | Yes (may drop deprecated columns/tables) | May remove keys deprecated in `vX` | No (restore pre-upgrade backup + previous config) |
| **Pre-1.0** (`v0.Y → v0.(Y+1)`) | Sequential minor steps recommended; check release notes | Yes | Allowed when documented in release notes | Only if schema version unchanged |

### 2.3 Migration Retention & Squashing

- Once a migration file is shipped in a tagged release, it MUST NEVER be modified, renumbered, or deleted within the same major version series.
- Direct upgrades across all minors within major version `X` MUST work in a single `davd admin migrate up` invocation (goose applies all pending versions sequentially).
- Squashing historical migrations is permitted **only** at a major version boundary (`v(X+1).0`) for versions predating the final `vX.Y` release, and MUST include a version check rejecting databases older than the required `vX.Y` stepping-stone schema version with a clear error message naming the required intermediate release.

---

## 3. Persistent & Ephemeral State Inventory

### 3.1 Persistent State

| Artifact | Location | Format & Versioning | Backed Up By `davd admin backup`? |
| --- | --- | --- | --- |
| **SQLite database** | `<data_dir>/davd.db` (+ `-wal`, `-shm`) | SQLite 3 WAL mode; schema tracked in `goose_db_version` | **Yes** (standalone `VACUUM INTO` snapshot) |
| **Master key** | `<data_dir>/davd.key` (mode `0600`) | 32 raw CSPRNG bytes; HKDF-SHA256 `davd-v1-*` subkeys | **Yes** (copied mode `0600`) |
| **Previous master key** | `<data_dir>/davd.key.previous` (mode `0600`), only during a routine rotation | Same format as `davd.key`; decrypt/verify only ([SECURITY.md](./SECURITY.md) §6.6) | **Yes** (copied mode `0600`) |
| **Storage format marker** | `<data_dir>/davd.format` | JSON `{"version":1}` (mode `0600`) | **Yes** |
| **User homes & vaults** | `<data_dir>/users/<user_id>/...` | POSIX directories & regular files (NFC names), `user.davd.props` xattrs | **No** (operator filesystem backup) |
| **Shared spaces** | `<data_dir>/shares/<share_name>/...` | POSIX directories & regular files (NFC names), `user.davd.props` xattrs | **No** (operator filesystem backup) |
| **Configuration & OIDC secret** | `/etc/davd/config.yaml`, `oidc.client_secret_file` | Strict YAML + raw secret file | **No** (config / secrets management) |

### 3.2 Ephemeral State (Reset on Restart)

The following state lives only in memory (or in transient files cleaned at startup) and is intentionally discarded when `davd` stops:

- **WebDAV locks** (`internal/dav/locks.go`, max 1 h TTL, max 256 per principal): Cleared on restart. Clients holding pre-restart lock tokens receive `412 Precondition Failed` and re-acquire locks per RFC 4918.
- **Staged uploads** (`<root>/.davd-tmp/*`): Any uncommitted `PUT` files left by an interrupted upload or crash are removed by `storage.CleanupOrphans` on startup. Committed files are atomic-renamed and fsynced before `201`/`204` is returned, so completed uploads are never lost.
- **Coalesced metadata counters** (`users.last_seen_at`, `app_tokens.last_used_at`, `users.used_bytes`, `shares.used_bytes`): Flushed every 60 seconds and deterministically during graceful shutdown (`ShutdownHook` + `db.Close()`). On an unclean crash (`SIGKILL`), at most 60 seconds of `last_seen_at`/`last_used_at` updates may be lost; `used_bytes` drift is automatically healed by startup `storage.Reconcile`.
- **In-memory credential cache & rate-limit windows**: Cleared on restart and repopulated on demand (`auth_epoch` is persisted in SQLite).
- **OIDC discovery & JWKS cache**: Re-warmed asynchronously on startup. Until warm-up succeeds, browser login/OAuth authorize endpoints (`/_/login`, `/_/oauth/authorize`) return `503`; `/readyz` does not wait for the IdP ([DEPLOYMENT.md](./DEPLOYMENT.md) §6.1). Existing `/dav/*` App Passwords and OAuth broker tokens do not depend on the IdP per request and work immediately after startup.

---

## 4. SQLite Schema Migrations

### 4.1 Migration Engine & Authoring Rules

- **Engine**: `github.com/pressly/goose/v3` (`goose.DialectSQLite3`) loading embedded SQL files from `migrations/*.sql` (`migrations/embed.go`).
- **Tracking table**: `goose_db_version` (`version_id`, `is_applied`, `tstamp`).
- **Naming**: Strictly monotonic 5-digit zero-padded sequence numbers: `00001_initial.sql`, `00002_auth_epoch.sql`, `00003_oauth.sql`, …
- **Forward-only SQL**: Every new migration (`00004+`) contains only `-- +goose Up`. Shipped `00001`–`00003` remain unmodified to preserve immutability (§2.3), and production builds MUST NOT expose any down-migration command.
- **Go data migrations**: Non-trivial database data backfills that cannot be expressed cleanly in SQL (for example, re-encrypting `refresh_token_enc` or re-hashing rows) MUST be registered via `goose.WithGoMigrations(...)` in the same monotonic version stream as SQL migrations. Go migrations MUST use transactional execution (`RunTx`) so they remain compatible with `SQLiteStore`'s single-writer connection (`SetMaxOpenConns(1)`) and roll back atomically on failure.
- **Atomicity**: Each migration executes inside a SQLite transaction by default. If any statement fails, SQLite rolls back the entire migration, `goose_db_version` is untouched, and `davd admin migrate up` exits `1`.
  - **Table rebuilds with foreign keys**: SQLite's `ALTER TABLE` cannot alter constraints or drop columns referenced by foreign keys. If a migration must perform the SQLite 12-step table rebuild, it MUST declare `-- +goose NO TRANSACTION`, execute `PRAGMA foreign_keys = OFF;` before `BEGIN IMMEDIATE;`, complete the rebuild and `PRAGMA foreign_key_check;`, `COMMIT;`, and restore `PRAGMA foreign_keys = ON;`.
- **Triggers & multi-statement blocks**: Any `CREATE TRIGGER` (or other statement containing internal semicolons) MUST be delimited with `-- +goose StatementBegin` and `-- +goose StatementEnd`.
- **Driver & PRAGMA baseline**: All migrations MUST run cleanly under pure-Go `modernc.org/sqlite` with `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, and `busy_timeout=5000`.
- **Data preservation**: Column additions MUST specify safe defaults or backfill existing rows within the same migration so upgraded accounts retain valid state (for example, `00003_oauth.sql` adds `kind TEXT NOT NULL DEFAULT 'app_password'` so pre-existing App Passwords remain valid without data loss).

### 4.2 Database Open Modes & Version Checks

Every process opening `<data_dir>/davd.db` compares the database's applied migration state against the embedded `migrations.FS` (`current` = highest applied version in `goose_db_version`; `target` = highest embedded migration version):

| Database State | `davd` Server (`OpenModeBootstrap`, default `auto_migrate: false`) | `davd` Server (`auto_migrate: true`) | `davd admin migrate up` (`OpenModeMigrate`) | `davd admin migrate status` (`OpenModeInspect`) | `davd admin backup` (`OpenModeRaw`) | Other `davd admin` (`users`, `tokens`, `quota`, `reconcile`) (`OpenModeStrict`) |
| --- | --- | --- | --- | --- | --- | --- |
| **No `davd.db` file (brand-new `data_dir`)** | Create `davd.db`, enable WAL, apply `0 → target`, write `davd.format`, proceed | Same as default | Create `davd.db`, enable WAL, apply `0 → target`, write `davd.format`, exit `0` | Report `not initialized (0 / target)`, exit `0` (`3` with `--check`) | Fail (`exit 1`): database does not exist | Fail (`exit 1`): database does not exist |
| **Existing `davd.db`, `current == target`** | Open normally and serve | Open normally (run pending `storage_format` upgrade if any) and serve | Run pending `storage_format` upgrade / write missing `davd.format`, or no-op, exit `0` | Report `up to date`, exit `0` | Write `VACUUM INTO` snapshot + `davd.key` + `davd.format`, exit `0` | Execute normally (never migrates) |
| **Existing `davd.db`, `current < target` (pending)** | **Refuse to start** (`exit 1`) | Hold `davd.lock`, `PRAGMA quick_check`, apply SQLite `current → target` then `storage_format` migrations, checkpoint WAL, emit `auto_migrate_up`, serve | Hold `davd.lock`, `PRAGMA quick_check`, apply SQLite `current → target` then `storage_format` migrations, checkpoint WAL, emit `admin_migrate_up`, exit `0` | List pending migrations, exit `0` (`3` with `--check`) | **Allowed**: writes pre-migration snapshot without mutating `davd.db` | **Refuse** (`exit 1`): schema outdated; run `davd admin migrate up` |
| **Existing `davd.db`, `current > target` (DB newer than binary)** | **Refuse to start** (`exit 1`) | **Refuse to start** (`exit 1`): never downgrade | **Refuse** (`exit 1`): never downgrade | Report version mismatch (`current > target`), exit `1` | **Allowed**: raw `VACUUM INTO` requires no schema assumptions | **Refuse** (`exit 1`): database newer than binary |
| **Existing 0-byte / corrupt / uninitialized `davd.db`** | **Refuse to start** (`exit 1`) | **Refuse to start** (`exit 1`) | **Refuse** (`exit 1`) | Report error, exit `1` | **Refuse** (`exit 1`) | **Refuse** (`exit 1`) |
| **Missing or out-of-order migration in `goose_db_version`** | **Refuse to start** (`exit 1`) | **Refuse to start** (`exit 1`) | **Refuse** (`exit 1`) | Report inconsistent history, exit `1` | **Allowed** (raw snapshot for forensics) | **Refuse** (`exit 1`) |

Key safety & SQLite implementation rules:

- **Zero-config fresh installs still work**: Starting `davd` on an empty `data_dir` (e.g., first `docker compose up`) creates `davd.db`, `davd.key`, `users/`, `shares/`, and `davd.format` automatically.
- **No accidental silent overwrite**: An existing empty (0-byte) or corrupted `davd.db` is never treated as a fresh install; startup fails closed so a broken volume mount or truncated file cannot be masked.
- **Read-only inspection without Goose side effects**: `goose.Provider.Status`, `HasPending`, and `GetVersions` in `pressly/goose/v3` implicitly execute `CREATE TABLE IF NOT EXISTS goose_db_version` (and insert row `0`), which fails on a read-only connection and mutates `davd.db` on a read-write connection; `Provider.Status` also omits unknown DB versions `> target`. Therefore, `OpenModeInspect`—and the pre-flight schema check in `OpenModeStrict`, `OpenModeBootstrap`, and `OpenModeMigrate`—MUST open `davd.db` read-only (`mode=ro`, `busy_timeout(5000)`, **no** `PRAGMA journal_mode=WAL`) and query `sqlite_master` + `goose_db_version` directly. `goose.Provider.Up` is invoked only after deciding to bootstrap a brand-new DB or execute `migrate up` / `auto_migrate`.
- **Safe pre-upgrade backup (`OpenModeRaw` PRAGMAs)**: `davd admin backup` opens `davd.db` with `mode=ro` and `busy_timeout(5000)`—it MUST NOT run `PRAGMA journal_mode=WAL` (avoiding write locks on an active or unmigrated DB) and MUST NOT set `PRAGMA query_only=ON` (which can reject `VACUUM INTO` even though the source DB is only read). Operators who pull the new container image first can safely run `davd admin backup` with the new image without mutating the database.
- **Strict history check**: In addition to `current == target`, `OpenModeStrict` and `OpenModeBootstrap` MUST verify that every embedded migration `1..target` is marked applied and no unknown version `> target` exists in `goose_db_version` (preventing skipped/out-of-order versions from going unnoticed).

When `davd` refuses to start due to a schema mismatch, it logs a clear, actionable structured error before exiting `1`, formatting `--config` with the actual config path passed to `davd` (not a hardcoded path):

```json
{"level":"ERROR","msg":"database schema migration required","db_version":2,"binary_version":3,"pending_migrations":1,"remediation":"stop davd, back up data_dir, then run 'davd admin migrate up --config <configured-path>'"}
```

```json
{"level":"ERROR","msg":"database schema is newer than this davd binary","db_version":4,"binary_version":3,"remediation":"upgrade davd to a release supporting schema v4, or restore a pre-upgrade backup for schema v3"}
```

### 4.3 Migration & Opt-In Auto-Migrate Behavior

#### `davd admin migrate status [--config PATH] [--check]`

Strictly read-only inspection of SQLite schema and `davd.format` state. Does **not** acquire `davd.lock`, does **not** create `davd.db` or `goose_db_version` (uses `OpenModeInspect` direct SQLite queries, §4.2), and is safe to run while `davd` is serving traffic.

- Validates `config.yaml` first (acting as a config pre-flight check for the new binary).
- Outputs current DB version, binary target version, `storage_format` version (on disk vs binary), and each migration's status (`applied` / `pending` / `unknown` with applied timestamp).
- With `--check`: exits `0` only if `current == target` and `storage_format` is up to date, exits `3` if pending SQLite or storage-format migrations exist, exits `1` on error or if either version is newer than the binary.

#### `davd admin migrate up [--config PATH]`

Applies all pending SQLite schema migrations and storage-format migrations to `data_dir`. Operators are responsible for backing up `davd.db`, `davd.key`, `davd.format`, and storage (via `davd admin backup` and filesystem tooling) **before** running `migrate up`.

1. Loads and strictly validates `config.yaml`.
2. Acquires exclusive non-blocking `davd.lock` on `data_dir` (§5.1). If a `davd` server (or another migration/restore) is running, exits `1` immediately.
3. Inspects `davd.format` (§6.1) and `davd.db` (via read-only `OpenModeInspect` queries):
   - If `davd.format` version `> binary_storage_format` or `current > target`: fails closed (`exit 1`).
   - If `davd.db` exists and `current == target` and `davd.format` is present and up to date: logs "schema and storage format already up to date", exits `0`.
4. If `davd.db` already exists, runs `PRAGMA quick_check;` on `davd.db`. Fails closed (`exit 1`) if not `ok`.
5. **SQLite migrations first**: Applies pending embedded SQL and Go data migrations sequentially (`current → target`) via `goose.Provider.Up(ctx)` (or initializes a brand-new `davd.db` if absent). Runs `PRAGMA foreign_key_check;` and `PRAGMA wal_checkpoint(TRUNCATE);` to verify relational integrity and consolidate WAL frames into `davd.db`.
6. **Storage format migrations second**: If the on-disk `storage_format` (defaulting to `1` when `davd.format` is absent on an existing `data_dir`) is behind `binary_storage_format`, runs each pending offline storage-format migration in order (§6.1). Writes or updates `<data_dir>/davd.format` atomically (temp file + mode `0600` + `fsync` + `rename` + parent dir `fsync`) **only after** all storage-format migrations succeed.
7. Emits structured audit event `admin_migrate_up` (§8) and exits `0`.

#### Opt-in Startup Auto-Migration (`auto_migrate: true` / `--auto-migrate`)

For single-node container-orchestrated or GitOps deployments (such as Docker Compose with Renovate or Arcane) where an operator cannot run a manual stop → migrate → start sequence on every minor release:

- Disabled by default (`auto_migrate: false` in `config.yaml`). May be enabled via `auto_migrate: true` in `config.yaml` or `--auto-migrate` on the `davd` server CLI (CLI flag overrides `false` in config).
- Note that a Compose init-container (`depends_on: service_completed_successfully`) does **not** avoid contention on `davd.lock`, because `docker compose up -d` runs init containers before stopping the existing `davd` container. `auto_migrate: true` runs inside the new `davd` container *after* the orchestrator stops the old container and the new process acquires `davd.lock`.
- Executes steps 3–6 of `migrate up` above during server startup (strictly forward-only: `current > target`, newer `davd.format`, corrupt/0-byte DBs, and inconsistent histories still fail closed), emits `auto_migrate_up` if any migration ran, and proceeds to serve.
- **`davd` does not create or manage automatic pre-migration snapshots.** Operators enabling `auto_migrate: true` MUST ensure database and filesystem backups are taken externally (for example, scheduled `davd admin backup` / pre-deploy automation / storage snapshots) before deploying new versions.

---

## 5. Single-Instance Locking & Restart Lifecycle

### 5.1 Exclusive Data Directory Lock (`davd.lock`)

To enforce Invariant 1 (single-instance topology), `davd` uses an OS-enforced advisory file lock at `<data_dir>/davd.lock` (mode `0600`):

- Acquired via `flock(fd, LOCK_EX | LOCK_NB)` immediately after config validation and **before** `localStore.Init()` (so a stray second instance cannot run `CleanupOrphans` against an active server's `.davd-tmp` files).
- After acquiring the lock, the holder truncates and writes diagnostic metadata (`pid`, `command`, `version`, `started_at`) to `davd.lock` for troubleshooting.
- Held until the process finishes `db.Close()` and exits. Because `flock(2)` locks are tied to open file descriptions in the kernel, a `SIGKILL` or crash releases the lock automatically without leaving a stale lock file that blocks restart.
- **Lock acquisition matrix**:
  - **MUST acquire `LOCK_EX | LOCK_NB`**: `davd` (server), `davd admin migrate up`, `davd admin restore`, `davd admin reconcile` (a running server keeps its own usage counters and would overwrite the CLI's results at its next flush; see [STORAGE.md](./STORAGE.md) §7.5), `davd admin rotate-key` (a running server keeps the old key in memory and would keep accepting old credentials until restart; see [OBSERVABILITY.md](./OBSERVABILITY.md) §6.2).
  - **MUST NOT acquire `davd.lock`**: `davd healthcheck`, `davd version`, `davd admin migrate status`, `davd admin backup`, `davd admin users|tokens|quota`. (Online admin writes coordinate safely with a running server via SQLite WAL + `busy_timeout(5000)` + `auth_epoch` and `quota_epoch` triggers.)
- **Deployment note**: `data_dir` MUST be a local POSIX filesystem where `flock(2)` works reliably (consistent with the existing local POSIX + `user.*` xattr requirement). In orchestrators such as Kubernetes, workloads MUST use `strategy.type: Recreate` (or a single-replica `StatefulSet`), never `RollingUpdate` with `maxSurge > 0`.

### 5.2 Graceful Shutdown & Upgrade Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator / Orchestrator
    participant Old as davd (vN)
    participant Mig as davd admin (vN+1)
    participant New as davd (vN+1)
    participant FS as data_dir (davd.db, davd.key, davd.lock)

    Op->>Mig: davd admin migrate status --config ...
    Mig->>FS: Read-only schema check (no davd.lock)
    Mig-->>Op: current=2, target=3, pending=1 (config valid)

    Op->>Old: SIGTERM
    Note over Old: Stop accepting new connections;<br/>drain in-flight requests (max 30s).
    Old->>FS: ShutdownHook + Close: FlushCounters → SQLite close → release davd.lock
    Old-->>Op: Exit 0 (within 35s stop_grace_period / TimeoutStopSec)

    Op->>Mig: davd admin backup /backups/pre-vN+1
    Mig->>FS: OpenModeRaw (mode=ro) → VACUUM INTO + copy davd.key + davd.format
    Mig-->>Op: Exit 0 (audit: admin_backup)

    Op->>Mig: davd admin migrate up --config ...
    Mig->>FS: Acquire davd.lock (LOCK_EX|LOCK_NB)
    Mig->>FS: PRAGMA quick_check → SQLite migrations → storage_format migrations → WAL checkpoint
    Mig->>FS: Release davd.lock
    Mig-->>Op: Exit 0 (audit: admin_migrate_up)

    Op->>New: Start davd (vN+1)
    New->>FS: Acquire davd.lock → Init (xattr probe, CleanupOrphans) → load davd.key
    New->>FS: Open davd.db (verify current == target == 3)
    New-->>Op: /healthz 200 OK → /readyz 200 Ready (OIDC warm-up continues asynchronously)
    Note over New: Background startup storage.Reconcile & retention purger run.
```

### 5.3 Shutdown Timing & Reverse Proxy Behavior

- `davd` enforces `ShutdownDrainTimeout = 30s` (`internal/server/server.go`).
- Both `deploy/davd.service` (`TimeoutStopSec=35s`) and `deploy/docker-compose.yml` (`stop_grace_period: 35s`) configure a **35-second** stop timeout, providing 5 seconds beyond HTTP drain for counter flushing (`flushShutdownTimeout = 5s`) and SQLite WAL checkpoint/close. Operators using custom supervisors MUST set the stop timeout to at least `35s`.
- During the brief downtime window between stopping the old instance and starting the new one, the reverse proxy (Caddy/Nginx) returns `502 Bad Gateway` / `503 Service Unavailable`. Standard WebDAV clients retry or surface a transient connection error without corrupting server files because `PUT` writes are staged atomically.

---

## 6. Storage, Cryptographic & Configuration Compatibility

### 6.1 Filesystem Layout & Xattr Format (`storage_format = 1`)

`davd` stores user and share data directly on the host POSIX filesystem:

```text
<data_dir>/
├── davd.db              # SQLite database (WAL mode)
├── davd.db-wal          # Transient WAL file (while open)
├── davd.db-shm          # Transient WAL shared-memory index (while open)
├── davd.key             # 32-byte master key (mode 0600)
├── davd.key.previous    # Retained previous key during a routine rotation only (mode 0600)
├── davd.format          # {"version":1}
├── davd.lock            # flock(2) exclusive server/migration lock
├── users/
│   └── <canonical_id>/  # hex(SHA-256(issuer + "\x00" + sub))
│       ├── .davd-tmp/   # Ephemeral atomic PUT staging
│       └── <vault>/...  # User vaults & files (NFC names, user.davd.props xattrs)
└── shares/
    └── <share_name>/
        ├── .davd-tmp/
        └── ...
```

- **Dead properties (`user.davd.props`)**: Stored as a deterministic JSON envelope `{"p":[{"xml_name":{...},"lang":"...","inner_xml":"..."}]}` capped at `3072` bytes (`MaxDeadPropsSize`).
- **Format versioning (`davd.format`)**:
  - Records `{"version": 1}` (mode `0600`). If absent on an existing `data_dir` that already contains `davd.db` or `users/`, `davd` treats it as format `1` and writes `davd.format` atomically (temp file + `0600` + `fsync` + `rename` + parent dir `fsync`) during `davd admin migrate up`, `auto_migrate`, or fresh bootstrap.
  - If `davd.format` reports a version newer than the binary supports, `davd` fails closed (`exit 1`).
  - Backwards-compatible JSON additions to `user.davd.props` stay in format `1`. Any breaking filesystem layout or xattr change MUST increment `storage_format` and execute an explicit offline migration inside `davd admin migrate up` (or startup `auto_migrate`), running **after** SQLite migrations (§4.3) and never mutating user files lazily during request handling.
  - **Idempotency & resumability**: Because POSIX filesystem and xattr rewrites are not transactional like SQLite DDL, every future `storage_format` migration MUST be idempotent and safely resumable if interrupted mid-run. `<data_dir>/davd.format` MUST be updated atomically **only after** the storage migration completes cleanly.
- **Post-upgrade reconciliation**: `storage.Reconcile` runs automatically on server startup and every 24 hours, recalculating `used_bytes` across `users/*` and `shares/*` and warning on any non-NFC filenames introduced out of band.

### 6.2 Master Key (`davd.key`), Tokens & Cookies

- `<data_dir>/davd.key` contains 32 raw random bytes (`0600`). Subkeys are derived via HKDF-SHA256 with fixed domain-separation labels (`internal/auth/keys.go`):
  - `davd-v1-cookie-hash`, `davd-v1-cookie-block` (portal cookies via `gorilla/securecookie`)
  - `davd-v1-app-password-pepper` (HMAC-SHA256 for App Passwords, OAuth broker tokens, and OAuth authorization codes)
  - `davd-v1-refresh-token-enc` (AES-256-GCM for stored upstream IdP refresh tokens)
- **Upgrade preservation rules**:
  - Upgrades MUST keep `davd.key` intact.
  - Existing HKDF labels and encryption/MAC formats MUST NOT be changed in minor releases without dual-read fallback (decrypt/verify with both old and new parameters, re-encrypt on write).
  - Credential formats (`davd_`, `davd_oa_`, `davd_or_` base62 + CRC32) remain stable across minor versions.
  - **Key-ID formats**: Credential digests are stored as `0x02 || key_id || HMAC` and IdP refresh tokens as v2 envelopes (`"dv2\x00" || key_id || nonce || ciphertext`, `user_id` as AAD) ([SECURITY.md](./SECURITY.md) §3.1). Untagged digests and legacy ciphertexts are still accepted and are rewritten on use (credentials) or at the next hourly revalidation (refresh tokens). Releases before these formats cannot read them, so they shipped together with schema migration `00005`: rolling back across that release requires restoring the pre-upgrade backup (§2.2), and an older binary fails closed on the newer schema instead of silently rejecting credentials.
  - Policy tightening on newly minted credentials (such as requiring vault-scoped `path_prefix` on new App Passwords in [AUTH.md](./AUTH.md)) MUST continue honoring previously minted unexpired credentials unless a security advisory explicitly requires forced revocation.
- **Key rotation (`davd admin rotate-key`)**:
  - Key rotation is **not** part of routine upgrades. Plain `rotate-key` is the incident-response action: it deletes any retained previous key, atomically replaces `davd.key`, and invalidates all portal sessions, App Passwords, OAuth broker tokens, and stored IdP refresh tokens. `--keep-previous` / `--drop-previous` perform a routine rotation that keeps existing credentials working ([SECURITY.md](./SECURITY.md) §6.6). Because `davd` loads its keys once at startup, every mode acquires `davd.lock` and therefore only runs while the server is stopped (stop `davd`, rotate, start `davd`), so the keys on disk always match what the server accepts.

### 6.3 Configuration Evolution (`/etc/davd/config.yaml`)

Because `config.Parse` enables `dec.KnownFields(true)` (`internal/config/config.go`), removing or renaming a config key causes immediate startup failure. To keep upgrades predictable:

| Change Type | Allowed In | Required Behavior |
| --- | --- | --- |
| Add optional key with safe default | Minor, Major | Missing key uses default; existing configs work unchanged |
| Add required key | Major (or pre-1.0 with Migration Note) | Startup fails closed with clear field error |
| Deprecate existing key | Minor | Key remains accepted and functional throughout the `vX` series; server logs a startup `WARN` naming the deprecated key and its replacement |
| Remove deprecated key | Major (or pre-1.0) | `KnownFields(true)` rejects the removed key on startup so operators never run with silently ignored settings |

**Critical identity invariant — `oidc.issuer`**:
Canonical user IDs are `hex(SHA-256(issuer + "\x00" + sub))`. Changing `oidc.issuer` (including adding or removing a trailing slash) maps returning users to **new** user IDs and empty homes, orphaning existing files and credentials. `oidc.issuer` MUST NOT be altered during a server upgrade.

---

## 7. Backup, Upgrade & Rollback Runbooks

### 7.1 Backup Coverage & Requirements

A complete disaster-recovery backup consists of three parts:

1. **SQLite database, master key & format marker**: Run `davd admin backup <dest-dir>` (uses SQLite `VACUUM INTO` over `OpenModeRaw` to write a single self-contained `davd.db` requiring no `-wal`/`-shm` files, and copies `davd.key` and `davd.format`—when present—with mode `0600`).
   - Safe to run online against a running server (captures a consistent WAL snapshot), though running it after stopping `davd` guarantees all coalesced counters are flushed.
   - Creates `<dest-dir>` with mode `0700` if it does not yet exist; `<dest-dir>/davd.db` MUST NOT already exist (prevents accidental overwrite).
   - In `read_only: true` containers (`deploy/docker-compose.yml`), mount a writable backup directory owned by the container user (`65532:65532`, distroless `nonroot`) so `davd admin backup` can create the leaf directory and write files.
2. **User & share files (`users/`, `shares/`)**: Backed up using host/volume tooling that **preserves extended attributes** (for example `rsync -aX`, `tar --xattrs --xattrs-include='user.*'`, or ZFS/Btrfs/LVM snapshots) so WebDAV dead properties (`user.davd.props`) survive restore. Exclude `.davd-tmp/` and `davd.lock`.
3. **Configuration & secrets**: Back up `/etc/davd/config.yaml` and `oidc.client_secret_file` via your configuration/secrets store.

Backups are always scheduled and executed by the service operator (before upgrades and on a regular cadence); `davd` never creates or prunes automatic backup snapshots on its own.

### 7.2 Standard Upgrade Runbook

#### Docker Compose (see [deploy/docker-compose.yml](../deploy/docker-compose.yml))

1. **Read release notes** for migration notes, config changes, and major-version stepping requirements.
2. **Update the pinned image tag** (e.g. `ghcr.io/abraham/davd:1.2.0`) in `docker-compose.yml` and pull it without restarting:
   ```sh
   docker compose pull davd
   ```
3. **Pre-flight config & migration check** (safe while old server is running):
   ```sh
   docker compose run --rm --no-deps davd version
   docker compose run --rm --no-deps davd admin migrate status --config /etc/davd/config.yaml
   ```
4. **Stop the running server** cleanly (waits up to `stop_grace_period: 35s`):
   ```sh
   docker compose stop davd
   ```
5. **Take a pre-upgrade backup** (recommended before every upgrade; ensure `/var/backups/davd` is writable by UID `65532:65532`):
   ```sh
   docker compose run --rm --no-deps \
     -v /var/backups/davd:/backups \
     davd admin backup \
       --config /etc/davd/config.yaml \
       "/backups/pre-1.2.0-$(date -u +%Y%m%dT%H%M%SZ)"
   ```
6. **Apply pending migrations** (skip if `pending: 0` or if `auto_migrate: true` is configured):
   ```sh
   docker compose run --rm --no-deps davd admin migrate up --config /etc/davd/config.yaml
   ```
7. **Start the upgraded server and verify health**:
   ```sh
   docker compose up -d davd
   docker compose exec davd /davd healthcheck
   docker compose logs --tail=50 davd
   ```
8. Confirm `/readyz` returns `200 ready` and smoke-test both a `/dav/home/<vault>/` request and `/_/account`.

*(For unattended GitOps/Renovate deployments with `auto_migrate: true`, the operator's external backup job runs before deployment, and `docker compose up -d davd` stops the old container, starts the new one, applies pending forward migrations under `davd.lock`, and serves.)*

#### systemd (see [deploy/davd.service](../deploy/davd.service))

1. Stage the new binary (e.g., `/usr/local/bin/davd.new`) and check config/migrations:
   ```sh
   /usr/local/bin/davd.new version
   sudo -u davd /usr/local/bin/davd.new admin migrate status --config /etc/davd/config.yaml
   ```
2. Stop the service:
   ```sh
   sudo systemctl stop davd
   ```
3. Swap binary atomically:
   ```sh
   sudo install -m 0755 /usr/local/bin/davd.new /usr/local/bin/davd
   ```
4. Back up and migrate (as the `davd` service user so file ownership stays `davd:davd`):
   ```sh
   sudo -u davd /usr/local/bin/davd admin backup \
     --config /etc/davd/config.yaml \
     "/var/backups/davd/pre-$(date -u +%Y%m%dT%H%M%SZ)"
   sudo -u davd /usr/local/bin/davd admin migrate up --config /etc/davd/config.yaml
   ```
5. Start the service and verify:
   ```sh
   sudo systemctl start davd
   sudo -u davd /usr/local/bin/davd healthcheck --config /etc/davd/config.yaml
   journalctl -u davd -n 50 --no-pager
   ```

### 7.3 Rollback Runbook

#### Case A — No schema migration was applied (`current == old_target`)

Applies to all patch releases and any minor release with no new SQL migrations.

1. Stop the new `davd` process cleanly.
2. Restore the previous binary / container tag (and previous `config.yaml` if edited).
3. Start `davd` and verify `/healthz` and `/readyz`.

#### Case B — A schema migration was applied (`current > old_target`)

Because schema migrations are forward-only, starting the previous binary against the migrated database will fail closed (`current > target`). Roll back by restoring the pre-upgrade snapshot:

1. **Stop `davd` cleanly** and ensure no process is accessing `data_dir`.
2. **Restore the pre-upgrade backup**:
   - **CLI restore**:
     ```sh
     davd admin restore --config /etc/davd/config.yaml /backups/pre-<version>
     ```
     `davd admin restore` acquires `davd.lock`, runs `PRAGMA integrity_check` on `<backup-dir>/davd.db`, and enforces cryptographic pairing with `davd.key`:
     - If `<backup-dir>/davd.key` is present, validates it is 32 bytes and **always** restores it atomically alongside `davd.db` (mode `0600`), logging `key_changed: true|false` in the `admin_restore` audit event so the restored database and key never diverge. The backup's `davd.key.previous` is restored with it when present; otherwise any `davd.key.previous` in `data_dir` is removed (`previous_key_restored: true|false`).
     - If `<backup-dir>/davd.key` is absent while `<data_dir>/davd.key` exists, **fails closed** (`exit 1`) unless `--keep-existing-key` is passed explicitly—preventing silent invalidation of stored token HMACs and encrypted IdP refresh tokens.
     - Removes stale `davd.db-wal` and `davd.db-shm`, atomically installs `davd.db` (and `davd.format` if present) with mode `0600`, fsyncs `data_dir`, and emits audit event `admin_restore`.
   - **Manual restore** (if restoring from outside the `davd` binary):
     ```sh
     # Ensure davd is stopped first!
     # CRITICAL: remove -wal and -shm so stale WAL frames are never replayed onto the restored DB.
     rm -f /var/lib/davd/davd.db /var/lib/davd/davd.db-wal /var/lib/davd/davd.db-shm
     install -o davd -g davd -m 0600 /backups/pre-<version>/davd.db /var/lib/davd/davd.db
     install -o davd -g davd -m 0600 /backups/pre-<version>/davd.key /var/lib/davd/davd.key
     # Restore davd.key.previous only if the backup has one; otherwise remove any stale copy.
     if [ -f /backups/pre-<version>/davd.key.previous ]; then
       install -o davd -g davd -m 0600 /backups/pre-<version>/davd.key.previous /var/lib/davd/davd.key.previous
     else
       rm -f /var/lib/davd/davd.key.previous
     fi
     ```
3. Restore the previous `config.yaml` and previous `davd` binary / container image.
4. Start the previous `davd` release and verify `/healthz` and `/readyz`.
5. If files were uploaded or deleted between the upgrade and rollback, run `davd admin reconcile` while the server is stopped (or let startup reconciliation complete) to resync `used_bytes` with disk.

> **Security & data caveat on DB rollback**: Any user provisioning, newly minted App Passwords/OAuth grants, or token/user revocations performed *after* the pre-upgrade backup are lost when restoring the snapshot. In particular, if a token was revoked or a user disabled after the upgrade, that revocation is reverted by the rollback — operators MUST immediately re-apply any security revocations (or run `davd admin rotate-key` if credential compromise is suspected).

---

## 8. Observability, Audit Events & Exit Codes

### 8.1 Structured Audit Events

All administrative upgrade and recovery actions emit structured slog entries tagged `audit=true`:

| Event | Status | Attributes |
| --- | --- | --- |
| `admin_backup` | Implemented | `dest`, `key_backed_up`, `previous_key_backed_up`, `format_backed_up` |
| `admin_reconcile` / `reconcile_completed` | Implemented | `users_scanned`, `shares_scanned`, `total_bytes`, `non_nfc_count` |
| `admin_rotate_key` | Implemented | `data_dir`, `mode`, `old_key_fingerprint`, `new_key_fingerprint` (+ `stale_credentials`, `stale_refresh_tokens` for `drop_previous`) |
| `admin_migrate_up` | Implemented | `from_version`, `to_version`, `applied_count`, `from_storage_format`, `to_storage_format`, `duration_ms` |
| `auto_migrate_up` | Implemented | `from_version`, `to_version`, `applied_count`, `from_storage_format`, `to_storage_format`, `duration_ms` |
| `admin_restore` | Implemented | `source`, `restored_schema_version`, `key_restored`, `key_changed`, `previous_key_restored` |

### 8.2 Prometheus Metrics (`metrics_listen`)

- `davd_build_info{version,schema_version,storage_format}`: Constant gauge with value `1` exposing the running release and active schema/storage versions for upgrade verification and fleet alerting.

### 8.3 CLI Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (server exited cleanly, migration applied or already up to date, `migrate status --check` up to date) |
| `1` | Operational error (invalid config, `davd.lock` held, schema mismatch `current != target`, SQL migration failure, integrity check failure, backup/restore error, healthcheck failure) |
| `2` | Invalid CLI usage, unknown subcommand, or bad flags |
| `3` | `davd admin migrate status --check`: pending migrations exist |

---

## 9. Testing & Release Verification Requirements

Every release that adds a migration, changes configuration schema, or modifies persistent formats MUST satisfy these automated checks before tagging:

1. **Fresh-install bootstrap**: Opening a brand-new `data_dir` initializes `davd.db` at `target`, writes `davd.format`, and passes all store and server tests.
2. **Historical upgrade matrix**: For every released schema version `v ∈ [1, target - 1]`, construct a SQLite database at version `v` seeded with representative rows (users, App Passwords, OAuth clients/codes/tokens where applicable, shares, `auth_epoch`), run `migrate up` to `target`, verify `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, and verify all seeded records work through the current store and auth layers.
3. **Migration idempotency**: Running `migrate up` a second time performs zero DDL and preserves all data (`TestMigrationsIdempotentAndReopen`, *Implemented*).
4. **Fail-closed version guards & zero-mutation inspection**:
   - Server startup (`OpenModeBootstrap`, `auto_migrate: false`) on an existing DB with `current < target` returns an error (citing the configured `--config` path) without modifying `davd.db`.
   - Server startup (both `auto_migrate: false` and `auto_migrate: true`) and `migrate up` on a DB with `current > target` or a newer `davd.format` return an error without modifying `davd.db`.
   - Server startup on an existing 0-byte `davd.db` fails closed rather than overwriting it.
   - `davd admin migrate status` (`OpenModeInspect`) on an uninitialized, pending, up-to-date, or newer-than-binary DB performs zero writes (verified on a read-only file/checksum check; never creates `davd.db` or `goose_db_version`).
   - `davd admin backup` (`OpenModeRaw`) succeeds against both `current < target` and `current > target` databases without mutating them or triggering WAL conversion.
5. **Opt-in `auto_migrate` behavior**: Starting `davd` with `auto_migrate: true` against a `current < target` DB acquires `davd.lock`, applies pending SQLite and `storage_format` migrations cleanly without creating any automatic backup directories, emits `auto_migrate_up`, and serves traffic.
6. **Single-instance lock enforcement**: Attempting to start a second server or run `davd admin migrate up` while `davd.lock` is held fails immediately (`exit 1`) without touching `.davd-tmp` or `davd.db`.
7. **Backup & restore round-trip**: With active WAL changes, run `davd admin backup`, apply a subsequent migration, run `davd admin restore` (confirming `-wal`/`-shm` removal, `davd.key` pairing, and fail-closed rejection when `davd.key` is absent without `--keep-existing-key`), and verify the restored DB passes `PRAGMA integrity_check` and matches the pre-migration schema and rows.
