# `davd`

A small, fast, security-first multi-user WebDAV server (RFC 4918 Class 1 & 2) written in Go with native OpenID Connect (OIDC) authentication, scoped App Passwords, strict `os.Root` filesystem confinement, per-account quotas, and group-based shared spaces.

## Highlights

- **OIDC-native identity**: Bearer JWT access tokens (with rate-limited JWKS caching and RFC 9728 metadata) plus an embedded self-service portal (`/_/account`) using Authorization Code + PKCE (`S256`) to mint scoped per-device App Passwords (`davd_<key_id>_<secret><checksum>`) for native OS WebDAV clients.
- **Strict tenant isolation**: Per-request `os.Root` confinement over immutable `(issuer, sub)` canonical user directories, symlink refusal (`O_NOFOLLOW`), NFC path normalization, atomic committed `PUT` staging (`.davd-tmp/` + `fsync`), and `user.davd.props` xattr dead properties.
- **Multi-user & shared spaces**: Private user homes at `/dav/home/` and group-authorized shared spaces at `/dav/shared/<name>/`, each with its own storage root, lock store, and quota account.
- **Zero-config secrets**: Auto-generates `<data_dir>/davd.key` (mode `0600`) on first start and derives all subkeys via HKDF-SHA256.
- **Constant-memory streaming & low-syscall `PROPFIND`**: Zero-copy `sendfile` downloads, pooled 64 KiB upload buffers, batched `fstatat` `PROPFIND` listings with optional `gzip`.

## Deployment Topology

`davd` speaks plaintext HTTP/1.1 behind a TLS-terminating reverse proxy (Caddy, Nginx, Envoy, or Traefik). The reverse proxy provides TLS termination only—`davd` never trusts proxy identity headers (`Remote-User`, `X-Forwarded-User`, etc.) and requires `X-Forwarded-Proto: https` from a `trusted_proxies` peer (or Unix socket) before accepting credentials or issuing session cookies.

`data_dir` must be a local POSIX filesystem exclusive to `davd` with `user.*` extended attribute support (ext4, XFS, Btrfs, ZFS, APFS; never NFS). `davd` probes xattr support on startup and refuses to start without it.

## Configuration

`davd` reads a single strict YAML file (default `/etc/davd/config.yaml`, overridable via `--config`). Unknown keys or invalid values abort startup. See [deploy/config.example.yaml](./deploy/config.example.yaml):

```yaml
public_url: https://dav.example.com
listen: 127.0.0.1:8080 # or unix:/run/davd/davd.sock
data_dir: /data
trusted_proxies: [127.0.0.1/32, ::1/128]
oidc:
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: /run/secrets/davd_oidc_secret
required_group: dav-users     # optional
default_quota: 50GiB          # optional
metrics_listen: 10.0.0.5:9090 # optional; dedicated listener only
shares:                       # optional
  - name: team
    quota: 500GiB
    access:
      engineering: write
      design: read
```

### OIDC Provider Setup (e.g., authentik)

1. Create an OAuth2/OIDC Confidential client with:
   - Redirect URI: `https://<your-public-url>/_/callback`
   - Scopes: `openid`, `profile`, `email`, `offline_access`
   - Asymmetric JWT signing (`RS256`, `ES256`, `ES384`, or `EdDSA`)
   - Access token `aud` containing `client_id` and a `groups` claim (or `groups` exposed via `userinfo`)
2. Save the client secret into `oidc.client_secret_file` (mode `0600`).

## Running with Docker Compose

Ready-to-use hardened production manifests live in [deploy/](./deploy/):

- [deploy/docker-compose.yml](./deploy/docker-compose.yml) — `davd` (`read_only: true`, `cap_drop: [ALL]`, non-root `65532:65532`, private internal network) fronted by Caddy TLS
- [deploy/Caddyfile](./deploy/Caddyfile) — Caddy reverse proxy with unbuffered streaming (`flush_interval -1`)
- [deploy/nginx.conf](./deploy/nginx.conf) — Nginx reverse proxy with `proxy_request_buffering off`, `proxy_buffering off`, `client_max_body_size 0`
- [deploy/davd.service](./deploy/davd.service) — Hardened systemd unit (`TimeoutStopSec=35s`)

## Connecting WebDAV Clients

Visit `https://<your-public-url>/_/account` to sign in via OIDC and mint a per-device App Password (30, 90, or 365 days; optional read-only and folder prefix scopes).

- **macOS Finder**: Go → Connect to Server (`⌘K`) → `https://dav.example.com/dav/home/`
- **Windows Explorer**: `net use Z: "https://dav.example.com/dav/home/" /user:<email> "<app-password>"`
- **Cyberduck / GNOME Files / KDE Dolphin**: Connect to `https://dav.example.com/dav/home/` with Basic Auth
- **rclone**:
  ```sh
  rclone config create davd webdav url="https://dav.example.com/dav/home/" vendor=other user="<email>" pass="$(rclone obscure '<app-password>')"
  ```

## Administration CLI

```sh
davd admin users list
davd admin users show <user-id>
davd admin users disable <user-id>
davd admin users enable <user-id>
davd admin users delete <user-id>      # disables + revokes tokens; purged after 30 days
davd admin quota set <user-id> <size|default>
davd admin tokens list [--user <user-id>]
davd admin tokens revoke <key-id>
davd admin reconcile                   # heal quota drift and report non-NFC filenames
davd admin backup <dest-dir>           # online SQLite VACUUM INTO snapshot + davd.key
davd admin rotate-key                  # replace davd.key (invalidates sessions/tokens/refresh tokens)
```

## Backup & Restore

Everything lives in `data_dir` (`davd.db`, `davd.key`, `users/`, `shares/`):

1. **Backup**:
   - Run `davd admin backup /backups/$(date +%F)` to write a consistent online SQLite snapshot (`davd.db`) and a `0600` copy of `davd.key`.
   - Snapshot `users/` and `shares/` with your filesystem/backup tool (preserving extended attributes, e.g. `rsync -aX` or ZFS/Btrfs snapshots).
2. **Restore**:
   - Stop `davd`, restore `davd.db`, `davd.key` (mode `0600`), `users/`, and `shares/` into `data_dir`.
   - Start `davd`: startup reconciliation automatically heals any quota drift between the DB snapshot and files.
   - If `davd.key` is lost, files and user accounts remain intact—users simply sign in again at `/_/account` and mint new App Passwords.

## Health Checks & Metrics

- `/healthz`: Liveness probe (also usable from distroless containers via `/davd healthcheck`).
- `/readyz`: Readiness probe (SQLite ping + `data_dir` writability, gated on initial startup OIDC discovery).
- `/metrics`: Prometheus metrics served exclusively on `metrics_listen` when configured.

## Development & Verification

```sh
go test -race ./...
docker compose -f deploy/docker-compose.dev.yml --profile litmus run --rm --build litmus
```
