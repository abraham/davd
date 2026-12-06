# davd

[![Go Version](https://img.shields.io/github/go-mod/go-version/abraham/davd)](https://go.dev/)
[![CI](https://img.shields.io/github/actions/workflow/status/abraham/davd/ci.yml?branch=main)](https://github.com/abraham/davd/actions/workflows/ci.yml)

A small, fast, security-first multi-user WebDAV server (RFC 4918 Class 1 & 2) in Go with native OpenID Connect (OIDC) authentication (built and tested for [Pocket ID](https://pocket-id.org); any standards-compliant provider works), scoped App Passwords, strict `os.Root` filesystem confinement, per-account quotas, and group-based shared spaces.

`davd` runs behind a TLS-terminating reverse proxy (Caddy, Nginx, Envoy, or Traefik). It never trusts proxy identity headers and requires a local POSIX `data_dir` with `user.*` xattr support.

## Features

- **OIDC sign-in, vault-scoped credentials**: Users sign in to the `/_/account` portal with OIDC (Authorization Code + PKCE). Apps get vault-scoped access either through davd's built-in OAuth 2.0 authorization server (RFC 9728/8414 discovery, dynamic client registration, PKCE, rotating refresh tokens) or through per-device App Passwords for native OS clients. IdP tokens are never accepted on `/dav`.
- **Strict tenant isolation**: Per-request `os.Root` confinement keyed by immutable `(issuer, sub)`, symlink refusal (`O_NOFOLLOW`), NFC path normalization, atomic staged `PUT`s, and xattr dead properties.
- **Shared spaces & quotas**: Private homes at `/dav/home/`, group-ACL shares at `/dav/shared/<name>/`, per-user/share quotas, and a 1% free-space floor.
- **Fast & zero-config secrets**: Auto-generates `<data_dir>/davd.key` (HKDF-SHA256 subkeys), preserves zero-copy `sendfile` downloads, and streams batched `PROPFIND` responses with `gzip`.

## Quick Start

```sh
# Container image (linux/amd64, linux/arm64)
docker pull ghcr.io/abraham/davd:latest

# Or build from source (Go 1.27+)
go install github.com/abraham/davd/cmd/davd@latest
```

Create `/etc/davd/config.yaml` (see [deploy/config.example.yaml](./deploy/config.example.yaml)):

```yaml
public_url: https://dav.example.com
listen: 127.0.0.1:8080 # or unix:/run/davd/davd.sock
data_dir: /data
trusted_proxies: [127.0.0.1/32, ::1/128]
oidc:
  issuer: https://id.example.com # Pocket ID APP_URL, exactly (no trailing slash)
  client_id: 00000000-0000-0000-0000-000000000000 # Pocket ID client ID
  client_secret_file: /run/secrets/davd_oidc_secret
required_group: dav-users     # optional; Pocket ID group name
default_quota: 50GiB          # optional
metrics_listen: 10.0.0.5:9090 # optional; /metrics on dedicated listener
shares:                       # optional
  - name: team
    quota: 500GiB
    access: { engineering: write, design: read }
```

### Pocket ID

In Pocket ID, open **Administration → OIDC Clients → Add OIDC Client**:

1. **Callback URL**: `https://<your-public-url>/_/callback` (exact; no wildcards). Leave **Public Client** off and turn **PKCE** on.
2. **Allowed User Groups**: pick the groups that may use davd (new clients allow nobody until you do).
3. Save, then put the client ID in `oidc.client_id` and the client secret in `oidc.client_secret_file`. Set `oidc.issuer` to Pocket ID's `APP_URL` exactly.

Use Pocket ID group **names** (not friendly names) in `required_group` and `shares[].access`. Pocket ID's default 30-day sliding refresh-token lifetime is enough, because davd refreshes every hour. Removing a user from the client's allowed groups, disabling them, or deleting them in Pocket ID locks them out of davd within an hour. See [docs/AUTH.md §7](./docs/AUTH.md#7-oidc-provider-configuration) for details and for other providers.

Ready-to-use Docker Compose, Caddy, Nginx, and systemd manifests are in [deploy/](./deploy/).

## Connecting Clients

Sign in at `https://<your-public-url>/_/account` to create vaults, mint vault-scoped App Passwords (30, 90, or 365 days; optional read-only), and copy connection snippets for macOS Finder, Windows Explorer, Linux, and `rclone`. OAuth-capable apps can instead be given the server or vault URL (for example `https://<your-public-url>/dav/home/Notes/`); they discover davd's authorization server, you approve access to one vault in the browser, and the app appears under **Connected Apps** on that vault's page. See [docs/AUTH.md](./docs/AUTH.md) for the full authentication specification and [docs/WEBDAV.md](./docs/WEBDAV.md) for the WebDAV protocol specification.

## CLI & Operations

```sh
davd --config /etc/davd/config.yaml [--auto-migrate]
davd version                                     # build, schema, and storage format versions
davd healthcheck [--config PATH] [--ready]       # probes /healthz (--ready: /readyz)
davd admin users list|show|disable|enable|delete <user-id>
davd admin tokens list [--user <user-id>] | revoke <key-id> | revoke-grant <grant-id>
davd admin quota set <user-id> <size|default>
davd admin reconcile                             # heal quota drift & report non-NFC names (server stopped)
davd admin migrate status [--check] | up         # inspect or apply forward schema migrations
davd admin backup <dest-dir>                     # online SQLite snapshot + davd.key (+ previous) + davd.format
davd admin restore [--keep-existing-key] <dir>   # offline integrity-checked backup restore
davd admin rotate-key                            # replace davd.key (server stopped; invalidates tokens/sessions)
davd admin rotate-key --keep-previous            # routine rotation: keep old key until credentials re-key
davd admin rotate-key --drop-previous [--force]  # finish a routine rotation
```

See [docs/UPGRADES.md](./docs/UPGRADES.md) for server upgrades, schema migrations, and backup/restore; [docs/STORAGE.md](./docs/STORAGE.md) for the storage engine, confinement, and quotas; [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md) for deployment, reverse-proxy trust, and configuration; [docs/OBSERVABILITY.md](./docs/OBSERVABILITY.md) for logging, audit events, Prometheus metrics, and operational CLI behavior; and [docs/SECURITY.md](./docs/SECURITY.md) for the security architecture, cryptographic design, threat model, and incident response playbooks.

## Development

```sh
go test -race -shuffle=on ./...
golangci-lint run ./...
docker compose -f deploy/docker-compose.dev.yml --profile litmus run --rm --build litmus
```

For a local dev server, use VS Code's Run and Debug view (`go run` fetches Caddy; nothing is installed and no CA is added to your keychain; state lives in `.devdata/`):

- **davd dev server (portal)** starts a Caddy TLS proxy (`https://localhost:8443` → davd, `https://localhost:8444` → mock IdP) and the mock OIDC provider [cmd/davd-devidp](./cmd/davd-devidp), then debugs davd built with `-tags davddev` using [deploy/config.local.yaml](./deploy/config.local.yaml) and opens `https://localhost:8443/_/login` in your browser once davd is listening. Accept the browser's certificate warnings for both ports, and sign in on the mock form as any username and groups (no password). The `davddev` build trusts Caddy's local CA only for OIDC calls, via `DAVD_DEV_EXTRA_CA_FILE`.
- **davd dev server (davdtest)** serves only `/dav` with stub Basic auth (password = username), e.g. `curl -k -u alice:alice -X MKCOL https://localhost:8443/dav/home/notes/`.

On Linux, installing `strace` enables the syscall-count tests for `PROPFIND` and `sendfile` (CI sets `DAVD_REQUIRE_STRACE=1` so they cannot be skipped). See [docs/TESTING.md](./docs/TESTING.md) for the full testing and verification specification.

## License

[MIT](./LICENSE)
