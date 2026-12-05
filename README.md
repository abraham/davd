# davd

[![Go Version](https://img.shields.io/github/go-mod/go-version/abraham/davd)](https://go.dev/)
[![CI](https://img.shields.io/github/actions/workflow/status/abraham/davd/ci.yml?branch=main)](https://github.com/abraham/davd/actions/workflows/ci.yml)

A small, fast, security-first multi-user WebDAV server (RFC 4918 Class 1 & 2) in Go with native OpenID Connect (OIDC) authentication, scoped App Passwords, strict `os.Root` filesystem confinement, per-account quotas, and group-based shared spaces.

`davd` runs behind a TLS-terminating reverse proxy (Caddy, Nginx, Envoy, or Traefik). It never trusts proxy identity headers and requires a local POSIX `data_dir` with `user.*` xattr support.

## Features

- **OIDC-native auth**: Bearer JWT access tokens (rate-limited JWKS cache + RFC 9728 metadata) and a built-in `/_/account` portal (Authorization Code + PKCE) to mint scoped per-device App Passwords (`davd_<key_id>_<secret><checksum>`) for native OS clients.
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
  issuer: https://auth.example.com/application/o/davd/
  client_id: davd
  client_secret_file: /run/secrets/davd_oidc_secret
required_group: dav-users     # optional
default_quota: 50GiB          # optional
metrics_listen: 10.0.0.5:9090 # optional; /metrics on dedicated listener
shares:                       # optional
  - name: team
    quota: 500GiB
    access: { engineering: write, design: read }
```

Configure your OIDC client with redirect URI `https://<your-public-url>/_/callback`, scopes `openid profile email offline_access`, asymmetric JWT signing (`RS256`/`ES256`/`ES384`/`EdDSA`), and `aud` containing `client_id`. Ready-to-use Docker Compose, Caddy, Nginx, and systemd manifests are in [deploy/](./deploy/).

## Connecting Clients

Sign in at `https://<your-public-url>/_/account` to create vaults, mint scoped App Passwords (30, 90, or 365 days; optional read-only), and copy connection snippets for macOS Finder, Windows Explorer, Linux, and `rclone`. See [docs/AUTH.md](./docs/AUTH.md) for the full authentication specification, including the planned vault-scoped OAuth 2.0 flow for apps.

## CLI & Operations

```sh
davd --config /etc/davd/config.yaml
davd healthcheck [--config PATH]                 # probes /healthz (/readyz for readiness)
davd admin users list|show|disable|enable|delete <user-id>
davd admin tokens list [--user <user-id>] | revoke <key-id>
davd admin quota set <user-id> <size|default>
davd admin reconcile                             # heal quota drift & report non-NFC names
davd admin backup <dest-dir>                     # online SQLite snapshot + davd.key
davd admin rotate-key                            # replace davd.key (invalidates tokens/sessions)
```

## Development

```sh
go test -race -shuffle=on ./...
golangci-lint run ./...
docker compose -f deploy/docker-compose.dev.yml --profile litmus run --rm --build litmus
```

On Linux, installing `strace` enables the syscall-count tests for `PROPFIND` and `sendfile` (CI sets `DAVD_REQUIRE_STRACE=1` so they cannot be skipped).
