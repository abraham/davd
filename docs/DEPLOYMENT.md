# `davd` Deployment, Networking & Configuration Specification

This document specifies `davd`'s deployment topology, configuration schema, reverse-proxy trust model, HTTP/1.1 transport and timeout architecture, health probes, and container/systemd hardening. It defines the target production contract for `davd`.

---

## 1. Overview & Deployment Invariants

`davd` runs as a single static Go binary speaking plaintext HTTP/1.1 on a loopback TCP address or Unix domain socket behind a TLS-terminating reverse proxy (Caddy, Nginx, Envoy, or Traefik). It requires an exclusive local POSIX `data_dir` with `user.*` extended attributes and outbound HTTPS egress to its configured OIDC provider (`oidc.issuer`).

| Capability | Mechanism | Status |
| --- | --- | --- |
| **Strict YAML configuration** | Single file (`/etc/davd/config.yaml`), `KnownFields(true)`, fail-closed validation | Partial (world-readable secret `WARN`, `/0` `trusted_proxies` & port-`0` rejection, wildcard `metrics_listen` collision check, exit code `78` planned) |
| **TCP & Unix-socket listeners** | `listen: 127.0.0.1:8080` or `unix:/run/davd/davd.sock` | Partial (socket `0660` mode, live-socket detection & empty `trusted_proxies` guard planned) |
| **Trusted-proxy resolution** | CIDR allowlist + Unix auto-trust, right-to-left `X-Forwarded-For`, rightmost `X-Forwarded-Proto` | Partial (`ip:port` `X-Forwarded-For` tokens, missing-`X-Forwarded-For` `WARN` & `RequireHTTPS` on `/.well-known/oauth-*` planned) |
| **Proxy auth-header stripping** | Unconditional removal of `Remote-User`, `X-Forwarded-User/Email/Groups`, `X-Auth-Request-*` | Implemented |
| **HTTP/1.1 streaming timeouts & shutdown** | `ReadHeaderTimeout: 10s`, `IdleTimeout: 120s`, `60s` per-request body inactivity deadline, `30s` drain | Partial (`MaxHeaderBytes: 64 KiB`, metrics `WriteTimeout`/`MaxHeaderBytes`, forced close after drain & fresh shutdown-hook context planned) |
| **Per-principal concurrency cap** | Fixed `32` concurrent `/dav` requests per principal (`2 s` bounded wait, then `429`) | Planned |
| **Local-only health & metrics isolation** | `/metrics` on `metrics_listen` only; `/healthz` & `/readyz` reject proxied requests; `/readyz` checks local dependencies only | Partial (`/metrics` isolated; forwarding-header rejection, `/readyz` result caching & removal of the `oidc` readiness gate planned) |
| **Distroless `healthcheck` CLI** | `davd healthcheck [--config PATH] [--ready]` | Partial (`--ready` flag planned) |
| **Hardened container & systemd packaging** | Static Go binary in `distroless/static-debian13:nonroot`, SBOM + provenance, systemd sandboxing | Partial (digest-pinned base images, release `latest` tagging fix, Compose Unix-socket topology/`tmpfs`/log rotation/`pids_limit`/`nofile`, systemd `StateDirectory`/`LimitNOFILE`/syscall filter/restart policy planned) |

### Core Invariants

1. **TLS termination is mandatory and external (v1)**: `davd` never terminates TLS itself and has no insecure or development bypass mode. Every `/dav/*`, `/_/*`, `/`, and `/.well-known/oauth-*` request MUST arrive with `X-Forwarded-Proto: https` from a trusted proxy peer; otherwise `davd` responds `403 Forbidden` before inspecting credentials. Only the local `/healthz` and `/readyz` probes are exempt (§4.4).
2. **Reverse proxy provides transport only, never identity**: Proxy authentication headers are stripped unconditionally on every request. All user authentication is performed by `davd` itself (see [AUTH.md](./AUTH.md)).
3. **Opinionated, minimal configuration**: Only deployment-specific inputs (URLs, listener addresses, `data_dir`, proxy trust CIDRs, OIDC client credentials, optional group/quotas/shares/metrics/`auto_migrate`) are configurable. All timeouts, limits, cryptographic derivations, and protocol rules are fixed in code.
4. **Fail closed on startup**: Unknown YAML keys, trailing YAML documents, missing required keys, non-HTTPS URLs, unreadable secret files, missing `user.*` xattr support, or a locked `data_dir` abort startup before binding listeners or mutating state. Configuration errors exit with a distinct code (`78`, §2.3) so supervisors do not restart-loop on a config that can never succeed.
5. **Zero-config internal secrets**: Operators supply only `oidc.client_secret_file`. All internal keys (cookie encryption/signing, token pepper, refresh-token encryption) are derived via HKDF-SHA256 from `<data_dir>/davd.key`, auto-generated (`0600`) on first start.
6. **Single-node exclusive topology**: Exactly one `davd` process may serve a given `data_dir` at a time (enforced by `<data_dir>/davd.lock`; see [UPGRADES.md](./UPGRADES.md) §5.1).

---

## 2. Configuration Schema (`/etc/davd/config.yaml`)

`davd` reads a single YAML file (default `/etc/davd/config.yaml`, overridable via `--config PATH`). Environment-variable layering and multi-file merges are intentionally not supported; the sole runtime environment variables honored are Go's standard TLS CA variables (`SSL_CERT_FILE`, `SSL_CERT_DIR`), which are rarely needed for private IdP CAs (§6.3).

### 2.1 Decoding & Validation Rules

- **Strict decoding**: Decoded with `go.yaml.in/yaml/v4` `KnownFields(true)`. Empty files, unknown keys, type mismatches, or trailing YAML documents abort startup (`exit 1`).
- **Complete key reference**:

| Key | Type | Required | Default | Validation & Semantics |
| --- | --- | --- | --- | --- |
| `public_url` | string | **Yes** | — | Must be `https://` with non-empty host; no userinfo, path (other than empty/`/`), query, or fragment. Used for OIDC callback URL, OAuth issuer/metadata, `Destination` origin validation, and `If`-header `PublicHost`. |
| `listen` | string | No | `127.0.0.1:8080` | `host:port` (TCP, port `1–65535`; port `0` is rejected) or `unix:/abs/path.sock` (non-empty, NUL-free). |
| `data_dir` | string | No | `/data` | Non-whitespace, NUL-free local POSIX directory path (cleaned via `filepath.Clean`). Must support `user.*` xattrs. systemd deployments set `data_dir: /var/lib/davd` (§7.3). |
| `trusted_proxies` | `[]string` | No | `["127.0.0.1/32", "::1/128"]` | List of CIDR prefixes (e.g. `10.0.0.5/32`). IPv4-mapped IPv6 prefixes are normalized to IPv4. Zero-length prefixes (`0.0.0.0/0`, `::/0`, or `::ffff:0:0/96`) are **rejected** because they would trust every peer and defeat `RequireHTTPS` and per-IP rate limits. An explicit empty list (`[]`) is **rejected** when `listen` is TCP (since no TCP request could pass `RequireHTTPS`) and permitted only when `listen` is `unix:`. |
| `oidc.issuer` | string | **Yes** | — | Must be `https://` with non-empty host; path allowed (e.g. `/application/o/davd/`); no userinfo, query, or fragment. **Immutable** once users exist (changing it alters canonical user IDs; see [UPGRADES.md](./UPGRADES.md) §6.3). |
| `oidc.client_id` | string | **Yes** | — | Non-empty OIDC client identifier. |
| `oidc.client_secret_file` | string | **Yes** | — | Path to a regular, readable file containing a non-empty trimmed secret. Must not be a directory. Startup logs a `WARN` if file permissions are world-readable (`mode & 0004 != 0`). Redacted via `slog.LogValuer`. Every `davd` subcommand that loads the config (`serve`, `admin`, `healthcheck --config`) reads this file, so it must stay readable by the service user while `davd` is stopped (container: owner `65532`, mode `0400`, §7.2; systemd: `root:davd`, mode `0440`, §7.3). |
| `required_group` | string | No | unset | When set, must be non-whitespace; only users carrying this group in their OIDC claims/snapshot may sign in or authenticate. |
| `default_quota` | byte size | No | unlimited (`0`) | Per-user default home quota (overridable per user via `davd admin quota set`). |
| `metrics_listen` | string | No | unset (disabled) | TCP `host:port` (port `1–65535`) for the dedicated Prometheus `/metrics` listener. Must not share a port with TCP `listen` when the hosts are equal or either host is a wildcard (`""`, `0.0.0.0`, `::`). Bind to loopback or a private management IP only. |
| `auto_migrate` | bool | No | `false` | When `true` (or `--auto-migrate` CLI flag), applies pending forward schema/storage migrations on startup under `davd.lock` (see [UPGRADES.md](./UPGRADES.md) §4.3). |
| `shares` | `[]Share` | No | empty | Configured shared spaces mounted at `/dav/shared/<name>/`. |
| `shares[].name` | string | **Yes** (per share) | — | Unique across `shares`; matches `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`, max length `128`. |
| `shares[].quota` | byte size | No | unlimited (`0`) | Share-level storage quota (writes into a share are charged to the share). |
| `shares[].access` | `map[string]string` | **Yes** (per share) | — | Non-empty map of non-empty IdP group name → `"read"` or `"write"`. |

### 2.2 Byte-Size Grammar

`default_quota` and `shares[].quota` accept a strictly positive base-10 integer (`> 0`, no `int64` overflow) with an optional case-sensitive unit suffix:

| Suffix | Multiplier | Suffix | Multiplier |
| --- | --- | --- | --- |
| *(none)* or `B` | `1` | — | — |
| `KB` | `10^3` | `KiB` | `2^10` |
| `MB` | `10^6` | `MiB` | `2^20` |
| `GB` | `10^9` | `GiB` | `2^30` |
| `TB` | `10^12` | `TiB` | `2^40` |
| `PB` | `10^15` | `PiB` | `2^50` |

### 2.3 Process Exit Codes

| Code | Meaning | Supervisor Action |
| --- | --- | --- |
| `0` | Clean exit (including signal-initiated shutdown, §4.5) | None |
| `1` | Runtime or environmental failure (listener bind error, locked `data_dir`, missing xattr support, SQLite/storage open failure, shutdown hook failure) | Restart with backoff |
| `2` | Invalid CLI usage (unknown subcommand, bad flags) | Do not restart |
| `78` (`EX_CONFIG`) | Configuration file unreadable, undecodable, or failing validation (§2.1), including an unreadable `client_secret_file` | Do not restart (`RestartPreventExitStatus=78`, §7.3) |

---

## 3. Trusted-Proxy Algorithm & Header Hygiene

`server.TrustedProxy` runs as global middleware on the main HTTP server before routing, access logging, rate limiting, and authentication.

### 3.1 Peer Trust Classification

1. **Unix domain socket peer** (detected via `http.Server.ConnContext` tagging `*net.UnixConn`, or `RemoteAddr == "@"`): Always classified as `TrustedProxy = true`.
2. **TCP peer**: Parse `r.RemoteAddr` (unmapping IPv4-in-IPv6 addresses) and check containment in `trusted_proxies`. If matched, `TrustedProxy = true`; otherwise `TrustedProxy = false`.

When `TrustedProxy == false`:
- `ClientInfo.IP` is set strictly to the immediate TCP peer IP.
- `ClientInfo.IsHTTPS` is forced to `false` (all `X-Forwarded-*` headers from untrusted peers are completely ignored).

### 3.2 Right-to-Left `X-Forwarded-For` Resolution

When `TrustedProxy == true`, `ClientInfo.IP` is resolved from all `X-Forwarded-For` header lines by splitting on `,` and walking tokens **right-to-left**:

1. Trim whitespace and parse each token as a bare IP (`netip.ParseAddr`) or, failing that, as `ip:port` / `[ipv6]:port` (`netip.ParseAddrPort`, port discarded), since some load balancers append the client port. Addresses are unmapped from IPv4-in-IPv6.
2. **Fail closed on malformed entries**: If any token fails to parse (e.g. `unknown`, RFC 7239 obfuscated identifiers, or garbage) before an untrusted IP is found, stop walking immediately and fall back to the most recently walked valid IP — the leftmost trusted hop reached — or, if none was walked, the peer IP for TCP / invalid addr for direct Unix probes. An attacker prepending garbage or spoofed IPs to the left can never bypass right-to-left parsing.
3. Skip tokens matching `trusted_proxies` and return the **first untrusted IP** encountered.
4. If every entry in the chain belongs to `trusted_proxies`, return the leftmost valid trusted IP (or peer IP if header was absent).

**Rate-limit bucket collapse**: Whenever resolution falls back to a proxy address (missing header, malformed token, or an all-trusted chain), every client behind that proxy shares a single per-IP rate-limit bucket (`600 req/min`, `20` auth failures/min), allowing one abusive client to lock out everyone. Trusted proxies MUST therefore always append the real client IP (§5.1). When a trusted peer sends a non-probe request without `X-Forwarded-For`, or a token is malformed, `davd` logs a `WARN` (rate-limited to once per peer address per `10 min`) identifying the misconfigured proxy.

### 3.3 `X-Forwarded-Proto` & `RequireHTTPS`

- When `TrustedProxy == true`, `ClientInfo.IsHTTPS` is `true` **if and only if** the rightmost comma-separated token of the last `X-Forwarded-Proto` header line equals `"https"` (case-insensitive).
- `RequireHTTPS` guards `/dav/*`, `/_/*`, `/`, and `/.well-known/oauth-*`, returning `403 Forbidden` when `!ClientInfo.IsHTTPS`. Applying it to discovery metadata keeps proxy misconfiguration fail-closed and uniformly visible instead of letting discovery succeed while every other route returns `403`.
- `davd` intentionally ignores RFC 7239 `Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Port`, and `X-Real-IP` headers so there is a single unambiguous forwarding contract with no parser-differential risk between proxies. All absolute URLs (OIDC callback, OAuth metadata, `Destination` validation) are derived from `public_url`, never from request headers.

### 3.4 Unconditional Proxy Identity Header Stripping

On **every** request (trusted or untrusted), `TrustedProxy` deletes the following headers before passing the request downstream:

- `Remote-User`, `X-Remote-User`
- `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`
- `X-Auth-Request-User`, `X-Auth-Request-Email`, `X-Auth-Request-Groups`

---

## 4. HTTP/1.1 Transport, Timeouts, Concurrency & Listeners

### 4.1 Protocol & Timeout Architecture

`davd` serves **HTTP/1.1 only** (`http.Protocols.SetHTTP1(true)`; no h2c). Reverse proxies speak HTTP/1.1 to local/internal upstreams by default while terminating HTTP/2 or HTTP/3 on the public TLS edge; disabling h2c avoids unnecessary complexity and preserves predictable `sendfile` and `Expect: 100-continue` behavior.

Global `http.Server.ReadTimeout` and `WriteTimeout` MUST remain unset (`0`) on the main listener because they measure total request duration and would abort legitimate multi-gigabyte WebDAV transfers. Slowloris and stalled connections are instead bounded by fixed header, idle, and per-request **inactivity** deadlines:

| Listener | Setting | Fixed Value | Purpose |
| --- | --- | --- | --- |
| **Main (`listen`)** | `ReadHeaderTimeout` | **`10 s`** | Bounds slow-header Slowloris attacks |
| **Main (`listen`)** | `IdleTimeout` | **`120 s`** | Reaps idle HTTP/1.1 keep-alive connections |
| **Main (`listen`)** | `ReadTimeout` / `WriteTimeout` | **`0` (unset)** | Allows arbitrarily large streaming transfers |
| **Main (`listen`)** | `BodyInactivityTimeout` | **`60 s`** | Per-request read/write inactivity deadline via `http.ResponseController`, refreshed at most once per `1 s` during active I/O and cleared (`time.Time{}`) before returning keep-alive connections to the pool |
| **Main (`listen`)** | `sendfileChunkSize` | **`4 MiB`** | Bounds each `io.ReaderFrom` `sendfile` slice so `BodyInactivityTimeout` stays fresh during multi-GB downloads without leaving the kernel `sendfile` fast path |
| **Main (`listen`)** | `MaxHeaderBytes` | **`64 KiB`** | Caps request header memory while comfortably accommodating WebDAV `If` headers and encrypted portal cookies |
| **Main (`listen`)** | `ShutdownDrainTimeout` | **`30 s`** | Graceful `SIGINT`/`SIGTERM` drain of in-flight requests; remaining connections are force-closed when it expires (§4.5) |
| **Main (`listen`)** | `ShutdownHookTimeout` | **`3 s`** | Fresh, independent deadline for flushing coalesced counters after the drain (never the expired drain context); `30 s` + `3 s` fits within the `35 s` stop grace in Compose & systemd |
| **Metrics (`metrics_listen`)** | `ReadHeaderTimeout` | **`10 s`** | Bounds scrape header reads |
| **Metrics (`metrics_listen`)** | `WriteTimeout` | **`15 s`** | Bounds Prometheus scrape writes |
| **Metrics (`metrics_listen`)** | `IdleTimeout` | **`60 s`** | Reaps idle scraper connections |
| **Metrics (`metrics_listen`)** | `MaxHeaderBytes` | **`16 KiB`** | Minimal header allowance for `/metrics` scrapes |

**Long-running server-side operations**: `BodyInactivityTimeout` only arms deadlines once request-body reads or response writes begin, so a server-side `COPY` of a multi-GB file, a recursive `DELETE`/`MOVE`, a large `PROPFIND`, or the fsync-and-rename that finalizes a large `PUT` may legitimately run longer than `60 s` before response headers are written. `davd` imposes no deadline on this phase; reverse proxies MUST NOT either (§5.1 item 7).

### 4.2 Concurrency & Rate Limits

To prevent a single client or compromised credential from exhausting file descriptors (`os.Root` per request) or disk I/O:

- **Per-principal in-flight concurrency cap (target)**: At most **`32`** simultaneous active `/dav/*` requests per `user_id` (enforced after authentication via a per-principal semaphore). A request exceeding the cap waits up to **`2 s`** for a slot (abandoning the wait if the request context is cancelled) so short bursts from native clients (Finder and the Windows Mini-Redirector issue many parallel `PROPFIND`s and handle `429` poorly) are absorbed. If no slot frees in time, the request is rejected with `429 Too Many Requests` and `Retry-After: 1` without opening storage roots.
- **Request & auth-failure rate limits**: Fixed sliding-window limits per trusted client IP (`600 req/min`), per authenticated principal (`600 req/min`), per-IP auth failures (`20/min`), per-`key_id` auth failures (`10/min`), and per-IP OAuth client registrations (`10/hr`), as specified in [AUTH.md](./AUTH.md) §6.

### 4.3 Unix Domain Socket Lifecycle

When `listen` starts with `unix:`:

1. If the target path already exists, `Lstat` it:
   - If it is **not** a socket (`fi.Mode()&os.ModeSocket == 0`), fail closed (`exit 1`) without removing it.
   - If it is a socket, attempt a `1 s` connect. If the connect succeeds, another process is serving it: fail closed (`exit 1`) rather than hijacking a live socket. If the connect is refused, treat it as stale and remove it before binding.
2. Bind the Unix socket and `chmod` it to **`0660`** so only the `davd` service user and its group (never world users) can connect. Because `chmod` only widens permissions after bind, the restrictive `UMask=0077` (§7.3) is safe and leaves no exposure window. Grant the reverse proxy access by adding its user to the `davd` service group (systemd), or by running it as root or with GID `65532` on a shared volume (Compose, §7.2); the parent directory must be traversable by that group (`RuntimeDirectoryMode=0750`).
3. Unlink the socket file cleanly on graceful shutdown.

### 4.4 Surface Isolation (`/metrics`, `/healthz`, `/readyz`, `/.well-known/*`)

| Route | Listener | External Exposure | Notes |
| --- | --- | --- | --- |
| `/dav/*` | Main (`listen`) | Public via TLS proxy | `RequireHTTPS` + auth + rate limits |
| `/_/*`, `/` | Main (`listen`) | Public via TLS proxy | `RequireHTTPS` + portal/OAuth + rate limits |
| `/.well-known/oauth-protected-resource*`, `/.well-known/oauth-authorization-server` | Main (`listen`) | Public via TLS proxy | `RequireHTTPS`; unauthenticated `GET`/`HEAD` discovery metadata (RFC 9728 / RFC 8414) |
| `/healthz`, `/readyz` | Main (`listen`) | **Local / internal only** | `GET`/`HEAD`; served only to direct probes. Requests carrying **any** forwarding header (`X-Forwarded-For`, `X-Forwarded-Proto`, `Forwarded`, or `X-Real-IP`) return `404 Not Found`, so external clients cannot probe internal health (or trigger `/readyz` disk and SQLite work) through the reverse proxy, regardless of which forwarding headers a given proxy emits |
| `/metrics` | **`metrics_listen` only** | **Never public** | Served on a separate `http.Server`; never registered on the main chi router |

### 4.5 Graceful Shutdown Sequence

On `SIGINT`/`SIGTERM`:

1. Stop accepting new connections and cancel background workers; call `http.Server.Shutdown` with the `30 s` `ShutdownDrainTimeout` (the metrics listener drains concurrently with a `5 s` budget).
2. If the drain deadline expires, call `http.Server.Close()` to force-close remaining connections so no handler outlives SQLite. Interrupted uploads leave only `.davd-tmp` staging files, which are cleaned up on next start. Log a `WARN` with the number of force-closed connections.
3. Wait for background workers to exit.
4. Run shutdown hooks (coalesced counter flush) on a **fresh** `context.Background()` with the `3 s` `ShutdownHookTimeout` — never the expired drain context, which would make every flush fail and silently drop `used_bytes`, `last_seen_at`, and `last_used_at` updates.
5. Close SQLite, unlink the Unix socket, and release `davd.lock`.
6. Exit `0`, including when step 2 force-closed connections (termination was requested). Exit `1` only if a shutdown hook or SQLite close fails.

---

## 5. Reverse-Proxy Integration Contract

### 5.1 Required Proxy Configuration Invariants

Any reverse proxy placed in front of `davd` MUST satisfy all of the following:

1. **TLS termination**: Serve HTTPS (TLS 1.2+ / 1.3) on the `public_url` origin and redirect HTTP (`80`) to HTTPS (`443`) with a method-preserving `308 Permanent Redirect`.
2. **Forwarding headers**:
   - Always set `X-Forwarded-For` by appending the real client IP as a bare IP (or `ip:port`) on every request; untrusted client-supplied values may be overwritten or left to the left of the appended entry. A trusted proxy that omits this header collapses all clients into one rate-limit bucket (§3.2).
   - Set `X-Forwarded-Proto: https` at the TLS-terminating hop (and preserve it untouched across any inner trusted proxy hops).
   - Preserve the original `Host` header.
   - Strip untrusted proxy-auth headers (`Remote-User`, `X-Forwarded-User`, etc.) as defense in depth.
3. **Unbuffered streaming & unlimited body size**: Disable both request and response buffering and remove proxy upload size limits so multi-GB WebDAV `PUT`/`GET` transfers stream in constant memory.
4. **Raw URI passthrough**: Forward the request URI verbatim without path rewriting or re-encoding (critical for WebDAV filenames containing spaces, Unicode, or `%`-encoded characters).
5. **WebDAV method & header passthrough**: Allow all RFC 4918 methods (`OPTIONS`, `GET`, `HEAD`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`) and forward `Authorization`, `Destination`, `Depth`, `Overwrite`, `If`, `Lock-Token`, `Timeout`, `If-Match`, `If-None-Match`, and `X-Expected-Entity-Length` untouched.
6. **Public route boundaries**: Forward `/dav/*`, `/_/*`, `/`, and `/.well-known/oauth-*` to `davd`; block external access to `/healthz` and `/readyz` at the proxy edge (`404`) as defense in depth alongside §4.4.
7. **Timeout alignment**: Upstream send/read inactivity timeouts MUST be `>= 60 s` (recommended `300 s`). Upstream **response-header** timeouts MUST be disabled or `>= 300 s`, because server-side `COPY`/`MOVE`/`DELETE`, large `PROPFIND`s, and large-`PUT` finalization can legitimately exceed `60 s` before headers are written (§4.1); a shorter timeout yields a proxy `504` while `davd` keeps working. Allow `>= 35 s` for backend shutdown drains.
8. **`Expect: 100-continue` note**: Some proxies (including Nginx) answer `100 Continue` locally before forwarding headers to the backend. Operators depending on early `401`/`412`/`507` upload rejection SHOULD test `Expect: 100-continue` end-to-end through their chosen proxy.

### 5.2 Reference Caddy Configuration

Caddy's `reverse_proxy` already preserves `Host`, appends the client IP to `X-Forwarded-For`, sets `X-Forwarded-Proto`, ignores client-supplied `X-Forwarded-*` from peers outside its own `trusted_proxies`, buffers neither requests nor responses by default, and has no default response-header timeout — so none of these need to be (re)configured. In particular, do not add `header_up Host {http.request.host}` (it drops non-default ports) or `header_up X-Forwarded-Proto …` (it overwrites the outer hop's value in multi-hop topologies, §5.4).

```caddyfile
dav.example.com {
	# Block internal health endpoints from the public internet (defense in depth).
	@internal path /healthz /readyz
	respond @internal 404

	# Compose topology (§7.2): Unix socket on a shared volume.
	# TCP alternative: reverse_proxy 127.0.0.1:8080 { ... }
	reverse_proxy unix//run/davd/davd.sock {
		# Disable response buffering for constant-memory streaming transfers.
		flush_interval -1

		# Strip untrusted proxy identity headers (defense in depth; davd also strips them).
		header_up -Remote-User
		header_up -X-Remote-User
		header_up -X-Forwarded-User
		header_up -X-Forwarded-Email
		header_up -X-Forwarded-Groups
		header_up -X-Auth-Request-User
		header_up -X-Auth-Request-Email
		header_up -X-Auth-Request-Groups

		transport http {
			dial_timeout 10s
			# Leave response_header_timeout unset (no limit); see §5.1 item 7.
		}
	}
}
```

Caddy redirects HTTP to HTTPS with `308` and serves HTTP/3 automatically (publish `443/udp`).

### 5.3 Reference Nginx Configuration

Requires Nginx `>= 1.25.1` for the `http2 on;` directive.

```nginx
upstream davd {
    server 127.0.0.1:8080;
    # Unix socket alternative (add the nginx user to the davd group, §4.3):
    # server unix:/run/davd/davd.sock;
    keepalive 32;
}

server {
    listen 80;
    listen [::]:80;
    server_name dav.example.com;

    # Method-preserving redirect so WebDAV PUT/PROPFIND survive the upgrade.
    return 308 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name dav.example.com;

    ssl_certificate     /etc/letsencrypt/live/dav.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dav.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Allow arbitrary upload sizes and stream request/response bodies without buffering.
    client_max_body_size 0;
    proxy_request_buffering off;
    proxy_buffering off;

    # Inactivity timeouts >= davd's 60 s body inactivity deadline. proxy_read_timeout
    # also bounds the wait for response headers, so keep it >= 300 s for long
    # server-side COPY/MOVE/DELETE operations (§5.1 item 7).
    proxy_connect_timeout 10s;
    proxy_send_timeout    300s;
    proxy_read_timeout    300s;

    # Block internal health endpoints from the public internet (defense in depth).
    location = /healthz { return 404; }
    location = /readyz  { return 404; }

    location / {
        # IMPORTANT: no trailing slash or URI component on proxy_pass so Nginx
        # forwards the raw WebDAV request URI without re-encoding paths.
        proxy_pass http://davd;
        proxy_http_version 1.1;
        # Required for upstream keepalive.
        proxy_set_header Connection "";

        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Strip untrusted proxy identity headers (an empty value removes the header).
        proxy_set_header Remote-User           "";
        proxy_set_header X-Remote-User         "";
        proxy_set_header X-Forwarded-User      "";
        proxy_set_header X-Forwarded-Email     "";
        proxy_set_header X-Forwarded-Groups    "";
        proxy_set_header X-Auth-Request-User   "";
        proxy_set_header X-Auth-Request-Email  "";
        proxy_set_header X-Auth-Request-Groups "";
    }
}
```

### 5.4 Multi-Hop Proxy Topologies

When a load balancer or CDN terminates TLS in front of a local reverse proxy (`Client → Outer LB (TLS) → Inner Proxy → davd`):

- Include **both** the inner proxy's address and the outer LB's CIDR in `davd`'s `trusted_proxies` (a Unix-socket inner hop is trusted automatically, so only the LB CIDR is needed).
- Configure the inner proxy to **append** to `X-Forwarded-For` (never discard the outer client IP) and **preserve** the outer LB's `X-Forwarded-Proto: https` header rather than overwriting it with its own scheme (`http`):
  - **Caddy**: declare the LB in the global `servers { trusted_proxies static <LB-CIDR> }` option; Caddy then preserves the LB's `X-Forwarded-*` values instead of replacing them.
  - **Nginx**: use `proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;` and restrict the listener to the LB (`allow <LB-CIDR>; deny all;`) so clients cannot reach it directly.
- Ensure the outer LB drops/overwrites client-supplied `X-Forwarded-For` and `X-Forwarded-Proto`, and emits bare IPs or `ip:port` (not `unknown` or obfuscated identifiers) in `X-Forwarded-For` (§3.2).

---

## 6. Health Probes, `davd healthcheck` & Outbound Egress

### 6.1 `/healthz` vs `/readyz`

Both endpoints accept `GET` and `HEAD`, return `text/plain; charset=utf-8` with `Cache-Control: no-store`, and return `404` to any request carrying forwarding headers (§4.4):

| Endpoint | Purpose | Checks Performed | `200 OK` Body | Unhealthy Response |
| --- | --- | --- | --- | --- |
| `GET /healthz` | **Liveness** (process & HTTP loop alive) | None (always `200` while serving) | `ok\n` | Connection refused / timeout |
| `GET /readyz` | **Readiness** (able to serve `/dav` traffic) | 1. `data_dir` writable (temp file create/close/unlink probe)<br>2. `storage` — no fatal storage I/O failure latched since startup (restart required once tripped)<br>3. SQLite `Ping` | `ready\n` | `503 Service Unavailable`, body `not ready: <failed-checks>\n` |

`/readyz` evaluates only **local** dependencies. Check results are coalesced across concurrent callers (singleflight) and cached for **`1 s`**, so aggressive probers cannot turn `/readyz` into a disk-write or SQLite amplification vector.

**IdP independence**: OIDC discovery/JWKS state is deliberately **not** a readiness gate. `/dav/*` App Passwords and OAuth broker tokens never call the IdP per request and keep working for up to 24 hours without it, so gating readiness on the IdP would turn an IdP outage at cold start into a total outage (orchestrators would withhold traffic, and Compose `service_healthy` dependents would never start). Instead, until initial discovery and JWKS warm-up succeed, only portal login and OAuth authorization return `503` ([AUTH.md](./AUTH.md) §6). IdP health is surfaced via Prometheus metrics (`davd_jwks_ready`, `davd_jwks_fetch_errors_total`, `davd_revalidation_lagging_users`, `davd_revalidation_stale_users`) and structured logs.

### 6.2 `davd healthcheck` Subcommand

Because the production container uses `distroless/static` (no shell, `curl`, or `wget`), `davd` ships a built-in probe subcommand:

```text
davd healthcheck [--config PATH] [--ready]
```

- **Target resolution**: Loads `listen` from `--config` (or `/etc/davd/config.yaml` if present, falling back to `127.0.0.1:8080`). For TCP wildcard binds, rewrites `""`/`0.0.0.0` → `127.0.0.1` and `::` → `::1`. For `unix:` listeners, dials the Unix domain socket directly.
- **Probe path**: Probes `GET /healthz` by default, or `GET /readyz` when `--ready` is passed, with a fixed **`5 s`** timeout and no forwarding headers.
- **Exit codes**: `0` on `200 OK`, `1` on non-`200` status / network error / invalid config, `2` on invalid CLI flags.
- **Liveness vs. readiness usage**: Docker `HEALTHCHECK` and Compose `healthcheck` use the default **liveness** probe (`davd healthcheck`). Use `--ready` only where readiness semantics apply (e.g. load-balancer membership or a Kubernetes `readinessProbe` `exec`).

### 6.3 Outbound HTTPS & Private IdP CAs

- `davd`'s only outbound network dependency is HTTPS egress to `oidc.issuer` (discovery, JWKS, token endpoint, `userinfo`).
- TLS verification is always strict (there is no `insecure_skip_verify` option).
- The distroless image bundles Debian root CA certificates. For self-hosted IdPs using an internal CA, mount the CA PEM read-only **into `/etc/ssl/certs/`** (e.g. `/etc/ssl/certs/idp-ca.pem`). Go loads the system bundle file *and* scans `/etc/ssl/certs/`, so the internal CA is added alongside the public roots with no environment variables.
- Do **not** set `SSL_CERT_FILE` to the internal CA: it *replaces* the system bundle file rather than adding to it. If `SSL_CERT_DIR` is used, it replaces the default directory list and must be a colon-separated list that still includes `/etc/ssl/certs`.

---

## 7. Container, Compose & systemd Production Hardening

### 7.1 Container Image Contract (`Dockerfile` & Release Pipeline)

- **Build stage**: Latest supported Go minor image (`golang:1.27`), **pinned by digest** (`golang:1.27@sha256:…`) and kept current via Dependabot/Renovate. Static cross-build with `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w"`, embedded build metadata (`Version`, `Commit`, `BuildDate`), and **no** `davdtest` build tag. BuildKit cache mounts for `/go/pkg/mod` and `/root/.cache/go-build` are recommended to speed multi-arch builds.
- **Runtime stage**: `gcr.io/distroless/static-debian13:nonroot`, **pinned by digest** (`USER 65532:65532`), containing only `/davd`, root CAs, and an empty `/data` mount point owned by `65532:65532`.
- **Publishing**: Multi-arch `linux/amd64` and `linux/arm64` images pushed to `ghcr.io/abraham/davd` with OCI labels, SBOM (`sbom: true`), and SLSA provenance (`provenance: mode=max`).
- **Tagging**: Release tags `vX.Y.Z` publish `X.Y.Z` and `X.Y`; `latest` is applied only to non-prerelease semver release tags (`docker/metadata-action` `flavor: latest=auto`). Branch or `workflow_dispatch` builds MUST NOT publish `latest`, so `:latest` always refers to a tagged release.
- **Default container `HEALTHCHECK`**: `["/davd", "healthcheck"]` (liveness) every `30s`, timeout `5s`, start period `5s`, `3` retries.

### 7.2 Ideal Production Docker Compose Topology

`davd` and Caddy communicate over a Unix socket on a shared `tmpfs` volume. `davd` exposes no TCP port at all, so no network CIDR has to be trusted (`trusted_proxies: []` is permitted for `unix:` listeners, §2.1), there is no subnet to collide with host or VPN ranges, and stale sockets never survive a host reboot.

```yaml
services:
  davd:
    # Pin an exact release tag (or digest) in production; avoid :latest.
    image: ghcr.io/abraham/davd:1.0.0
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    # pids_limit counts threads; Go spawns an OS thread per blocking file syscall,
    # so keep generous headroom above peak concurrent disk I/O.
    pids_limit: 4096
    ulimits:
      nofile:
        soft: 65536
        hard: 65536
    stop_grace_period: 35s
    # Writable scratch space for Go and SQLite temp files on the read-only rootfs.
    tmpfs:
      - /tmp:size=256m,mode=1777
    logging:
      driver: local
      options:
        max-size: 50m
        max-file: "5"
    volumes:
      - davd_data:/data
      - davd_sock:/run/davd
      - ./config.yaml:/etc/davd/config.yaml:ro
      # Optional: internal IdP CA certificate (added to the system roots, §6.3)
      # - ./idp-ca.pem:/etc/ssl/certs/idp-ca.pem:ro
    secrets:
      - davd_oidc_secret
    healthcheck:
      test: ["CMD", "/davd", "healthcheck"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

  caddy:
    # Pin an exact version (or digest) in production.
    image: caddy:2-alpine
    restart: unless-stopped
    # Start order only: Caddy should obtain certificates and serve 502s
    # rather than wait on davd health.
    depends_on:
      - davd
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"
    logging:
      driver: local
      options:
        max-size: 50m
        max-file: "5"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
      - davd_sock:/run/davd

secrets:
  davd_oidc_secret:
    file: ./davd_oidc_secret

volumes:
  davd_data:
  caddy_data:
  caddy_config:
  davd_sock:
    driver_opts:
      type: tmpfs
      device: tmpfs
      o: "uid=65532,gid=65532,mode=0750"
```

Container-specific `config.yaml` settings:
- `listen: unix:/run/davd/davd.sock`
- `trusted_proxies: []` (Unix-socket peers are trusted automatically; no TCP peer is trusted).
- `oidc.client_secret_file: /run/secrets/davd_oidc_secret`. Compose file-based secrets are bind-mounted with the **host** file's ownership and mode, so prepare it with `chown 65532:65532 davd_oidc_secret && chmod 0400 davd_oidc_secret` (never `0644`).
- Caddy (root in the official image) can reach the `0660` socket inside the `0750` volume; if Caddy runs unprivileged, run it with GID `65532`.
- If bind-mounting a host directory instead of a named volume for `/data`, ensure the host directory is owned by `65532:65532` (or set `user: "<uid>:<gid>"` to match).

**TCP alternative**: If a Unix socket is not possible, use `listen: 0.0.0.0:8080`, assign Caddy a static `ipv4_address` on a dedicated bridge network whose subnet does not overlap host or VPN ranges, and trust only that address (`trusted_proxies: [<caddy-ip>/32]`) — never the whole subnet, which also contains the host gateway. Do not publish `davd`'s port on the host.

### 7.3 Ideal systemd Service Unit

```ini
[Unit]
Description=davd Multi-User WebDAV Server
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=exec
User=davd
Group=davd
ExecStart=/usr/local/bin/davd --config /etc/davd/config.yaml
Restart=on-failure
RestartSec=5s
# Exit code 78 (EX_CONFIG) means invalid configuration; restarting cannot fix it.
RestartPreventExitStatus=78
TimeoutStopSec=35s
LimitNOFILE=65536

# data_dir: /var/lib/davd (created and owned by the service user, writable under ProtectSystem=strict).
StateDirectory=davd
StateDirectoryMode=0700
UMask=0077
# Uncomment when using listen: unix:/run/davd/davd.sock, and add the proxy's
# user to the davd group (e.g. usermod -aG davd www-data).
# RuntimeDirectory=davd
# RuntimeDirectoryMode=0750

# Sandboxing & privilege reduction
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RemoveIPC=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
# Return EPERM for filtered syscalls instead of killing the process with SIGSYS.
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

systemd-specific `config.yaml` settings and file layout:
- `data_dir: /var/lib/davd` (provisioned by `StateDirectory=`; no `ReadWritePaths=` needed).
- `oidc.client_secret_file: /etc/davd/oidc_client_secret`, owned `root:davd` with mode `0440`. A systemd `LoadCredential=` path is intentionally **not** used: credentials exist only while the unit runs, but offline commands such as `davd admin migrate up` load the full config (including the secret) while `davd` is stopped.
- Run offline admin commands as the service user (`sudo -u davd davd admin …`) so files created in `data_dir` keep the correct ownership.
- `ProtectSystem=strict` already makes `/etc` read-only, so no `ReadOnlyPaths=` entry is required.

---

## 8. Verification & Deployment Smoke Checklist

### 8.1 Automated Tests

Changes to `internal/config/`, `internal/server/`, or `cmd/davd/` MUST satisfy:

1. **Configuration validation (`internal/config/config_test.go`)**:
   - Minimal valid config (`public_url` + `oidc`) loads with documented defaults.
   - Unknown keys, trailing YAML documents, non-`https://` `public_url` or `oidc.issuer`, `public_url` with path/query/userinfo, invalid CIDRs, zero-length `trusted_proxies` prefixes (`0.0.0.0/0`, `::/0`, `::ffff:0:0/96`), empty `trusted_proxies: []` on TCP `listen`, port `0` in `listen`/`metrics_listen`, `metrics_listen` sharing a port with `listen` (including wildcard-host overlap), invalid byte sizes / `int64` overflow, duplicate/invalid share names, and missing/empty/directory `client_secret_file` all fail closed.
   - Configuration failures exit `78`; CLI usage errors exit `2`.
   - `OIDCConfig.LogValue()` never emits `ClientSecret`.
2. **Trusted-proxy & header hygiene (`internal/server/proxy_test.go`)**:
   - Spoofed `X-Forwarded-For` and `X-Forwarded-Proto: https` from untrusted TCP peers are ignored.
   - Right-to-left `X-Forwarded-For` skips multiple trusted hops, accepts `ip:port` and `[ipv6]:port` tokens, and fails closed on malformed tokens by returning the leftmost trusted hop walked.
   - A trusted peer omitting `X-Forwarded-For` (or sending a malformed token) logs a rate-limited `WARN`.
   - Unix-socket peers are trusted automatically; IPv4-mapped IPv6 prefixes normalize cleanly.
   - All untrusted proxy identity headers (`Remote-User`, `X-Forwarded-User/Email/Groups`, `X-Auth-Request-*`) are stripped regardless of peer trust.
   - `RequireHTTPS` rejects non-HTTPS requests to `/dav/*`, `/_/*`, `/`, and `/.well-known/oauth-*` with `403` before auth middleware runs.
3. **Transport, timeouts, concurrency, shutdown & surface isolation (`internal/server/server_test.go`)**:
   - `BodyInactivityTimeout` aborts stalled upload/download bodies while allowing active transfers longer than `BodyInactivityTimeout` to succeed, and clears deadlines before keep-alive reuse.
   - Per-principal concurrency cap admits a request that obtains a slot within `2 s`, returns `429` with `Retry-After: 1` after the bounded wait, abandons the wait on client cancellation, and never blocks other principals.
   - Unix socket listener refuses non-socket files, refuses a live socket owned by another process, removes stale sockets, sets `0660`, and unlinks on shutdown.
   - When the drain deadline expires with a stalled in-flight request, the connection is force-closed, shutdown hooks still flush counters on a fresh context, and the process exits `0`.
   - `/healthz` and `/readyz` return `200` for direct local probes and `404` when any of `X-Forwarded-For`, `X-Forwarded-Proto`, `Forwarded`, or `X-Real-IP` is present; `/metrics` is served exclusively on `metrics_listen`.
   - `/readyz` reports `200` while OIDC warm-up is incomplete, coalesces concurrent probes, and caches results for `1 s`.
   - `davd healthcheck` and `davd healthcheck --ready` work over both TCP (including `0.0.0.0` rewrite) and Unix sockets.

### 8.2 End-to-End Proxy & Container Verification

Before promoting a release or proxy config change to production:

1. Start `davd` in a `read_only: true`, non-root container (`cap_drop: [ALL]`, `no-new-privileges:true`) behind each supported proxy (`Caddyfile` over the shared Unix socket, `nginx.conf` over TCP).
2. Confirm `davd healthcheck` and `davd healthcheck --ready` exit `0` inside the container, while `https://<public_url>/healthz` and `https://<public_url>/readyz` return `404` externally.
3. Stream a multi-hundred-MiB `PUT` and `GET` through the proxy and verify constant RSS and zero proxy disk buffering.
4. Verify `COPY`/`MOVE` with `https://<public_url>/dav/...` `Destination` headers and filenames containing spaces/Unicode succeed verbatim, and that a server-side `COPY` running longer than `60 s` completes through the proxy without a `504`.
5. Verify `Expect: 100-continue` early rejection (`507`/`401`) through the proxy configuration.
6. Start `davd` with the IdP unreachable: confirm `/readyz` is `200`, App-Password `/dav` access works, and portal login returns `503` until the IdP recovers.
7. Send `SIGTERM` during an active transfer and confirm graceful drain completes within `30 s` (`exit 0`) with coalesced SQLite counters flushed; repeat with a transfer outlasting the drain and confirm the forced close still flushes counters and exits `0` within `35 s`.
8. Under the systemd unit, exercise uploads, downloads (`sendfile`), `PROPPATCH` (xattrs), `COPY`, and `MOVE`, then confirm `journalctl -u davd` shows no `EPERM` from the syscall filter. Start with an invalid config and confirm systemd does not restart the unit (exit `78`).
