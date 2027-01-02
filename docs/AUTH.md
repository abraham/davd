# `davd` Authentication Specification

This document specifies every authentication mechanism supported by `davd`, the OAuth 2.0 / OpenID Connect (OIDC) flows, discovery endpoints, token validation rules, session handling, and error semantics.

---

## 1. Overview & Security Invariants

`davd` uses a single configured **OpenID Connect (OIDC) provider**—primarily [Pocket ID](https://pocket-id.org), though any standards-compliant provider works (§7)—as its sole identity authority and supports three authentication mechanisms across its HTTP surfaces:

| Surface | Path Prefix | Auth Method | Status |
| --- | --- | --- | --- |
| **WebDAV API** | `/dav/*` | 1. Vault-Scoped OAuth 2.0 Bearer token issued by `davd` (`Authorization: Bearer davd_oa_…`) | Implemented |
| **WebDAV API** | `/dav/*` | 2. Scoped App Password (`Authorization: Basic`) | Implemented |
| **Browser Portal** | `/_/*` (and `GET /`) | 3. OIDC Authorization Code + PKCE session cookie (`__Host-davd-session`) | Implemented |
| **OAuth Metadata** | `/.well-known/oauth-protected-resource*`<br>`/.well-known/oauth-authorization-server` | Unauthenticated discovery (`GET` / `HEAD`) | Implemented |

The user journey is: sign in to the portal with OIDC (Method 3), then either hand an OAuth-capable app the server or vault URL so it obtains a **vault-scoped token** through davd's consent flow (Method 1), or mint a **vault-scoped App Password** in the portal (Method 2).

**Every `/dav/*` credential is issued by `davd` itself.** Tokens issued by the upstream IdP (access tokens or ID tokens) are **never** accepted on `/dav/*`: the IdP has no knowledge of vaults, so such tokens could only grant account-wide access, and IdP ID tokens are easily confused with access tokens. The IdP is used solely to authenticate users in the browser (Method 3) and to revalidate their status in the background (§3.4).

### Migration Notes

- IdP-issued Bearer JWTs (the former "direct OIDC Bearer" method) are no longer accepted. Clients that relied on them must connect through the OAuth broker (Method 1) or use an App Password.
- App Passwords minted before scopes were required (account-wide or sub-folder `path_prefix`) keep working until they expire or are revoked (§3.3).
- Top-level folders in a home are vaults and can no longer be deleted or renamed over WebDAV (§5.1); WebDAV test suites such as litmus must run inside a vault.

### Transport & Proxy Preconditions
- **HTTPS required**: Every `/dav/*`, `/_/*`, `/`, and `/.well-known/oauth-*` request MUST arrive with `X-Forwarded-Proto: https` from a peer matching `trusted_proxies` (or a Unix domain socket peer). Otherwise `davd` rejects the request with `403 Forbidden` before inspecting credentials.
- **No proxy-header auth**: Reverse-proxy identity headers (`Remote-User`, `X-Remote-User`, `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`, `X-Auth-Request-*`) are stripped unconditionally.
- **Canonical user identity**: Every user account and storage root is keyed by `hex(SHA-256(issuer + "\x00" + sub))` — never by mutable `email` or `preferred_username`.
- **No insecure/legacy auth**: HTTP Digest Auth and OAuth 2.0 Resource Owner Password Credentials (ROPC) are not supported.

### Unauthenticated Challenges (`401 Unauthorized`)
When a `/dav/*` request has no credentials or fails authentication, `davd` emits two `WWW-Authenticate` headers in fixed order (`Basic` first so native OS WebDAV clients that inspect only the first header prompt properly):

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="davd", charset="UTF-8"
WWW-Authenticate: Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource"
```

When a supplied Bearer token is rejected (malformed, unknown, expired, revoked, or not a `davd_oa_` token), the second header includes `error="invalid_token"` per RFC 6750 §3:

```http
WWW-Authenticate: Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource", error="invalid_token"
```

Requests under a vault (`/dav/home/<vault>` or below) advertise that vault's path-specific metadata URL instead (§2.1); all other `/dav/*` paths use the root URL.

---

## 2. Method 1: Vault-Scoped OAuth 2.0 Broker (`davd` Authorization Server)

The upstream OIDC provider has no visibility into user-created vaults (`/dav/home/<vault>/`), so it cannot issue vault-scoped tokens. To give OAuth clients **least-privilege, vault-scoped access** without manual App Password copy-paste—and without requiring custom scopes or audiences in the upstream IdP—`davd` acts as an **OAuth 2.0 Authorization Server / broker** that federates user authentication to the upstream OIDC IdP and obtains per-vault user consent directly inside `davd`. This is the only Bearer-token mechanism on `/dav/*`.

This flow aligns with **RFC 6749**, **RFC 6750**, **RFC 7009** (Revocation), **RFC 7591** (Dynamic Client Registration), **RFC 7636** (PKCE), **RFC 8252** (Native Apps), **RFC 8414** (AS Metadata), **RFC 8707** (Resource Indicators), **RFC 9207** (Issuer Identification), **RFC 9728** (Protected Resource Metadata), and **`draft-ietf-mailmaint-oauth-public`**.

### 2.1 Discovery Metadata (RFC 9728 + RFC 8414)

#### Per-Vault & Root Protected Resource Metadata (RFC 9728)
On `401 Unauthorized` for a vault URL (e.g., `/dav/home/Notes/...`), `davd` advertises the path-specific Protected Resource Metadata URL:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="davd", charset="UTF-8"
WWW-Authenticate: Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource/dav/home/Notes"
```

```http
GET /.well-known/oauth-protected-resource/dav/home/Notes HTTP/1.1
Host: dav.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=3600

{
  "resource": "https://dav.example.com/dav/home/Notes",
  "authorization_servers": [
    "https://dav.example.com"
  ],
  "scopes_supported": [
    "dav:read",
    "dav:write",
    "offline_access"
  ],
  "bearer_methods_supported": [
    "header"
  ]
}
```

#### Resource Identifiers

RFC 9728 §3.3 requires that `resource` be **identical** to the identifier the well-known suffix was inserted into, and clients MUST reject mismatches. `davd` therefore uses one canonical form everywhere:

- **Vault resource**: `https://<public_url host>/dav/home/<vault>` — no trailing slash, vault name percent-encoded per RFC 3986 path-segment rules after Unicode NFC normalization (the same normalization the WebDAV handler applies). Its metadata URL is `/.well-known/oauth-protected-resource/dav/home/<vault>` using the identical encoded segment.
- **Root resource**: `https://<public_url host>` (metadata at `/.well-known/oauth-protected-resource`).
- **Comparing `resource` parameters** (authorize and token endpoints): parse the URI, require scheme + host + port to match `public_url`, reject query/fragment/userinfo, NFC-normalize the percent-decoded path, strip **one** trailing `/`, then compare to the canonical form. So `.../dav/home/Notes` and `.../dav/home/Notes/` both resolve to vault `Notes`; `.../dav/home` and `.../dav/home/` mean "user selects a vault" (§2.3).
- The token response's `dav_url` (§2.2) is the canonical resource plus a trailing `/`, which is the collection URL WebDAV clients expect.

#### Vault Names Are Per-User

Vaults are namespaced by owner: each user's home is `<data_dir>/users/<user_id>/`, and `/dav/home/` always maps to the **authenticated** user's home. Two users can each own a vault named `Notes`; they are unrelated directories that share the same URL `https://dav.example.com/dav/home/Notes`. Consequently:

- **Resource identifiers are relative to the signed-in user.** A vault resource means "the `<vault>` of whichever user approves the grant", not a globally unique object. The grant's `user_id` is taken from the portal session at consent time and stored on the authorization code and every token in the grant. The `resource` parameter alone never selects a user.
- **Per-vault metadata is user-agnostic.** `/.well-known/oauth-protected-resource/dav/home/<vault>` is unauthenticated, contains nothing user-specific, and is served (`200`) for **any** syntactically valid vault name whether or not any user has such a vault. It MUST NOT vary by existence, so it cannot be used to probe for vault names. Existence is checked only on the authenticated consent page (§2.3).
- **Scope is applied inside the owner's home.** A token's `path_prefix = /home/<vault>` is always resolved within its own `user_id`'s home. Deleting or recreating a vault (§5.1) only affects that user's credentials.

#### Root Protected Resource Metadata

Root `/.well-known/oauth-protected-resource` returns `"resource": "https://dav.example.com"` and `"authorization_servers": ["https://dav.example.com"]`, so clients connecting to the server root initiate the broker flow and the user selects a vault during consent. The upstream IdP is never advertised as an authorization server for `/dav/*`.

#### Authorization Server Metadata (RFC 8414)

```http
GET /.well-known/oauth-authorization-server HTTP/1.1
Host: dav.example.com
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=3600

{
  "issuer": "https://dav.example.com",
  "authorization_endpoint": "https://dav.example.com/_/oauth/authorize",
  "token_endpoint": "https://dav.example.com/_/oauth/token",
  "revocation_endpoint": "https://dav.example.com/_/oauth/revoke",
  "registration_endpoint": "https://dav.example.com/_/oauth/register",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "scopes_supported": ["dav:read", "dav:write", "offline_access"],
  "authorization_response_iss_parameter_supported": true
}
```

### 2.2 Vault-Scoped OAuth 2.0 Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Native WebDAV Client
    participant B as System Browser
    participant D as davd (OAuth AS + Resource Server)
    participant I as Upstream OIDC Provider

    C->>D: PROPFIND /dav/home/Notes/ (no Authorization)
    D-->>C: 401 Unauthorized<br/>WWW-Authenticate: Bearer resource_metadata="https://dav.example.com/.well-known/oauth-protected-resource/dav/home/Notes"

    C->>D: GET /.well-known/oauth-protected-resource/dav/home/Notes
    D-->>C: 200 OK { resource: "https://dav.example.com/dav/home/Notes", authorization_servers: ["https://dav.example.com"] }

    C->>D: GET /.well-known/oauth-authorization-server
    D-->>C: 200 OK { authorization_endpoint, token_endpoint, registration_endpoint, ... }

    opt Dynamic Client Registration (RFC 7591), once per client install
        C->>D: POST /_/oauth/register { client_name, redirect_uris: ["http://127.0.0.1/cb"], token_endpoint_auth_method: "none" }
        D-->>C: 201 Created { client_id }
    end

    C->>B: Open GET /_/oauth/authorize?response_type=code&client_id=...<br/>&redirect_uri=http://127.0.0.1:<port>/cb<br/>&scope=dav:write+offline_access<br/>&resource=https://dav.example.com/dav/home/Notes<br/>&state=...&code_challenge=...&code_challenge_method=S256

    alt No active session or auth_time > 10m (step-up)
        B->>D: GET /_/oauth/authorize?...
        Note over D: No server-side pending state: the full original query string<br/>is carried in the validated return path.
        D-->>B: 302 Found → /_/login?stepup=1&return=/_/oauth/authorize?<original query>
        B->>D: GET /_/login?stepup=1&return=...
        D-->>B: 302 Found → Upstream OIDC Provider (PKCE + max_age=600)
        B->>I: Interactive SSO / MFA login
        I-->>B: 302 Found → /_/callback?code=...&state=...
        Note over D: Step-up callback MUST see auth_time ≤ 10 min (§4.1).
        B->>D: GET /_/callback → sets __Host-davd-session → 303 /_/oauth/authorize?<original query>
        Note over D: All authorize parameters are re-validated from scratch.
    end

    D-->>B: 200 OK (Zero-JS Vault Consent Page:<br/>client name marked "unverified", redirect target (host or scheme),<br/>vault picker/confirmation, read-only toggle, Approve / Deny)
    B->>D: POST /_/oauth/authorize (original authorize params as hidden fields + decision=approve, vault=Notes, read_only=0)
    Note over D: Re-run every GET validation on the posted params, then issue a<br/>single-use auth code (60s TTL) bound to (user_id, client_id, redirect_uri,<br/>code_challenge, resource, path_prefix=/home/Notes, read_only).
    D-->>B: 302 Found → http://127.0.0.1:<port>/cb?code=...&state=...&iss=https://dav.example.com
    B->>C: Deliver authorization code + state + iss

    C->>D: POST /_/oauth/token<br/>grant_type=authorization_code&code=...&code_verifier=...&redirect_uri=...&client_id=...
    Note over D: Verify PKCE S256, redirect_uri, client_id, optional resource, single-use code,<br/>mint vault-scoped access_token (1h) + rotating refresh_token.
    D-->>C: 200 OK { access_token, token_type: "Bearer", expires_in: 3600,<br/>refresh_token, scope: "dav:write offline_access",<br/>dav_url: "https://dav.example.com/dav/home/Notes/" }

    C->>D: PROPFIND /dav/home/Notes/<br/>Authorization: Bearer <access_token>
    Note over D: Verify token HMAC + vault scope (/home/Notes) + read_only + user status + 24h staleness.
    D-->>C: 207 Multi-Status
```

`dav_url` is a non-standard token-response extension (RFC 6749 §5.1 permits additional parameters) that tells the client which vault was granted; clients that ignore it can still use the `resource` they requested.

### 2.3 Targeting a Vault (Two Modes)

| Mode | Client Request | Consent UI Behavior | Token Response |
| --- | --- | --- | --- |
| **Vault-pinned** (RFC 8707 `resource`) | `resource=https://dav.example.com/dav/home/<vault>` (canonicalized per §2.1; must name a valid single-segment vault) | Displays the target vault and lets the user confirm or downgrade `dav:write` → `dav:read`. If the vault does not exist, renders an error page with a link to create it in the portal (no redirect to the client). | Scoped strictly to `PathPrefix = "/home/<vault>"`; returns `"dav_url": "https://dav.example.com/dav/home/<vault>/"` |
| **User-selected vault** | `resource` omitted, or the root / `/dav/home` resource | Renders a radio list of the user's existing vaults, with none pre-selected so the user must explicitly pick one, and a read-only checkbox. If the user has no vaults, links to the portal to create one. | Scoped strictly to the vault chosen by the user (`PathPrefix = "/home/<chosen>"`); returns `"dav_url"` so the client discovers the granted vault root URL |

In both modes:
- A token granted by the broker is **always** scoped to a single vault (`/home/<vault>`); broker tokens never grant unrestricted access to all vaults unless explicitly added in a future extension.
- `scope` MUST contain exactly one of `dav:read` or `dav:write` (plus optional `offline_access`); otherwise the request fails with `invalid_scope`. Unknown scope values are ignored and omitted from the granted `scope`.
- If the client requests only `dav:read`, the consent UI locks access to read-only (`ReadOnly = true`). If the client requests `dav:write`, the user may still downgrade the grant to read-only (`dav:read`) before approving; the token response `scope` reflects the granted value.
- Vault creation is intentionally **not** offered on the consent page; vaults are created only through the portal (§4.2) or WebDAV `MKCOL`.

### 2.4 OAuth Broker Endpoints & Client Identification

Clients are identified **only** through RFC 7591 Dynamic Client Registration. OAuth Client ID Metadata Documents (`https://` `client_id` URLs) are intentionally **not** supported: they would require `davd` to fetch attacker-chosen URLs (an SSRF surface) and add a second client model for little benefit to native WebDAV apps.

| Method & Path | Purpose & Security Requirements |
| --- | --- |
| `POST /_/oauth/register` | Public-client Dynamic Client Registration (RFC 7591). Accepts `client_name` (1–100 printable chars, stored and rendered as plain text), `redirect_uris` (1–5), and `token_endpoint_auth_method` (only `none`). Each redirect URI MUST be an RFC 8252 native URI: loopback `http://127.0.0.1/...` or `http://[::1]/...` (port ignored at registration; any port accepted at authorize time per RFC 8252 §7.3), or a private-use scheme in reverse-DNS form containing at least one `.` (RFC 8252 §7.1). Rejects `localhost`, non-loopback `http`, `https`, `javascript:`/`data:`/`file:`, fragments, userinfo, and wildcards. Rate-limited per IP (§6). Clients with no grant are garbage-collected after 24 hours; clients whose last grant is revoked or expires are garbage-collected after 30 days. |
| `GET /_/oauth/authorize` | First validates `client_id` (registered, not GC'd) and `redirect_uri` (exact match against a registered URI, except loopback port). **If either is invalid, render an error page and never redirect** (prevents open redirects). Remaining parameters — `response_type=code`, `code_challenge` (exactly 43 base64url chars, the S256 output length) with `code_challenge_method=S256`, `state` (required, ≤ 512 bytes), `scope` (§2.3), optional `resource` (§2.1) — are reported via redirect with `error=invalid_request` / `invalid_scope` / `invalid_target`, `state`, and `iss`. A request whose re-encoded parameters make the step-up return path (`/_/oauth/authorize?<query>`) longer than 1600 bytes also fails with `invalid_request`, because that path must fit in the encrypted login state cookie (§4.3). Requires a session with `auth_time` ≤ 10 min (§4.1) before rendering the zero-JS consent page; otherwise redirects to step-up with `return=/_/oauth/authorize?<original query>`. The consent page MUST display the client name labeled **"unverified app"**, the redirect target (loopback → "an app on this device"; private-use scheme → the scheme), since DCR lets anyone choose any `client_name`, and the **signed-in account** (display name and email) with a "not you? sign out" link, since the same vault URL resolves to a different vault for each user (§2.1). |
| `POST /_/oauth/authorize` | Protected by `http.CrossOriginProtection` CSRF checks and a valid session with `auth_time` ≤ 10 min. The form carries the original authorize parameters as hidden fields; the handler **re-runs every `GET` validation** (no server-side pending state) and checks that the chosen vault exists and is owned by the user. On approval, mints a 60-second single-use authorization code and `302`s to `<redirect_uri>?code=...&state=...&iss=https://<public_url>` (RFC 9207). On denial, `302`s with `error=access_denied&state=...&iss=...`. CSP `form-action` is enforced using the policy of the **document containing the form** and also applies to the redirect, so the consent page (the `GET` response) is served with `form-action 'self' <redirect target>` where the target is the exact loopback origin (`http://127.0.0.1:<port>`) or the private-use scheme (`com.example.app:`) of the already-validated `redirect_uri`. CSP host-sources cannot express IPv6 literals, so `http://[::1]` redirect URIs fall back to the `http:` scheme-source on that page. |
| `POST /_/oauth/token` | Public clients authenticate with `client_id` only. Supports `grant_type=authorization_code` (mandatory PKCE `S256` `code_verifier`; `redirect_uri` and `client_id` MUST equal those bound to the code; `resource`, if sent, MUST canonicalize to the code's resource or fail with `invalid_target`; code burned atomically) and `grant_type=refresh_token` (rotation, §2.5). Burning the code and inserting its tokens happen in one transaction, and a failed exchange still burns the code. **Code replay**: presenting an already-redeemed code (including one redeemed concurrently) fails with `invalid_grant` and revokes every token issued from that code (RFC 6749 §4.1.2). An unknown `client_id` fails with `401 invalid_client`. Failures count toward per-IP auth-failure limits (§6); once exceeded the endpoint answers `429` with `error=slow_down` and `Retry-After: 60`. Returns `Cache-Control: no-store` and `Pragma: no-cache`. |
| `POST /_/oauth/revoke` | RFC 7009 token revocation for both access and refresh tokens (revoking a refresh token revokes its entire grant family). Requires `client_id`; a token belonging to a different client is silently ignored (`200 OK`), per RFC 7009 §2.2. |

### 2.5 Broker Token Format, Storage, Rotation & Lifecycle

- **Storage (reuse `app_tokens`)**: A broker grant is "an App Password the user approved on a consent page, delivered via code exchange instead of copy-paste." Access and refresh tokens are rows in the existing `app_tokens` table so they inherit `path_prefix` / `read_only` scoping, HMAC verification, the 60-second cache, `auth_epoch` invalidation, vault-page listing, and vault-delete revocation without parallel code paths. Migration `00003_oauth.sql`:

  ```sql
  CREATE TABLE oauth_clients (
      client_id     TEXT PRIMARY KEY,
      client_name   TEXT NOT NULL,
      redirect_uris TEXT NOT NULL,  -- JSON array
      created_at    INTEGER NOT NULL,
      last_used_at  INTEGER
  );

  ALTER TABLE app_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'app_password'; -- 'app_password' | 'oauth_access' | 'oauth_refresh'
  ALTER TABLE app_tokens ADD COLUMN grant_id TEXT;      -- groups an access/refresh family; NULL for app passwords
  ALTER TABLE app_tokens ADD COLUMN client_id TEXT;     -- oauth_clients.client_id; NULL for app passwords
  ALTER TABLE app_tokens ADD COLUMN parent_key_id TEXT; -- refresh token that minted this row (rotation lineage)
  ALTER TABLE app_tokens ADD COLUMN used_at INTEGER;    -- refresh tokens: set when rotated
  CREATE INDEX idx_app_tokens_grant_id ON app_tokens(grant_id);

  CREATE TABLE oauth_codes (
      code_hash      BLOB PRIMARY KEY,  -- HMAC-SHA256, same pepper as tokens
      client_id      TEXT NOT NULL,
      user_id        TEXT NOT NULL,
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
  ```

  Only `kind = 'app_password'` rows are accepted via HTTP Basic; only `oauth_access` rows are accepted via `Authorization: Bearer`; `oauth_refresh` rows are accepted only at the token endpoint.
- **Access tokens (`davd_oa_<key_id>_<secret><checksum>`)**:
  - 256-bit CSPRNG secret with base62 + CRC32 format (same pre-DB checksum + HKDF-keyed `HMAC-SHA256` verification and 60-second cache + `auth_epoch` invalidation as App Passwords).
  - Fixed **1-hour** lifetime (`expires_in: 3600`).
  - Any `Authorization: Bearer` value that does not parse as `davd_oa_…` with a valid checksum is rejected with `invalid_token` before touching SQLite; there is no JWT parsing or IdP call on `/dav/*`.
- **Refresh tokens (`davd_or_<key_id>_<secret><checksum>`)**:
  - Issued only when `offline_access` is granted.
  - **Single-use with rotation & reuse detection** (OAuth 2.1 / RFC 9700): every refresh issues a new access + refresh token and sets `used_at` on the previous refresh token.
  - **Retry grace window**: Clients commonly retry a refresh after a network failure and never see the first response. A used refresh token presented again **within 30 seconds** of `used_at`, only once, and only while its successor refresh token has never been used, is honored: `davd` revokes the tokens whose `parent_key_id` is that refresh token (the successors the client never received) and issues a fresh pair. Any other reuse revokes the entire grant family (all access and refresh tokens sharing `grant_id`).
  - Fixed **90-day inactivity** and **365-day absolute** expiry (absolute expiry is measured from the original grant and does not reset on rotation).
  - **Scope on refresh** (RFC 6749 §6): an optional `scope` must name exactly one of `dav:read` / `dav:write` (plus optional `offline_access`) within the original grant, otherwise `invalid_scope`. Because `dav:write` implies `dav:read`, a write grant may request `dav:read` to receive a read-only access token; the rotated refresh token keeps the original grant's scope.
- **Upstream IdP binding & revocation**:
  - Users with active OAuth broker grants are included in the hourly background IdP revalidation job (§3.4) and subject to the same **24-hour fail-closed staleness window** and immediate offboarding on `invalid_grant` or `required_group` removal.
  - Active grants appear on the vault's detail page (`/_/vaults/<name>`) alongside App Passwords with client name (labeled unverified), granted date, last used date, access level, and a **Revoke** button that revokes the whole grant family.
  - **Deleting a vault** (`POST /_/vaults/{name}/delete`) discards its outstanding authorization codes and revokes every credential of the user scoped to that vault or below (App Passwords and whole OAuth grant families, which share one `path_prefix`, so tokens from a concurrent refresh are included) in one transaction, both **before and again after** removing the directory. The second sweep catches an App Password mint or code exchange that confirmed the vault existed and committed while it was being deleted. Code exchange also re-checks that the vault still exists.
  - Rotating `davd.key` with plain `davd admin rotate-key` invalidates all broker tokens cleanly; a routine `--keep-previous` rotation keeps them valid and re-keys them on use ([SECURITY.md](./SECURITY.md) §3.1).

---

## 3. Method 2: Scoped App Passwords via HTTP Basic Auth (`/dav/*`)

Because native OS WebDAV clients (macOS Finder, Windows Explorer/WebClient, `davfs2`, many mobile clients) only support HTTP Basic Auth, `davd` issues per-device **App Passwords** through the browser portal.

### 3.1 Token Format

```text
davd_<key_id>_<secret><checksum>
```

- All components use the base62 alphabet (`0-9A-Za-z`, no `_` inside fields):
  - Prefix: literal `davd`
  - `key_id`: 12 base62 characters (identifies the token record and owning user)
  - `secret`: 43 base62 characters (> 256 bits of CSPRNG entropy)
  - `checksum`: 6 base62 characters (CRC32 IEEE of `<prefix> + "_" + key_id + "_" + secret`)
- Displayed **once** at creation time in an encrypted one-time flash cookie.
- Stored in SQLite as an `HMAC-SHA256` digest keyed by an HKDF-SHA256 pepper derived from `<data_dir>/davd.key`, prefixed with the producing master key's ID so a retained previous key can still verify it during a routine rotation ([SECURITY.md](./SECURITY.md) §3.1).

### 3.2 Basic Auth Verification

Clients send `Authorization: Basic base64("<username>:<app_password>")`:

1. **Username ignored**: The Basic Auth `username` is ignored during lookup (`key_id` uniquely identifies the token and user), so IdP email/username changes never break configured clients. (The portal suggests the user's email or display name for clients that require a non-empty username.)
2. **Pre-DB checksum validation**: Malformed passwords or CRC32 mismatches are rejected immediately without touching SQLite.
3. **Constant-time HMAC verification**: Secret digest is compared with `crypto/subtle.ConstantTimeCompare`.
4. **Status & caching**: Validated tokens are cached in memory for **60 seconds** and invalidated immediately on revocation, user disable/delete, or `auth_epoch` increment. `last_used_at` writes are coalesced in memory and flushed periodically.

### 3.3 Token Scoping & Lifetimes

Every App Password carries:
- **Mandatory expiry**: Fixed menu of **30**, **90**, or **365 days** (365-day maximum).
- **Required `path_prefix`**: MUST be exactly `/home/<vault>` (an existing vault of the user) or `/shared/<share>` (a share the user is currently authorized for). It is set automatically to `/home/<vault>` when created from a vault detail page, restricting WebDAV access strictly to that subtree. Account-wide and sub-folder passwords can no longer be minted; ones created before this rule keep working until they expire or are revoked. This keeps every new credential bound to a unit whose lifecycle `davd` controls (§5.1).
- **Optional `read_only`**: Restricts the token to read-only WebDAV operations (`GET`, `HEAD`, `OPTIONS`, `PROPFIND`), even on writable homes or shares.
- **Optional allowed web origins**: Browser origins the token may be used from via CORS; empty (the default) means native clients only (§3.5).

### 3.4 Background Identity Revalidation & Offboarding

Because App Passwords do not present a fresh IdP token on each request, `davd` ties them to the user's live IdP status:

- On every interactive portal login, `davd` persists the user's `groups` snapshot and encrypts the IdP `refresh_token` at rest with AES-256-GCM (keyed via HKDF from `davd.key`, with the user ID bound as additional authenticated data; [SECURITY.md](./SECURITY.md) §3.1).
- Every **1 hour**, a background worker refreshes each user who has active App Passwords or OAuth grants using `grant_type=refresh_token`, updating `groups_snapshot`, `identity_validated_at`, and any rotated refresh token (an unrotated token is re-encrypted if it is still a legacy ciphertext or sealed under a previous master key). A rotated refresh token is stored as soon as the IdP returns it, before groups are checked, because the IdP has already consumed the old one. If a later step fails, presenting the old token at the next sweep would count as reuse and revoke the grant. Groups come from the same sources as at login: the `groups` claim of the refreshed ID token (verified for signature, `iss`, `aud`, `exp`, and an unchanged `sub`, per OIDC Core §12.2) if the IdP returns one, otherwise `userinfo` (whose `sub` MUST be present and match).
- **Missing groups are not removal**: If neither source carries a `groups` claim, membership cannot be confirmed, so the attempt counts as a failed revalidation (no offboarding) and the fail-closed staleness window below applies. The exception is a user with no `required_group` configured and an empty `groups_snapshot`, who has nothing to confirm.
- **Immediate offboarding**: If the refresh fails with `invalid_grant` (user disabled or deleted at the IdP) or `access_denied` (IdP refuses the user, e.g. Pocket ID after removal from the client's allowed groups), or the user is removed from `required_group`, `davd` disables the user and immediately invalidates all caches so App Passwords stop working.
- **Fail-closed staleness**: If `identity_validated_at` is older than **24 hours** (e.g., prolonged IdP outage or IdP not issuing refresh tokens), App Passwords for that user are rejected with `401 Unauthorized` until the next successful revalidation or interactive login.
- **Staleness visibility**: Because native clients only see a generic `401`, the portal shows a banner on `/_/account` and every vault page whenever the user has active credentials and `identity_validated_at` is older than 2 hours (revalidation runs hourly, so at least one attempt failed): "Your app passwords and connected apps will stop working within N hours … sign in again to keep them active". Operators can alert on the `davd_revalidation_lagging_users` gauge (count of such users; a count rather than a per-user label keeps metric cardinality bounded). The most common cause is an IdP offline-session / refresh-token lifetime shorter than davd's credential lifetimes (§7).

### 3.5 Browser Web Apps (CORS)

An App Password may list **allowed web origins** so that a browser-based app served from one of them can call `/dav/*` directly with `fetch`/`XMLHttpRequest`. Origins are entered when the App Password is created (space- or comma-separated, at most 10) and cannot be changed afterwards; mint a new App Password instead. Leave the list empty for native clients (Finder, Windows, rclone, mobile apps, Home Assistant), which send no `Origin` header.

- **Origin format**: `https://host[:port]` with no path, query, fragment, or userinfo. `http://` is accepted only for loopback hosts (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`) for local development. Origins are stored in their serialized form (lowercase, default port removed); wildcards and `null` are rejected.
- **Preflight**: A browser sends `OPTIONS` with `Origin` and `Access-Control-Request-Method` but never credentials, so `davd` cannot tell which App Password will follow. It answers every preflight whose `Origin` is a valid origin (as above) with `204` and `Access-Control-Allow-Origin: <origin>`, `Access-Control-Allow-Methods` (all WebDAV methods), `Access-Control-Allow-Headers` (`Authorization`, `Depth`, `Destination`, `Overwrite`, `If`, `Lock-Token`, `Timeout`, `Content-Type`, `Range`, conditional headers, and `X-Expected-Entity-Length`), and `Access-Control-Max-Age: 600`.
- **Enforcement on the actual request**: When a request carries an `Origin` other than `public_url`'s, `davd` authenticates the credential as usual and then rejects it with `403` (audit event `auth_origin_denied`) unless that exact origin is in the credential's list. This happens before the request reaches WebDAV, so a rejected `PUT`/`DELETE`/`MOVE` has no effect. OAuth broker tokens (§2) and App Passwords with no origins are therefore native-only. An opaque origin (`Origin: null`, e.g. from sandboxed `/dav` downloads) is never allowed and never receives CORS headers.
- **Response headers**: Responses to valid cross-origin requests, including `401`, `403`, and `429` from this layer, carry `Access-Control-Allow-Origin: <origin>`, `Vary: Origin`, and `Access-Control-Expose-Headers: DAV, ETag, Lock-Token, Content-Range, Accept-Ranges, Location, Allow, Retry-After, WWW-Authenticate`, so the app can read them and tell a wrong password from a network error.
- **Never credentialed**: `Access-Control-Allow-Credentials` is never sent. The app must put the App Password in the `Authorization` header itself (`fetch(url, {headers: {Authorization: "Basic " + btoa(user + ":" + password)}})`, with the default `credentials` mode). Browsers refuse to attach cached Basic credentials or cookies to a cross-origin request without that header, so the CSRF protections in [SECURITY.md](./SECURITY.md) §4 (Tampering) still hold for every origin.
- **Not a secret boundary**: The origin list controls which *browser* apps may use a credential; anyone who obtains the App Password itself can still use it from a native client. A browser app typically keeps the password in JavaScript-readable storage, so a cross-site scripting bug in that app exposes it. Prefer read-only, short-lived App Passwords for web apps.

---

## 4. Method 3: Browser Portal Session (OIDC Authorization Code + PKCE)

The built-in web portal lets users manage vaults and mint/revoke App Passwords without requiring client-side JavaScript. The only script is the self-hosted `/_/static/copy.js`, which progressively adds Copy-to-clipboard buttons to the WebDAV URL, username, and connection snippets on the vault page; the buttons stay hidden when scripts or the Clipboard API are unavailable.

### 4.1 Portal Login & Step-Up Flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant D as davd Portal (/_/*)
    participant I as OIDC Provider

    B->>D: GET /
    D-->>B: 302 Found → /_/account

    B->>D: GET /_/account (no session)
    D-->>B: 200 OK (Sign in page with GET link to /_/login)

    B->>D: GET /_/login
    Note over D: Generate CSPRNG state, nonce, PKCE verifier (S256),<br/>store in encrypted __Host-davd-login cookie (10m).
    D-->>B: 302 Found → <auth_endpoint>?response_type=code&client_id=...<br/>&redirect_uri=https://dav.example.com/_/callback<br/>&scope=openid+profile+email+groups+offline_access<br/>&state=...&nonce=...&code_challenge=...&code_challenge_method=S256

    B->>I: Interactive login (SSO / MFA)
    I-->>B: 302 Found → /_/callback?code=...&state=...

    B->>D: GET /_/callback?code=...&state=...
    Note over D: Clear __Host-davd-login immediately,<br/>verify state (constant-time) & expiry.
    D->>I: POST <token_endpoint> (code + code_verifier + client_secret)
    I-->>D: { id_token, access_token, refresh_token }
    Note over D: Verify id_token sig (allowed algs), iss, aud, exp, nonce,<br/>fetch userinfo if groups missing, check required_group,<br/>encrypt refresh_token, set __Host-davd-session (8h).
    D-->>B: 303 See Other → /_/account (or validated return URL)

    Note over B,D: Step-up for App Password creation (if auth_time > 10m ago):
    B->>D: GET /_/vaults/<name>
    D-->>B: 200 OK (renders GET link /_/login?stepup=1&return=/_/vaults/<name>)
    B->>D: GET /_/login?stepup=1&return=/_/vaults/<name>
    D-->>B: 302 Found → <auth_endpoint>...&max_age=600
    B->>I: Re-authenticate → callback refreshes auth_time → 303 /_/vaults/<name>
```

#### Step-up `auth_time` rules

OIDC Core §3.1.2.1 makes `auth_time` **required** in the ID token whenever `max_age` is requested, and `auth_time` is the only evidence that the IdP actually re-authenticated the user (an IdP with a live SSO session may otherwise return immediately). The login state cookie records whether the login was a step-up, and the callback enforces:

| Login type | `auth_time` in ID token | Result |
| --- | --- | --- |
| Step-up (`?stepup=1`) | Present, ≤ 10 min old (future values allowed within the 30 s clock skew) | Session `auth_time` = ID token `auth_time` |
| Step-up | Missing, or older than 10 min | **Reject** with `401` and audit event `login_stepup_not_fresh`; no session is issued or changed |
| Normal | Present | Session `auth_time` = ID token `auth_time` |
| Normal | Missing | Session `auth_time` = `0` (treated as stale), so minting still requires a step-up |

### 4.2 Portal Endpoints

| Method & Path | Auth Required | Purpose |
| --- | --- | --- |
| `GET` / `HEAD /` | No (HTTPS only) | Redirects `302 Found` to `/_/account` |
| `GET /_/login` | No | Starts OIDC Authorization Code + PKCE (`S256`) flow; supports `?stepup=1` (`max_age=600`) and validated relative `?return=/_/...` |
| `GET /_/callback` | Login state cookie | Completes OIDC exchange, verifies `state`/`nonce`/ID token, provisions user, issues session cookie |
| `POST /_/logout` | No (CSRF checked) | Clears session and flash cookies, redirects `303` to `/_/account` |
| `GET /_/account` | Optional | Unauthenticated sign-in page, or authenticated Vaults overview (vault list, quick-create form, conditional shares & other tokens) |
| `POST /_/vaults` | Session | Creates a top-level vault directory under `/dav/home/<name>/` and redirects `303` to `/_/vaults/<name>` |
| `GET /_/vaults/{name}` | Session | Vault detail page: size, WebDAV URL/snippets, vault App Passwords, Add App Password form (or step-up link), Delete Vault |
| `POST /_/vaults/{name}/tokens` | Session + Step-up (≤ 10m) | Mints an App Password scoped to `/home/<name>`, sets one-time flash cookie, redirects `303` to `/_/vaults/<name>` |
| `POST /_/vaults/{name}/delete` | Session + `confirm=1` | Revokes all active tokens scoped under `/home/<name>`, removes directory, updates quota, redirects `303` to `/_/account` |
| `POST /_/account/tokens` | Session + Step-up (≤ 10m) | Mints an App Password with a required `path_prefix` naming one vault or share (§3.3), redirects `303` to `/_/account` |
| `POST /_/account/tokens/{keyID}/revoke` | Session | Revokes the user's App Password, redirects `303` to validated `return` or `/_/account` |
| `POST /_/account/grants/{grantID}/revoke` | Session | Revokes every token of one of the user's OAuth grants (the vault page's Connected Apps **Revoke** button), redirects `303` to validated `return` or `/_/account` |
| `/_/oauth/*` | See §2.4 | OAuth broker authorize / token / register / revoke endpoints. The step-up `return` target may be `/_/oauth/authorize?<query>`. |

### 4.3 Cookies & Browser Hardening

All portal cookies are authenticated and encrypted using HKDF-derived keys from `davd.key` with `Secure; HttpOnly; SameSite=Lax; Path=/` and the `__Host-` prefix:

| Cookie Name | Max-Age | Contents |
| --- | --- | --- |
| `__Host-davd-session` | 8 hours | `user_id`, `auth_time`, `issued_at`, `expires_at` |
| `__Host-davd-login` | 10 minutes | One-time OIDC `state`, `nonce`, PKCE `code_verifier`, validated `return` path, step-up flag (§4.1) |
| `__Host-davd-flash` | 5 minutes | One-time newly minted plaintext App Password or error message (cleared on first read) |

Browser defenses enforced on `/_/*`:
- **CSP**: `default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (all `POST` handlers redirect strictly same-origin so `form-action 'self'` is never violated; OIDC redirects occur only from `GET` links). The single exception is the OAuth consent page (`GET /_/oauth/authorize`), whose `form-action` additionally allows the one pre-validated client redirect target (§2.4).
- **Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (for all non-static responses).
- **CSRF**: Go stdlib `http.CrossOriginProtection` (`Sec-Fetch-Site` + `Origin` against configured `public_url`).
- **Same-origin isolation from `/dav/*`**: All WebDAV `GET` responses serve `Content-Security-Policy: sandbox; default-src 'none'` (opaque origin), preventing user-uploaded files from accessing portal cookies or endpoints.

---

## 5. Authorization & Effective Scope

Once authenticated (via vault-scoped OAuth broker Bearer token or App Password), access is computed as the intersection of identity ACLs and token restrictions. The user's groups come from the `groups_snapshot` refreshed by background revalidation (§3.4):

- **Home & vaults (`/dav/home/` and `/dav/home/<vault>/`)**: Accessible only to the owning user; read/write unless the token (`App Password` or OAuth broker grant) is `read_only`.
- **Shared spaces (`/dav/shared/<name>/`)**: Accessible only if at least one of the user's groups appears in `shares[].access` (`write` beats `read` across multiple matching groups). A `read_only` token downgrades `write` to `read`.
- **Folder / vault scoping (`path_prefix`)**: If set on an App Password or OAuth broker token (e.g., `/home/<vault>`), every WebDAV path (including `COPY`/`MOVE` `Destination` headers) MUST fall within `path_prefix`. A scoped token can never `DELETE` or `MOVE` its own `path_prefix` root.

### 5.1 Vault Lifecycle Invariant

Scoped credentials bind to a vault **by name** (`path_prefix = /home/<vault>`). If a vault folder could disappear without davd noticing and a new folder with the same name appear later, old credentials would silently gain access to the new content. To prevent that, a vault's name may only be released through `POST /_/vaults/{name}/delete`, which revokes every credential scoped to it first.

A **vault root** is any non-hidden directory directly under a user's home (`/dav/home/<vault>`, name not starting with `.`), matching the portal's vault list. The invariant is per user: it protects only credentials owned by the same `user_id`. Over WebDAV, for **any** principal:

| Operation | Result |
| --- | --- |
| `DELETE` a vault root | `403 Forbidden` |
| `MOVE` with a vault root as the source | `403 Forbidden` (checked before the cross-mount copy fallback, so no partial copy occurs) |
| `COPY` / `MOVE` with `Overwrite: T` onto an existing vault root | `403 Forbidden` (the implicit RFC 4918 delete of the destination is a vault delete) |
| `MKCOL` a new vault root, or `COPY` / `MOVE` into a vault root name that does not exist yet | Allowed (creates a new vault; no existing credential references it) |
| Files directly under `/dav/home/`, and hidden (`.`-prefixed) directories | Unaffected |
| Cleanup of a vault root that a failed `COPY` created within the same request | Allowed (no credential can reference it yet) |

Vault names are matched **byte-for-byte** (after NFC normalization) against the directory entries of the user's home, never through a plain `stat`, so on case- or normalization-insensitive filesystems a differently spelled name (`notes` vs `Notes`) can neither delete a vault nor be granted access to it under a `path_prefix` that the vault's revocation would miss.

Renaming a vault is out of scope; users create a new vault and move its contents.

---

## 6. Rate Limiting & HTTP Status Summary

| Limit | Threshold | Window | Response |
| --- | --- | --- | --- |
| Failed auth attempts per client IP | 20 failures | 1 minute | `429 Too Many Requests`, `Retry-After: 60` |
| Failed auth attempts per App Password `key_id` | 10 failures | 1 minute | `429 Too Many Requests`, `Retry-After: 60`, for wrong secrets only: the valid secret is still accepted, so knowing a `key_id` cannot lock out its credential |
| Total requests per client IP (`/dav`, `/_`) | 600 requests | 1 minute | `429 Too Many Requests` |
| Total authenticated requests per principal (`/dav`) | 600 requests | 1 minute | `429 Too Many Requests` |
| `POST /_/oauth/register` per client IP | 10 registrations | 1 hour | `429 Too Many Requests` |
| `POST /_/oauth/token` failures (bad code, verifier, or refresh token) | Counted toward the per-IP auth-failure limit above | 1 minute | `429 Too Many Requests`, `Retry-After: 60` |

Credential-less `401` probes (standard native WebDAV client discovery) are **never** counted toward auth-failure limits, and whole accounts are never locked out.

| Status | Meaning |
| --- | --- |
| `401 Unauthorized` | Missing credentials, invalid/expired/revoked token, bad checksum, stale (> 24 h) user identity for App Passwords or broker tokens, or a step-up login without a fresh `auth_time` |
| `403 Forbidden` | Missing trusted `X-Forwarded-Proto: https`, user disabled/deleted, missing `required_group`, cross-origin CSRF rejection, a credential used from a browser origin it does not allow (§3.5), insufficient share/token scope, or a WebDAV operation that would delete/replace a vault root (§5.1) |
| `429 Too Many Requests` | IP, `key_id`, or principal rate limit exceeded |
| `503 Service Unavailable` | Portal login or OAuth authorization attempted before initial OIDC discovery / JWKS warm-up has completed (`/dav/*` never depends on the IdP per request) |

---

## 7. OIDC Provider Configuration

`davd` is built and tested against **[Pocket ID](https://pocket-id.org)** (v2), its primary OIDC provider. It uses only standard OIDC behavior and has no provider-specific settings, so any provider meeting §7.2 also works.

### 7.1 Pocket ID (Primary Target)

Create the client under **Administration → OIDC Clients → Add OIDC Client**:

| Pocket ID setting | Value | Why |
| --- | --- | --- |
| **Callback URLs** | `https://<public_url>/_/callback`, exact (no `*` / `**` wildcards) | The only redirect URI `davd` uses |
| **Public Client** | Off | `davd` is a confidential client (`client_secret_basic`) |
| **PKCE** | On | Makes Pocket ID refuse authorization requests without a `code_challenge`; `davd` always sends `S256` |
| **Allowed User Groups** | The groups that may use `davd` (or **All Users**) | Pocket ID enforces it at login **and on every refresh**; a client created in the admin UI allows nobody until groups are selected |
| **Refresh token lifetime** | Default (30 days) or longer | The lifetime is sliding, and `davd` refreshes every hour, so it only matters if `davd` is offline that long |
| **Requires Reauthentication** | Off | Otherwise every portal visit requires a passkey ceremony; `davd` already requests re-authentication itself for step-up (`max_age=600`) |

Then configure `davd`:

- `oidc.issuer`: Pocket ID's `APP_URL` exactly as discovery reports it, e.g. `https://id.example.com` (lowercase, **no trailing slash**, no path). The issuer is immutable once users exist (canonical user IDs derive from it; [DEPLOYMENT.md](./DEPLOYMENT.md) §2).
- `oidc.client_id` / `oidc.client_secret_file`: the client ID and secret Pocket ID shows for the client.
- `required_group` and `shares[].access`: Pocket ID group **names**, not friendly names.

How Pocket ID behavior maps onto `davd`:

- **Groups** are released only for the `groups` scope, which `davd` always requests (§7.2). Pocket ID rebuilds claims on every refresh, so group changes reach `davd` within an hour.
- **Offboarding**: refresh returns `invalid_grant` for a disabled or deleted user and `access_denied` for a user no longer in the client's allowed groups. `davd` treats both as removal and disables the user immediately (§3.4).
- **Step-up**: Pocket ID honors `max_age` and always includes `auth_time` in ID tokens.
- **Signing keys**: RS256 by default; every key type `pocket-id key-rotate` can produce (RS256/384/512, ES256/384/512, Ed25519) is accepted. Rotating the Pocket ID key needs no `davd` change because `davd` refetches the JWKS on an unknown `kid`.
- **Refresh-token rotation**: Pocket ID rotates the refresh token on every use and revokes the whole grant when a rotated-out token is reused after a 1-minute grace period. `davd` stores each rotated token, so this is transparent in normal operation. After `davd admin restore` of a backup taken before the latest hourly revalidation, the restored refresh tokens are stale: Pocket ID reports reuse, and affected users are disabled at the next revalidation. Re-enable them with `davd admin users enable` and have them sign in again.
- **Hardening**: set `ALLOW_INSECURE_CALLBACK_URLS=false` in Pocket ID; `davd` never needs a plain-`http` callback.

### 7.2 Requirements for Any OIDC Provider

- **Redirect URI**: `https://<public_url>/_/callback`
- **Grant types**: Authorization Code (PKCE `S256`) + Refresh Token
- **Scopes**: `davd` always requests `openid profile email groups offline_access`. `groups` is needed by providers that release the `groups` claim only for that scope (Pocket ID, Dex); the provider must ignore scopes it does not know rather than reject the request. It must honor `offline_access` by issuing a refresh token; otherwise App Passwords and OAuth grants stop working 24 hours after each login (§3.4), and `davd` logs `login_no_refresh_token`.
- **Signing algorithm (ID tokens)**: One of `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, or `EdDSA`
- **Refresh-token / offline-session lifetime**: Idle and absolute lifetimes MUST comfortably exceed the 1-hour revalidation interval plus the 24-hour staleness window, and SHOULD be at least as long as the longest App Password / broker grant you intend users to keep (up to 365 days). Otherwise every connected app stops working when the IdP session expires, until the user signs in again (§3.4).
- **Access tokens**: No particular format is required; `davd` only uses the IdP access token to call `userinfo` during login and revalidation, and never accepts it on `/dav/*`.
- **Groups**: Included in the `groups` claim of the ID token or returned from `userinfo_endpoint`, and available again on refresh (in the refreshed ID token or `userinfo`); otherwise background revalidation cannot confirm membership and credentials go stale after 24 hours (§3.4). `userinfo` responses must include `sub`.
- **Step-up**: Honor `max_age=600` and **always** return `auth_time` in ID tokens when `max_age` is requested (OIDC Core §3.1.2.1); step-up logins without it are rejected (§4.1)
- **Revocation on refresh**: Answer the refresh of a disabled or removed user with `invalid_grant` (or `access_denied`) so `davd` offboards immediately rather than after the 24-hour staleness window.

### 7.3 authentik

Create an **OAuth2/OpenID Provider** and an application bound to it. Under the provider's **Advanced protocol settings**:

| authentik setting | Value | Why |
| --- | --- | --- |
| **Client type** | Confidential | `davd` authenticates to the token endpoint with its client secret |
| **Redirect URIs** | `https://<public_url>/_/callback`, matching mode **Strict** | The only redirect URI `davd` uses |
| **Signing Key** | An RSA or EC certificate (e.g. the self-signed default) | Without one, authentik signs ID tokens with `HS256`, which `davd` rejects (§7.2) |
| **Scopes** | `openid`, `email`, `profile`, **and `offline_access`** | authentik silently drops requested scopes that have no mapping on the provider and issues no refresh token without `offline_access`. Background revalidation then cannot run, and every App Password and OAuth grant stops working 24 hours after the user's last portal login (§3.4). `davd` logs `login_no_refresh_token` when this happens |
| **Include claims in id_token** | On | The default `profile` mapping releases `groups` (group names), so `davd` can read them from the ID token. When this is off, `davd` falls back to `userinfo` |
| **Refresh Token validity** | Default (`days=30`) or longer | authentik rotates the refresh token on every use, and `davd` refreshes hourly, so the lifetime is effectively sliding |

Set `oidc.issuer` to the issuer that discovery reports, including the trailing slash (e.g. `https://auth.example.com/application/o/<slug>/`).

How authentik behavior maps onto `davd`:

- **Offboarding**: deactivating or deleting a user deletes their tokens, so the next refresh returns `invalid_grant` and `davd` disables the user. authentik does **not** re-evaluate the application's policy bindings on refresh, so removing a user from a group that gates the application doesn't affect existing refresh tokens. Set `required_group` to have `davd` enforce group removal within an hour.
- **Refresh-token rotation**: with the default *revoke family on reuse* setting, presenting a rotated-out refresh token after the 30-second grace period revokes the whole token family. `davd` stores each rotated token before any other step of revalidation, so this is transparent in normal operation. The same `davd admin restore` caveat as Pocket ID applies (§7.1).
