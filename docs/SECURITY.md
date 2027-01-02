# `davd` Security Architecture & Threat Model Specification

This document specifies `davd`'s security model, trust boundaries, cryptographic design, STRIDE threat-to-mitigation matrix, supply-chain security controls, and incident-response playbooks. Subsystem implementation details live in [AUTH.md](./AUTH.md), [WEBDAV.md](./WEBDAV.md), [STORAGE.md](./STORAGE.md), [DEPLOYMENT.md](./DEPLOYMENT.md), [OBSERVABILITY.md](./OBSERVABILITY.md), [UPGRADES.md](./UPGRADES.md), and [TESTING.md](./TESTING.md).

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals.

## Reporting a Vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/abraham/davd/security/advisories/new) (repository **Security** tab → **Report a vulnerability**). Do **not** open public issues, pull requests, or discussions for security problems.

Include the `davd version` output, the affected endpoint or component, reproduction steps, and any relevant configuration with secrets redacted. Fixes are coordinated through a GitHub Security Advisory and released as described in §6.5.

**Supported versions**: Only the latest release receives security fixes. Operators SHOULD run the latest patch release.

---

## 1. Security Tenets & Explicit Trust Assumptions

`davd` is designed to be **secure with zero configuration**: there is no insecure mode, no development auth bypass in release binaries, and no opt-out of any security control (HTTPS enforcement, symlink refusal, xattr confinement, CSRF protection, `CSP: sandbox`, or credential expiry).

### 1.1 Capability Status

| Security Control | Mechanism | Status |
| --- | --- | --- |
| **Auto-generated master key + HKDF subkeys** | 256-bit `<data_dir>/davd.key` (`0600`) → 4 domain-separated HKDF-SHA256 subkeys | Implemented |
| **Master-key IDs & routine rotation** | Credential digests and refresh-token envelopes carry the producing key's ID; `rotate-key --keep-previous` retains the old key as `davd.key.previous` until credentials are re-keyed | Implemented |
| **Refresh-token encryption at rest** | AES-256-GCM v2 envelope (key ID + 96-bit random nonce) under `RefreshTokenKey`, with `user_id` bound as AAD | Implemented |
| **IdP isolation on `/dav/*`** | Only `davd`-issued scoped credentials accepted on `/dav/*`; IdP tokens rejected | Implemented |
| **Asymmetric JWS allowlist + JWKS rate limit** | `RS*`/`ES*`/`EdDSA` only, 1-signature check, 1 MiB body cap, `1/min` unknown-`kid` cooldown | Implemented |
| **Outbound IdP HTTPS enforcement** | TLS 1.2+, HTTPS-only `issuer` and discovered `authorization_endpoint`/`token_endpoint`/`jwks_uri`/`userinfo_endpoint`, redirects off HTTPS refused | Implemented |
| **Per-request `os.Root` + `O_NOFOLLOW`** | Syscall-level confinement, symlink invisibility & refusal, `.davd-tmp` isolation | Implemented |
| **Same-origin browser isolation** | `/dav` `CSP: sandbox; default-src 'none'` + `nosniff` + `attachment`; uncredentialed CORS only for origins listed on the App Password in use; `/_` `__Host-` cookies + `http.CrossOriginProtection` | Implemented |
| **DoS & abuse controls** | `ReadHeaderTimeout`, `BodyInactivityTimeout`, `64 KiB` `MaxHeaderBytes`, `1 MiB` XML cap, `Depth: infinity` `403`, `100k` `COPY` cap, `256` locks, IP/principal/key rate limits, `32`-request per-principal concurrency cap, `1%` disk floor | Implemented |
| **Supply-chain & build hardening** | `govulncheck`, `actions-lock`, `gosec`, weekly upstream `x/net/webdav` diff, `distroless:nonroot`, SBOM + SLSA provenance, CI/release check that binaries exclude the `davdtest` stub | Implemented |

### 1.2 Explicit Operator Trust Assumptions

`davd`'s security guarantees rely on these environmental invariants that `davd` cannot enforce by itself:

1. **Trusted TLS reverse proxy**: The reverse proxy configured in `trusted_proxies` faithfully terminates TLS, strips/overwrites untrusted client `X-Forwarded-For`/`X-Forwarded-Proto` headers, and is the sole network path from clients to `davd`.
2. **Exclusive local POSIX `data_dir`**: No untrusted local process writes into `data_dir` (POSIX `os.Root` cannot defend against out-of-band hard links or kernel bind mounts placed inside `data_dir`).
3. **Trusted OIDC Identity Provider**: The configured `oidc.issuer` accurately authenticates users, enforces MFA/SSO policy, returns truthful `sub`, `groups`, and step-up `auth_time` claims, and refuses refresh (`invalid_grant` or `access_denied`) on user offboarding or group removal.
4. **Host & backup confidentiality**: Host root access or unencrypted access to `<data_dir>/davd.key`, `davd.db`, `users/`, `shares/`, or `oidc.client_secret_file` compromises the instance; operators protect host permissions (`0600`/`0700`) and encrypt backups at rest. A `davd admin backup` bundle deliberately contains `davd.db` together with `davd.key` (and `davd.key.previous` during a routine rotation) so they can never be restored out of sync, which makes the whole bundle as sensitive as the live host.
5. **Trusted local administrators**: `davd admin` has no authentication of its own. Anyone who can read the configuration and read/write `data_dir` can disable users, revoke credentials, restore backups, and rotate the key (and, holding `davd.key`, forge any credential or cookie), so such access MUST be limited to administrators.

### 1.3 Threat Actors & Non-Goals

**In-scope threat actors:**

- **Unauthenticated network attacker**: anyone who can reach the reverse proxy; may send arbitrary requests, forge forwarding headers, brute-force credentials, or attempt resource exhaustion.
- **Malicious authenticated user**: a legitimate user attempting to read or modify other tenants' files, unshared spaces, or other users' vaults.
- **Holder of a leaked scoped credential**: an attacker with a stolen App Password or OAuth token attempting to exceed its `path_prefix`, `read_only` flag, or lifetime.
- **Malicious OAuth client**: an app that self-registers through Dynamic Client Registration to phish vault grants or intercept authorization codes.
- **Malicious content uploader**: a user who uploads HTML/SVG/JS to attack other users' browsers or the portal (stored XSS).
- **Cross-site attacker**: a web page visited by a signed-in user attempting CSRF against `/_` or `/dav`.

**Non-goals** (out of scope by design):

- Encrypting user file contents at rest; files are stored as plain files under `data_dir` and rely on host or volume encryption.
- Defending against a compromised or malicious IdP, reverse proxy, host root, local administrator, or container runtime/kernel (§1.2).
- Volumetric (network-layer) DDoS mitigation, which belongs at the network edge.
- Malware scanning or content inspection of uploaded files.

---

## 2. Trust Boundaries & Protected Assets

```text
[Public Internet — Untrusted Clients & Browsers]
        │  HTTPS (TLS 1.2+/1.3)
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Boundary 1: Reverse Proxy Edge (TLS termination only, never auth)    │
└───────┬──────────────────────────────────────────────────────────────┘
        │  HTTP/1.1 over loopback / internal subnet / Unix socket
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Boundary 2: HTTP & Auth Middleware                                   │
│  TrustedProxy (CIDR + right-to-left XFF, strip proxy identity hdrs)  │
│  RequireHTTPS (403 before credentials) • IP/Principal/Key rate limit │
│  Portal: __Host- encrypted cookies, http.CrossOriginProtection, CSP  │
│  DAV: CRC32 + HKDF-HMAC-SHA256 verification, 24h staleness gate      │
└───────┬──────────────────────────┬───────────────────────────────────┘
        │                          │ Outbound HTTPS (TLS 1.2+)
        ▼                          ▼
┌────────────────────────────┐  ┌──────────────────────────────────────┐
│ Boundary 3: Tenant & Vault │  │ Boundary 5: Upstream OIDC IdP        │
│  Canonical (issuer, sub)   │  │  Discovery, Rate-limited JWKS,       │
│  Share ACL ∩ TokenScope    │  │  PKCE S256, Step-up auth_time,       │
│  Vault-root lifecycle guard│  │  Hourly refresh + userinfo           │
│  Per-root LockManager      │  └──────────────────────────────────────┘
└───────┬────────────────────┘
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Boundary 4: OS Filesystem & SQLite Persistence                       │
│  Per-request os.Root • component openat(O_NOFOLLOW) • .davd-tmp      │
│  Atomic commit + fsync • 1% disk floor • davd.lock • SQLite WAL      │
└──────────────────────────────────────────────────────────────────────┘
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Boundary 6: Container / OS Sandbox                                   │
│  distroless:nonroot (65532), read_only, cap_drop ALL, systemd rules  │
└──────────────────────────────────────────────────────────────────────┘
```

### Protected Assets

| Asset | Confidentiality | Integrity | Availability |
| --- | --- | --- | --- |
| User files & dead properties (`users/`, `shares/`) | Strict tenant & vault/share isolation | Atomic writes, `fsync`, lock coordination | Quotas + `1%` free-space floor |
| Master key (`davd.key`, `davd.key.previous`) & `oidc.client_secret_file` | `0600`, never logged (`LogValue` redacted) | Atomic install (file + directory `fsync`), `rotate-key` recovery | Included with `davd.db` in `davd admin backup` bundles, which MUST be encrypted at rest (§1.2) |
| User credentials (`app_tokens.secret_hash`, cookies, `refresh_token_enc`) | Pepper-keyed HMAC / AES-256-GCM / `__Host-` cookies (8 h absolute session lifetime) | Constant-time checks, rotation + reuse revocation | `auth_epoch` `≤ 1 s` revocation |
| SQLite database (`davd.db`) | `0600` local file, WAL mode | `davd.lock`, `PRAGMA foreign_keys=ON`, forward-only migrations | `1%` disk floor, `VACUUM INTO` backups |

---

## 3. Cryptographic Architecture

### 3.1 Master Key & HKDF-SHA256 Key Hierarchy (`internal/auth/keys.go`)

On first start, `davd` generates a **256-bit (32-byte)** random master key from `crypto/rand` and atomically writes `<data_dir>/davd.key` with mode `0600` (`fsync` file + parent directory). Four independent 256-bit subkeys are derived via **HKDF-SHA256** (RFC 5869, nil salt, fixed domain-separation `info` labels):

| Subkey | HKDF `info` Label | Algorithm & Usage |
| --- | --- | --- |
| `CookieHashKey` | `davd-v1-cookie-hash` | `gorilla/securecookie` HMAC-SHA256 authentication of `__Host-davd-*` cookies |
| `CookieBlockKey` | `davd-v1-cookie-block` | `gorilla/securecookie` AES-256 encryption of `__Host-davd-*` cookies |
| `AppPasswordPepper` | `davd-v1-app-password-pepper` | `HMAC-SHA256` key for `app_tokens.secret_hash` (App Passwords, OAuth access & refresh tokens) and `oauth_codes.code_hash` |
| `RefreshTokenKey` | `davd-v1-refresh-token-enc` | `AES-256-GCM` encryption of `users.refresh_token_enc` (96-bit CSPRNG nonce per write) |

- **Key ID & fingerprint**: A key's non-secret identifier is the first 8 bytes of `SHA-256("davd-key-fingerprint\x00" || raw_key)`; its 16-hex-character form (`MasterKeyFingerprint`) appears in audit events without exposing key material.
- **Key-tagged credential digests**: `app_tokens.secret_hash` is `0x02 || key_id(8) || HMAC-SHA256(pepper, key_id ":" secret)`, so verification picks the pepper of the key that produced the digest. Untagged 32-byte digests written before key IDs existed are verified against the active key and then the previous key. A credential verified under the previous key or an untagged digest is re-hashed under the active key on that request (compare-and-swap on the old digest). Authorization codes keep an untagged digest under the active key only, because they are looked up by digest and expire after 60 s.
- **Refresh-token envelope (v2)**: `users.refresh_token_enc` is `"dv2\x00" || key_id(8) || nonce(12) || AES-256-GCM(token)`, with AAD `"davd-refresh-token-v2\x00" || "dv2\x00" || key_id || user_id`. Binding `user_id` means a ciphertext copied to another user's row fails to decrypt. Legacy ciphertexts (`nonce || AES-256-GCM(token)`, no AAD) are still decrypted, and hourly revalidation re-encrypts any legacy or previous-key ciphertext as a v2 envelope under the active key even when the IdP does not rotate the refresh token.
- **Retained previous key**: `<data_dir>/davd.key.previous` (`0600`) exists only during a routine rotation (§6.6). While present it is loaded as a decrypt/verify-only key: cookies and refresh tokens are always produced under the active key, cookies issued under the previous key stay readable, and credentials re-key on use.
- **Durable key installs**: Every key write (first start, `rotate-key`, `restore`) goes to a temporary file that is written, `fsync`ed, and renamed into place, followed by an `fsync` of `data_dir`; deleting `davd.key.previous` is also followed by a directory `fsync`. Any failure (including the directory `fsync`) aborts startup or the admin command. `restore` deletes the stale previous key, then installs `davd.key`, then the backup's previous key, so an interrupted restore can never pair a previous key with an unrelated `davd.key`.
- **Rotation semantics**: `davd admin rotate-key` is offline-only in every mode: it acquires `davd.lock` and refuses to run while the server is up, because a running server keeps its keys in memory.
  - `rotate-key` (compromise response, §6.3) deletes any `davd.key.previous` **before** atomically replacing `davd.key`, so a crash can never leave a compromised key accepted. Once `davd` starts, all sessions, App Passwords, OAuth broker grants, and stored IdP refresh tokens are invalid (files and user accounts remain intact).
  - `rotate-key --keep-previous` (routine rotation, §6.6) first copies the current key to `davd.key.previous`, then installs a new `davd.key`. It refuses while a different previous key is still retained.
  - `rotate-key --drop-previous` deletes `davd.key.previous` without generating a new key. It refuses while any unrevoked, unexpired credential, or the stored refresh token of any user who has one, still depends on that key, unless `--force` is passed. Refresh tokens of users without live credentials are not counted: nothing reads them, because minting a credential or approving a grant requires a fresh login that stores a new one.

### 3.2 Credential Entropy, Hashing & Constant-Time Verification

- **Format**: `<prefix>_<12-char base62 key_id>_<43-char base62 secret><6-char base62 CRC32>`, where `<prefix>` is `davd` (App Password), `davd_oa` (OAuth access token), or `davd_or` (OAuth refresh token). The CRC32 covers `<prefix>_<key_id>_<secret>`.
- **Entropy**: Each secret is 32 bytes from `crypto/rand`, encoded as a zero-padded 43-character base62 number (`62^43 > 2^256`, so the encoding is lossless): exactly **256 bits** of entropy per secret.
- **Why keyed `HMAC-SHA256` instead of Argon2id**: Passwords are never human-chosen; 256-bit CSPRNG secrets are infeasible to offline brute-force even with a fast MAC, while `HMAC-SHA256` prevents CPU-exhaustion DoS during high-QPS WebDAV bursts (thousands of `PROPFIND`/`GET`/`PUT` calls per minute).
- **Pre-DB rejection & constant-time comparison**: Malformed prefixes/lengths and invalid CRC32 checksums are rejected before touching SQLite or the cache; these checks depend only on public token structure, not secret material. Secret digests are verified exclusively via `crypto/subtle.ConstantTimeCompare`.
- **Secret scanning**: Distinct prefixes (`davd_`, `davd_oa_`, `davd_or_`) + embedded CRC32 checksum allow automated secret scanners (such as GitHub Secret Scanning) to detect leaked credentials with near-zero false positives.

### 3.3 OIDC / JWS & Outbound TLS Cryptography

- **JWS signature allowlist (`AllowedSignatureAlgorithms`)**: Strictly pinned to asymmetric algorithms `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`, and `EdDSA`. Rejects `alg: none`, symmetric `HS*`, and multi-signature JWS envelopes (`len(Signatures) != 1`).
- **PKCE**: Mandatory `S256` (SHA-256) on both upstream OIDC browser logins and `davd`'s own OAuth 2.0 broker (`plain` is rejected).
- **Canonical user IDs**: `hex(SHA-256(issuer + "\x00" + sub))` — immutable, collision-resistant, path-safe, immune to email/username reassignment.
- **Outbound TLS**: `auth.NewHTTPClient` enforces `tls.VersionTLS12` minimum with system root CAs (`SSL_CERT_FILE`/`SSL_CERT_DIR` for internal IdP CAs; `InsecureSkipVerify` is never supported).
- **Outbound URL & redirect hardening**: `oidc.issuer` and the discovered `authorization_endpoint`, `token_endpoint`, `jwks_uri`, and `userinfo_endpoint` MUST be `https://` URLs; discovery fails (and login stays unavailable) otherwise. The outbound client's `CheckRedirect` refuses any redirect to a non-`https` URL and stops after 10 redirects, since a downgraded token call would expose the client secret, authorization codes, and refresh tokens.

---

## 4. Threat Model Matrix (STRIDE)

Each row lists the controls that are implemented today. The last column states the risk that remains after those controls, followed by the authoritative spec reference.

| Category | Threat | Primary Controls | Residual Risk / Reference |
| --- | --- | --- | --- |
| **Spoofing** | Reverse-proxy bypass or `X-Forwarded-For`/`Proto` spoofing | Loopback/Unix default bind; CIDR-checked `trusted_proxies`; right-to-left XFF parsing failing closed on malformed tokens; `RequireHTTPS` (`403`) before auth; proxy identity headers (`Remote-User`, `X-Forwarded-User`, `X-Auth-Request-*`, …) stripped unconditionally | Misconfigured wide CIDR (`0.0.0.0/0`) defeats trust boundary ([DEPLOYMENT.md](./DEPLOYMENT.md) §3) |
| **Spoofing** | OIDC token forgery, `alg: none`, HS256 confusion, or IdP token replay on `/dav` | IdP tokens never accepted on `/dav/*`; asymmetric JWS allowlist; strict `iss`/`aud`/`exp`/`nonce` checks; step-up `auth_time` required (`max_age=600`) | Depends on IdP honoring `max_age` & signing integrity ([AUTH.md](./AUTH.md) §4.1, §7) |
| **Spoofing** | Brute-force / credential stuffing on `/dav` Basic/Bearer or `/_/oauth/token` | 256-bit CSPRNG secrets; CRC32 pre-DB check; per-IP (`20/min`) and per-`key_id` (`10/min`) auth-failure limits; credential-less `401` probes excluded; no whole-account lockout. The per-`key_id` limit is checked only after a wrong secret, so failures sent by someone who knows the non-secret `key_id` never lock out the valid credential | Shared NAT IP may hit per-IP limit under attack ([AUTH.md](./AUTH.md) §6) |
| **Spoofing** | Stolen portal session cookie | `__Host-` `Secure; HttpOnly; SameSite=Lax` cookie, encrypted and authenticated under HKDF subkeys; `8 h` absolute lifetime; disabled/deleted users rejected on authenticated portal requests; minting credentials or approving OAuth grants additionally requires step-up `auth_time ≤ 10 min` | Logout only clears the cookie in the browser; a copied cookie stays valid until its `8 h` expiry unless the user is disabled/deleted or `davd.key` is rotated without `--keep-previous` ([AUTH.md](./AUTH.md) §4.3) |
| **Spoofing** | Consent phishing by a malicious self-registered OAuth client (spoofed `client_name`) | Consent page labels the client **"unverified app"** and shows the redirect target and signed-in account; every grant is scoped to a single vault, can be downgraded to read-only, requires step-up `auth_time ≤ 10 min`, and is listed with a **Revoke** button on the vault page | A user who approves a malicious app grants it that vault until revoked or the grant expires ([AUTH.md](./AUTH.md) §2.3–§2.5) |
| **Spoofing** | Account takeover via IdP email/username reassignment | Users & storage roots keyed exclusively by immutable `SHA-256(issuer + "\x00" + sub)` | Changing `oidc.issuer` orphans existing accounts ([UPGRADES.md](./UPGRADES.md) §6.3) |
| **Tampering** | Path traversal (`../`), NUL injection, symlink TOCTOU escape, `.davd-tmp` access | Per-request `os.Root`; component-wise `openat(O_NOFOLLOW)`; `filteredDir` `fstatat(AT_SYMLINK_NOFOLLOW)` (incl. `DT_UNKNOWN`); NFC path normalization; `.davd-tmp` blocked everywhere | Out-of-band hard links / bind mounts require exclusive `data_dir` ([STORAGE.md](./STORAGE.md) §2.3) |
| **Tampering** | Partial/aborted `PUT` corrupting existing files | Per-root `.davd-tmp/` staging, explicit `Commit()` only after full `Content-Length` read, `fsync(file)` → `Rename` → `fsync(parent)`, discard on `Close()` | Cross-mount `MOVE` is non-atomic copy + delete (`207` on partial delete failure; [WEBDAV.md](./WEBDAV.md) §3.7) |
| **Tampering** | Cross-site request forgery (CSRF) against `/_` or `/dav` | Go stdlib `http.CrossOriginProtection` (`Sec-Fetch-Site` + `Origin`) on `/_`; `__Host-` `SameSite=Lax` cookies; `/dav` answers `POST` with `405` and never sends `Access-Control-Allow-Credentials`, so browsers refuse to attach cached Basic credentials to a cross-origin WebDAV request (credentialed preflights fail). A cross-origin request must carry a credential the page itself holds, and `davd` rejects it with `403` before WebDAV runs unless that credential lists the exact origin (per-App-Password allowed web origins; empty by default) | Requires HTTPS edge and strict `public_url` ([AUTH.md](./AUTH.md) §3.5, §4.3) |
| **Tampering** | OAuth authorization-code interception, open redirect, or refresh-token theft | `redirect_uri` exact match (loopback port excepted, RFC 8252); invalid `client_id`/`redirect_uri` renders an error page and never redirects; mandatory PKCE `S256`; `60 s` single-use codes; `iss` response parameter (RFC 9207); code replay revokes the whole grant; refresh rotation + reuse detection revokes the whole grant | Another app on the same device can claim the same private-use scheme, but cannot redeem a code without the PKCE verifier ([AUTH.md](./AUTH.md) §2.4–§2.5) |
| **Repudiation** | Unattributed security or administrative actions | Unified `audit=true` `slog` stream covering every auth, OAuth, vault, revalidation, and `davd admin` event listed in [OBSERVABILITY.md](./OBSERVABILITY.md) §3, correlated via `request_id` and `client_ip` | Log retention & tamper-resistance depend on operator log shipping ([OBSERVABILITY.md](./OBSERVABILITY.md) §3) |
| **Info Disclosure** | Stored XSS from user-uploaded HTML/SVG/JS stealing portal session cookies | `/dav` `GET`/`HEAD` emits `CSP: sandbox; default-src 'none'`, `nosniff`, `Content-Disposition: attachment` on active MIME types (`*+xml`, HTML, JS); portal cookies are `HttpOnly` `__Host-` | Isolation relies on browser support for CSP `sandbox`; downloaded active files can still run if the user opens them locally ([WEBDAV.md](./WEBDAV.md) §3.4, [AUTH.md](./AUTH.md) §4.3) |
| **Info Disclosure** | Secret leakage in logs, errors, metrics, or directory listings | Query strings, `Authorization`, `Cookie`, token plaintexts, `MasterKey`, `OIDCConfig.ClientSecret` never logged; zero PII labels in Prometheus; filtered ancestor listings never expose sibling vaults or unmounted shares | Operators must protect `davd.key` & backups ([OBSERVABILITY.md](./OBSERVABILITY.md) §2.3) |
| **Info Disclosure** | Cross-tenant data access via WebDAV `Destination` or shared-space ACLs | `Destination` validated against `public_url` + re-authorized under principal & `path_prefix`; per-root isolation; `path_prefix` segment-boundary checks; vault-name byte-for-byte NFC matching | Share access reflects `groups_snapshot` up to 1 h revalidation cadence ([WEBDAV.md](./WEBDAV.md) §2.3, §3.7) |
| **Elevation of Privilege** | Vault name reuse hijacking old vault-scoped credentials | Vault roots cannot be deleted/moved/overwritten over WebDAV (`403`); portal `POST /_/vaults/{name}/delete` performs double-sweep revocation (before & after dir removal) | Out-of-band host deletion bypasses invariant ([AUTH.md](./AUTH.md) §5.1) |
| **Elevation of Privilege** | Lingering access after IdP offboarding or group removal | Hourly background refresh + `userinfo` revalidation; immediate disable on `invalid_grant`, `access_denied`, or missing `required_group`; fail-closed after `24 h` staleness; mandatory token expiry (≤ 365 d); `auth_epoch` `≤ 1 s` admin revocation | Up to `1 h` normal (`24 h` IdP outage) window before offboarding takes effect ([AUTH.md](./AUTH.md) §3.4) |
| **Elevation of Privilege** | Container or host breakout | Static Go binary in `distroless/static-debian13:nonroot` (`65532`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit`, hardened systemd unit | Kernel and container-runtime escapes are out of scope (§1.3) ([DEPLOYMENT.md](./DEPLOYMENT.md) §7) |
| **DoS** | WebDAV XML bombs, `Depth: infinity`, recursive `COPY`, lock exhaustion | `1 MiB` XML `MaxBytesReader` (`413`); `PROPFIND Depth: infinity` rejected (`403`); `100,000`-entry `COPY` cap (`507`); `256` locks/principal & `1 h` max TTL; Go `encoding/xml` ignores DTDs/XXE | Clients must walk large trees with `Depth: 1` ([WEBDAV.md](./WEBDAV.md) §3.7–§5.2) |
| **DoS** | Slowloris, memory exhaustion on large transfers, disk exhaustion breaking SQLite | `ReadHeaderTimeout: 10s`, `IdleTimeout: 120s`, `BodyInactivityTimeout: 60s`, `MaxHeaderBytes: 64 KiB`, `32`-req/principal concurrency cap, `64 KiB` pooled streaming buffers, `sendfile`, per-account quotas + `1%` free-space floor | Reverse proxy must disable buffering ([DEPLOYMENT.md](./DEPLOYMENT.md) §4–§5, [STORAGE.md](./STORAGE.md) §7.3) |
| **DoS** | Forged-`kid` JWKS refetch amplification against IdP | `RateLimitedKeySet` coalesces concurrent fetches and enforces `1/min` cooldown (even after errors); `1 MiB` JWKS body cap | A legitimately rotated IdP signing key can be rejected for up to `1 min` if a refetch happened just before ([AUTH.md](./AUTH.md) §4, `internal/auth/keyset.go`) |
| **DoS** | OAuth Dynamic Client Registration flooding | `10` registrations per IP per hour; strict client metadata validation; clients without a grant garbage-collected after `24 h` | Distributed sources can still create short-lived client rows ([AUTH.md](./AUTH.md) §2.4, §6) |

---

## 5. Supply-Chain, Build & Dependency Security

1. **Minimal dependency surface**: Prefer Go standard library (`os.Root`, `crypto/hkdf`, `http.CrossOriginProtection`, `log/slog`) and small, audited libraries; avoid broad frameworks.
2. **Exact Go toolchain & vulnerability scanning**: `go.mod` pins an exact Go patch release via `toolchain`, kept on the latest patch; CI installs Go from `go.mod` and runs `govulncheck ./...` on every pull request, merge-queue run, and push to `main` as an advisory (non-required) job. Patch Go promptly when stdlib CVEs ship.
3. **Pinned CI actions & dependency updates**: All GitHub Actions are pinned via `gh actions-lock --verify`; Dependabot monitors Go modules, GitHub Actions, and Docker base images.
4. **Vendored fork CVE monitoring**: `.github/workflows/upstream-webdav-diff.yml` diffs `internal/dav/webdav` against `golang.org/x/net` weekly and files/updates a tracking issue whenever upstream commits land (compensating for `govulncheck` not scanning vendored copies).
5. **Static analysis & fuzzing**: `gosec`, `bidichk`, `bodyclose`, `sqlclosecheck`, `rowserrcheck`, and `nolintlint` run in CI alongside a 20-second run of every Go fuzz target, which cover the untrusted-input parsers listed in [TESTING.md](./TESTING.md) §5.
6. **Release provenance & test-stub exclusion**: Release images are built multi-arch (`linux/amd64`, `linux/arm64`) with `CGO_ENABLED=0 -trimpath`, published with SBOM and SLSA provenance (`provenance: mode=max`), and MUST NEVER include `-tags davdtest` (enforced by `scripts/check-no-davdtest.sh` against the CI build and the shipped release binaries).

---

## 6. Incident Response & Compromise Playbooks

### 6.1 Suspected Single App Password or OAuth App Compromise

1. Identify the credential via `davd admin tokens list --user <user-id>` (or ask the user to revoke it on the vault's page, `/_/vaults/<name>`, which lists its App Passwords and Connected Apps).
2. Revoke immediately:
   - App Password: `davd admin tokens revoke <key-id>`
   - OAuth grant: revoke via portal **Connected Apps → Revoke** or `davd admin tokens revoke-grant <grant-id>` (invalidates the entire access + refresh token family).

   The running server polls `auth_epoch` every second and drops cached credentials when it changes, so the revocation normally takes effect within **1 second**. If polling fails, the server logs a warning and the 60-second credential cache TTL bounds the delay instead.
3. Review `audit=true` logs and access logs for `key_id` / `user_id` / `client_ip` to assess affected files.

### 6.2 Urgent Account Compromise or Employee Offboarding

1. Disable the user in the upstream OIDC IdP **and** run immediately on `davd`:
   ```sh
   davd admin users disable --config /etc/davd/config.yaml <user-id>
   ```
   *(Waiting for IdP offboarding alone takes up to 1 hour in the normal case. After `users disable`, portal requests are refused immediately because each one re-reads the user, and `/dav` credentials stop working within about 1 second through `auth_epoch`, or at most 60 seconds if `auth_epoch` polling is failing.)*
2. To schedule full data removal (30-day retention) and revoke all tokens at once:
   ```sh
   davd admin users delete --config /etc/davd/config.yaml <user-id>
   ```

### 6.3 Master Key (`davd.key`) Compromise or Database Exfiltration

If `<data_dir>/davd.key`, `davd.key.previous`, or `davd.db` is exposed:

1. Stop `davd`, rotate the master key, then start `davd` again. Rotation is offline-only and refuses to run while the server holds `davd.lock` (§3.1):
   ```sh
   # 1. Stop the server (e.g. systemctl stop davd, or docker compose stop davd)
   davd admin rotate-key --config /etc/davd/config.yaml
   # 2. Start the server so it loads the new key
   ```
   Do **not** pass `--keep-previous` here: plain `rotate-key` also deletes any retained `davd.key.previous`. Once `davd` starts with the new key, **every** browser session, App Password, OAuth broker token, and encrypted IdP refresh token is invalid. User files and accounts are unaffected.
2. Rotate `oidc.client_secret_file` at the OIDC IdP (if host/secrets access is suspected) and revoke active IdP offline sessions for affected users if both `davd.key` and `davd.db` were exfiltrated together (which would allow offline decryption of `users.refresh_token_enc`).
3. Audit recent `oauth_token_issued`, `token_minted`, and `admin_*` logs.

### 6.4 Post-Rollback Revocation Reminder

Restoring a pre-upgrade SQLite backup ([UPGRADES.md](./UPGRADES.md) §7.3) reverts any `users disable`, `users delete`, or token/grant revocations recorded **after** that backup was taken. Immediately re-apply all interim security revocations (or run `davd admin rotate-key`) before returning the rolled-back instance to service.

### 6.5 Security Patch Release Policy

- Security fixes SHOULD ship as **patch releases (`vX.Y.Z`)** with zero SQLite schema migrations and zero breaking config changes so operators can deploy them immediately with a drop-in binary/image swap and zero-risk rollback (see [UPGRADES.md](./UPGRADES.md) §2.2).

### 6.6 Routine Master-Key Rotation

Routine rotation limits how long one key stays in use without logging everyone out. It needs two short restarts:

1. Stop `davd`, then retain the current key and install a new one:
   ```sh
   davd admin rotate-key --keep-previous --config /etc/davd/config.yaml
   ```
2. Start `davd`. Browser sessions issued under the previous key remain valid until they expire (≤ 8 h). Each App Password or OAuth token is re-hashed under the new key the next time it is used, and the stored IdP refresh tokens of users with live credentials are re-encrypted at the next hourly revalidation.
3. After a window long enough for your clients to sync (for example, a week), stop `davd` and finish the rotation:
   ```sh
   davd admin rotate-key --drop-previous --config /etc/davd/config.yaml
   ```
   The command refuses and reports counts while live credentials or refresh tokens still depend on the previous key. Re-run it later, or add `--force` to invalidate the remaining ones; their owners mint new App Passwords or reconnect their apps. Then start `davd`.

Every step emits `admin_rotate_key` with `mode` (`keep_previous` or `drop_previous`) and the key fingerprints ([OBSERVABILITY.md](./OBSERVABILITY.md) §3).
