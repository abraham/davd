# `davd` WebDAV Protocol Specification

This document specifies `davd`'s WebDAV HTTP surface (`/dav/*`), virtual mount namespace, RFC 4918 Class 1 & 2 method semantics, locking and `If`-header evaluation, error mapping, client interoperability behavior, and vendored fork maintenance contract.

This specification is normative. Where the current implementation does not yet meet a requirement, the gap is tracked in [§10 Known Conformance Gaps](#10-known-conformance-gaps) and referenced inline as **(gap G*n*)**.

---

## 1. Overview & Protocol Invariants

`davd` exposes an **RFC 4918 Class 1 & 2** file-storage WebDAV API mounted at the fixed prefix `/dav`. CalDAV, CardDAV, WebDAV ACL/versioning extensions, and Nextcloud E2EE are out of scope for v1.

> **Compliance class 3.** `DAV: 3` is not a feature set; it asserts conformance to RFC 4918 (as opposed to RFC 2518), e.g. no lock-null resources, `Overwrite` defaulting to `T`. `davd` already follows these RFC 4918 semantics. It advertises `DAV: 1, 2` and SHOULD add `3` once the Class 2 gaps in §10 are closed.

| Capability | Mechanism | Status |
| --- | --- | --- |
| **RFC 4918 Class 1 & 2** | Vendored, hardened fork of `golang.org/x/net/webdav` (`internal/dav/webdav`) | Implemented |
| **Virtual mount namespace** | `/dav/` → `/dav/home/` + authorized `/dav/shared/<name>/` via `CompositeFS` | Implemented |
| **Credential scoping** | Segment-boundary `path_prefix` enforcement + filtered ancestor listings | Implemented |
| **Atomic staged `PUT`** | Per-root `.davd-tmp/` staging with explicit `Commit()`, preconditions, and early quota `507` | Implemented |
| **Streaming `PROPFIND` + gzip** | Batched `ReadDir(256)` walk, zero-reflection live-prop streaming, `gzip.BestSpeed` | Implemented |
| **Per-root Class 2 locking** | One in-memory `LockSystem` per physical storage root (`LockManager`) with per-principal caps | Implemented |
| **`Destination` & `Overwrite` hardening** | Origin validation against `public_url`, path-only rewrite, cross-mount copy + delete `MOVE` | Implemented |
| **Zero-copy `GET`/`HEAD` + XSS defense** | Bare `*os.File` → `http.ServeContent` (`sendfile`) with `CSP: sandbox`, `nosniff`, `CORP: same-origin`, `attachment` | Implemented |
| **Upstream fork security tracking** | Pinned upstream commit + weekly diff workflow (`.github/workflows/upstream-webdav-diff.yml`) | Implemented |

### Core Invariants

1. **Transport, auth & rate-limit preconditions**: Every `/dav/*` request passes through `RequireHTTPS` (trusted `X-Forwarded-Proto: https`), per-IP rate limiting, `davd` credential authentication (OAuth broker Bearer token or App Password — never upstream IdP tokens), and per-principal rate limiting before reaching `dav.Handler` (see [AUTH.md](./AUTH.md)).
2. **Per-request confined roots**: `MountResolver` opens each authorized storage root (`os.Root`) for the single request and closes all root descriptors in a deferred cleanup before returning.
3. **Up-front path canonicalization**: Request paths, `Destination` paths, and tagged `If`-header resource paths are normalized to **Unicode NFC** and then checked for NUL bytes, `..` traversal segments, and `.davd-tmp` segments (`403 Forbidden`) before dispatch (§2.2).
4. **Atomic committed writes**: No aborted, disconnected, or quota-exceeded `PUT` may truncate or replace an existing resource.
5. **Vault lifecycle protection**: Top-level non-hidden directories under `/dav/home/` are vaults and MUST NOT be deleted, moved, or overwritten over WebDAV (see [AUTH.md](./AUTH.md) §5.1).
6. **Same-origin isolation from `/_/*`**: Every WebDAV `GET`/`HEAD` response carries `Content-Security-Policy: sandbox; default-src 'none'`, giving downloaded content an opaque origin that cannot access `/_/*` portal cookies or endpoints.
7. **Lock integrity**: A request that modifies a resource, or a member of a collection, that is locked by someone else MUST fail with `423 Locked` unless the request submits a matching lock token owned by the caller. This holds regardless of which `If`-header state list evaluated true, and regardless of how deep the locked member sits below the request target (§5.4).

---

## 2. Virtual Namespace, Mount Topology & Path Scoping

### 2.1 Virtual Mount Layout

`davd` mounts all WebDAV resources under the fixed prefix `/dav`:

```text
/dav/                        Virtual read-only root collection
├── home/                    Authenticated user's private storage root (users/<user_id>/)
│   ├── <vault>/             Top-level non-hidden directory ("vault"; protected lifecycle)
│   └── ...
└── shared/                  Virtual read-only collection (present only if ≥ 1 share is authorized)
    ├── <share-a>/           Authorized shared space root (shares/<share-a>/)
    └── <share-b>/           Authorized shared space root (shares/<share-b>/)
```

- **Why `home/` is nested under `/dav/`**: Mounting the user's home at `/dav/home/` rather than `/dav/` guarantees that a user-created directory named `shared` can never collide with the `/dav/shared/` virtual mount.
- **Virtual collections (`/` and `/shared`)**:
  - Read-only: `PUT` and `MKCOL` return `405 Method Not Allowed` (the collection already exists). `PROPPATCH`, `LOCK`, `DELETE`, and `MOVE` targeting them, and `COPY`/`MOVE` with them as `Destination`, return `403 Forbidden`.
  - Report a fixed Unix-epoch modification time (`1970-01-01T00:00:00Z`), no dead properties, and an empty `DAV:supportedlock`.
  - `/dav/shared/` exists **only** when the authenticated principal has at least read access to one configured share; otherwise requests to `/dav/shared` return `404 Not Found`.
  - Share entries under `/dav/shared/` are listed in deterministic lexicographic order by share name.
- **Mount roots (`/dav/home` and `/dav/shared/<name>`)**: Cannot be deleted (`403`), moved (`403`), overwritten by `PUT` (`405`), or re-created by `MKCOL` (`405`).

### 2.2 Path Validation & Unicode Normalization

Before resolving mounts, `dav.Handler` canonicalizes `r.URL.Path`, the `Destination` URL path (for `COPY`/`MOVE`), and every tagged resource URL in the `If` header (§5.4):

1. Normalize the path to **Unicode NFC** (`storage.NormalizePath`), so that NFD paths sent by macOS clients resolve to the same names as NFC paths sent by Linux/Windows clients.
2. Then reject with `403 Forbidden` if the normalized path contains a NUL byte (`\x00`), any `..` segment, or any segment equal to `.davd-tmp` under **case-insensitive** comparison. Validation MUST run on the final normalized form so no input can normalize into a forbidden segment, and the case-insensitive match keeps the staging directory unreachable on case-insensitive filesystems (such as APFS), where `.DAVD-TMP` would otherwise resolve to it. The same `storage.IsStagingDirName` check applies to `Destination` paths, storage-layer path cleaning, directory listings (which hide every case variant), and App Password `path_prefix` values. As a consequence, names that differ from `.davd-tmp` only in case cannot be created, and any that already exist on case-sensitive storage are hidden and unreachable over WebDAV.

Normalization policy:

- **Storage form**: Every name `davd` creates (via `PUT`, `MKCOL`, `COPY`, `MOVE`, or `LOCK`) is stored in NFC. On-disk names in any other form, for example files placed directly into `data_dir` by an operator, are unreachable over WebDAV because every request path is normalized to NFC before lookup. Operators MUST NOT populate storage roots with non-NFC names out of band.
- **Response hrefs**: `PROPFIND` hrefs are emitted in NFC, percent-encoded per RFC 3986. A client that requested an NFD URL receives NFC hrefs. Clients that recognize a collection's own entry in a `Depth: 1` response by byte-comparing its href with the request URI may therefore list the collection as its own child; such clients are expected to compare decoded, normalized paths.

### 2.3 Effective Permissions & `path_prefix` Scoping

Each mounted root in `CompositeFS` carries a `ReadOnly` flag computed from the principal's ACL and credential scope:

- **`/home`**: Writable unless the credential has `read_only = true`.
- **`/shared/<name>`**: Mounted only if at least one group in the principal's `groups_snapshot` appears in `shares[].access` (`write` takes precedence over `read` across multiple matching groups). `ReadOnly = true` if the effective group permission is `read` **or** the credential has `read_only = true`.

When a credential carries a non-empty `path_prefix` (for example `/home/Notes` or `/shared/team`), `CompositeFS` normalizes it to NFC, cleans it, and classifies every requested path on **segment boundaries** (`/home/Notes` matches `/home/Notes` and `/home/Notes/...`, never `/home/Notes-backup`):

| Path Relation to `path_prefix` | `Stat` / `PROPFIND` / `OpenFile` (read) | `DeadProps` | Mutating Methods (`PUT`, `MKCOL`, `DELETE`, `MOVE`, `COPY` dst, `PROPPATCH`, `LOCK`) |
| --- | --- | --- | --- |
| **Inside subtree** (`== path_prefix` or `<path_prefix>/...`) | Allowed (subject to mount ACL) | Allowed | Allowed inside subtree; `DELETE` and `MOVE` targeting `path_prefix` itself are **rejected (`403`)** |
| **Strict ancestor** (e.g. `/`, `/home`, `/shared`) | Allowed with **filtered view**: directory listing exposes only the single next child leading toward `path_prefix` (never synthesizing unauthorized/unmounted shares) | Empty (no error) | `403 Forbidden` |
| **Outside subtree & not ancestor** | `403 Forbidden` | `403 Forbidden` | `403 Forbidden` |

The filtered ancestor view lets WebDAV clients that mount `/dav/` (such as Finder or `rclone`) walk down to the scoped vault or share without revealing sibling vaults or shares.

### 2.4 Vault Lifecycle Protection over WebDAV

As specified in [AUTH.md](./AUTH.md) §5.1, any non-hidden directory directly under `/dav/home/` (`/dav/home/<vault>`, name not starting with `.`) is a vault root bound by name to vault-scoped credentials. Over WebDAV:

- `DELETE /dav/home/<vault>` → `403 Forbidden`.
- `MOVE` with source `/dav/home/<vault>` → `403 Forbidden` (checked in `CompositeFS.Rename` before the cross-mount copy fallback so no partial copy occurs).
- `COPY`/`MOVE` with `Overwrite: T` onto an existing `/dav/home/<vault>` → `403 Forbidden` (the implicit destination `RemoveAll` is rejected by the vault-root guard).
- `MKCOL /dav/home/<new-vault>` and `COPY`/`MOVE` to a non-existent `/dav/home/<new-vault>` → allowed.
- **Failed `COPY` cleanup exception**: If a `COPY` targeting a previously non-existent `/dav/home/<new-vault>` fails mid-tree (for example due to quota exhaustion or the entry cap), the engine cleans up the partially created destination via `CreatedTreeRemover.RemoveCreatedTree`, which intentionally bypasses the vault-root guard because no credential can reference a vault created within the same failed request.

---

## 3. Request Lifecycle & HTTP Method Semantics

### 3.1 Request Flow

```mermaid
sequenceDiagram
    participant C as WebDAV Client
    participant S as Server / Chi Middleware
    participant H as dav.Handler
    participant R as MountResolver
    participant W as Forked webdav.Handler
    participant F as CompositeFS / LockManager

    C->>S: HTTPS (via Reverse Proxy) → /dav/...
    Note over S: RequestID → TrustedProxy → AccessLog (inactivity deadline)<br/>→ RequireHTTPS → IP RateLimit → Auth → Principal RateLimit
    S->>H: ServeHTTP(w, r)
    Note over H: Validate & NFC-normalize path;<br/>if COPY/MOVE: validate Destination vs public_url & rewrite path-only
    H->>R: resolve(req)
    R-->>H: RequestMounts (per-request os.Roots, quotas, path_prefix)
    H->>W: ServeHTTP(w, req) with CompositeFS + compositeLockSystem
    W->>F: Confirm locks / FileSystem ops
    F-->>W: Result (or bare *os.File for GET/HEAD)
    W-->>C: HTTP/WebDAV response
    Note over H: defer rm.Close() closes all os.Root handles
```

### 3.2 Method Support Matrix

| Method | Supported | Notes |
| --- | --- | --- |
| `OPTIONS` | Yes | Advertises `DAV: 1, 2`, `MS-Author-Via: DAV`, and an `Allow` header reflecting effective permissions |
| `GET`, `HEAD` | Yes | Regular files only (`405` on collections); zero-copy `sendfile`, `Range`, conditional headers |
| `PUT` | Yes | Atomic staged upload with preconditions and quota reservation (`201`/`204`); `Content-Range` rejected (`400`) |
| `DELETE` | Yes | Recursive delete (`204`, or `207` on partial failure); refuses virtual dirs, mount roots, `path_prefix` root, vault roots (`403`); destroys locks rooted at or below the target |
| `MKCOL` | Yes | Any request body rejected (`415`); creates collection (`201`) |
| `COPY` | Yes | `Depth: 0` or `infinity` (omitted = `infinity`); 100k entry cap; partial cleanup on failure |
| `MOVE` | Yes | Same-root atomic rename or cross-mount copy + delete (`201`/`204`/`207`); source locks destroyed, destination locks kept |
| `PROPFIND` | Yes | `Depth: 0` or `1` only (`infinity`/omitted → `403`); streaming XML + optional `gzip` |
| `PROPPATCH` | Yes | Atomic xattr dead-property update (`207`); `3 KiB` cap (`507` propstat) |
| `LOCK` | Yes | Exclusive & shared write locks; create (`200`/`201`) or empty-body refresh (`200`) |
| `UNLOCK` | Yes | Releases caller-owned lock (`204`) |
| `POST` | **Rejected** | Always `405 Method Not Allowed` from the WebDAV engine, with an `Allow` header that never lists `POST` (upstream `x/net/webdav` served `POST` like `GET`) |
| Any other method | **Rejected** | `501 Not Implemented` for methods `davd` does not implement (for example `PATCH`, `REPORT`, `SEARCH`), per RFC 9110 §9.1. Only `POST`, a recognized method that is never allowed, gets `405` |

Every `405 Method Not Allowed` response MUST include an `Allow` header listing the methods permitted on the target, computed as in §3.3 (RFC 9110 §15.5.6). `ServeHTTP` adds it centrally to every `405`, whichever handler produced it.

### 3.3 `OPTIONS`

`OPTIONS` always returns `200 OK` with:

```http
DAV: 1, 2
MS-Author-Via: DAV
```

and an `Allow` header determined by the target resource's state **and the caller's effective permissions** (§2.3):

| Target State | `Allow` Header |
| --- | --- |
| Non-existent resource | `OPTIONS, LOCK, PUT, MKCOL` |
| Existing collection | `OPTIONS, LOCK, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND` |
| Existing regular file | `OPTIONS, LOCK, GET, HEAD, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND, PUT` |

When the target is read-only for the caller (a virtual collection, a read-only mount or credential, or a strict ancestor of `path_prefix`), mutating methods (`PUT`, `MKCOL`, `DELETE`, `PROPPATCH`, `MOVE`, `LOCK`, `UNLOCK`) MUST be omitted. A read-only collection therefore advertises `OPTIONS, COPY, PROPFIND`, a read-only file `OPTIONS, GET, HEAD, COPY, PROPFIND`, and a missing resource on a read-only mount (or any path outside `path_prefix`) only `OPTIONS`. Mount roots, vault roots, and the `path_prefix` root MUST omit `DELETE` and `MOVE` (for example `OPTIONS, LOCK, PROPPATCH, COPY, UNLOCK, PROPFIND`). Permissions come from the optional `webdav.AccessReporter` (`Writable`, `Removable`) implemented by `CompositeFS`.

### 3.4 `GET` & `HEAD`

1. Opens the resource read-only (`OpenFile` with `O_RDONLY`). Returns `404` if absent, `403` if outside scope/symlink, or `405 Method Not Allowed` if the target is a collection.
2. Wraps `File.Stat()` via `FileInfoWrapper` without wrapping the underlying `*os.File`.
3. Emits hardening and caching headers before streaming:
   - `ETag`: strong inode-based ETag (§4.3).
   - `X-Content-Type-Options: nosniff`
   - `Content-Security-Policy: sandbox; default-src 'none'`
   - `Cross-Origin-Resource-Policy: same-origin`: prevents other sites from embedding WebDAV content via no-cors requests, which browsers would otherwise send with cached `Basic` credentials. Sent on every `GET`/`HEAD` response, including `206` and `304`.
   - `Content-Type`: extension-based MIME type (falling back to `application/octet-stream`; contents are never sniffed).
   - `Content-Disposition: attachment`: added whenever `Content-Type` matches an **active MIME type**:
     - `text/html`, `application/xhtml+xml`
     - `text/xml`, `application/xml`, or any media type ending in `+xml` (including `image/svg+xml`)
     - `text/javascript`, `application/javascript`, `application/ecmascript`
4. Delegates directly to `http.ServeContent` with the bare `*os.File`, providing HTTP `Range` (`206 Partial Content`), `If-None-Match` (`304 Not Modified`), `If-Modified-Since`, and zero-copy `sendfile`. `GET` responses are **never** gzip-compressed by `davd`.

### 3.5 `PUT`

`PUT` is rewritten in the vendored fork to guarantee atomic, precondition-checked, quota-enforced uploads:

1. **Collection guard**: If the target already exists and is a directory, return `405 Method Not Allowed`.
2. **Partial-PUT guard**: If the request carries a `Content-Range` header, return `400 Bad Request` without touching the target. `davd` does not support partial `PUT`, and treating the fragment as the full representation would silently truncate the file (RFC 9110 §14.5). The check runs before lock confirmation, quota reservation, and staging, so neither an existing nor a new target is touched.
3. **Lock confirmation**: Evaluate `If` header locks (or acquire a temporary lock) via `confirmLocks` (`412` / `423`; §5.4).
4. **Conditional preconditions (RFC 9110 §13)**: Before reading the request body, evaluate in RFC 9110 §13.2.2 order: `If-Match` (strong comparison), then `If-Unmodified-Since` (only when `If-Match` is absent; an unparsable date is ignored), then `If-None-Match` (weak comparison, including `If-None-Match: *`). Any failure returns `412 Precondition Failed`.
5. **Quota pre-reservation**: Determine expected upload size from `r.ContentLength` (if `>= 0`) or, for chunked uploads (macOS Finder), the non-negative `X-Expected-Entity-Length` header (`0` if neither is present). Call `QuotaReserver.ReserveQuota` **before** reading `r.Body`, so clients sending `Expect: 100-continue` receive an immediate `507 Insufficient Storage` without transmitting the payload.
6. **Staged streaming**: Open a per-root staged upload via `StagedFileSystem.StageWrite` (`409 Conflict` if the parent directory does not exist) and stream `r.Body` with `io.CopyBuffer` using pooled `64 KiB` buffers (`copyBufPool`).
   - Mid-stream quota or 1%-free-space-floor overflow → `507 Insufficient Storage`.
   - `http.MaxBytesError` → `413 Content Too Large`.
   - Short read (`r.ContentLength >= 0 && written != r.ContentLength`) or client cancellation → `400 Bad Request`.
7. **Commit or discard**:
   - On full read without error, call `staged.Commit(ctx)` (fsyncs staged file, atomically renames over target, fsyncs parent directory) and settle the quota reservation.
   - On any earlier error, `defer staged.Close()` removes the uncommitted staged file and releases the quota reservation; any pre-existing target file remains untouched.
8. **Response**: Sets the new resource's `ETag` header and returns `201 Created` if the resource did not previously exist, or `204 No Content` on overwrite. Sending `ETag` is permitted because the body is stored byte-for-byte without transformation (RFC 9110 §9.3.4).

The client-supplied `Content-Type` is not stored; `DAV:getcontenttype` is always derived from the file extension.

### 3.6 `MKCOL` & `DELETE`

- **`MKCOL`**: Confirms locks, rejects any request body with `415 Unsupported Media Type` (RFC 4918 §9.3), creates the directory (`409 Conflict` if parent does not exist, `405 Method Not Allowed` if resource already exists or targets a virtual/mount root), and returns `201 Created`. A body is present when `Content-Length > 0` **or** the request uses `Transfer-Encoding: chunked` (`r.ContentLength == -1`) and at least one byte can be read. An empty chunked body is accepted, and a failed body read returns `400 Bad Request`.
- **`DELETE`**:
  1. Treats any `Depth` header as `infinity` (RFC 4918 §9.6.1).
  2. Confirms locks with **infinite depth**: the request fails with `423 Locked` if the target **or any member** is locked by another principal and the caller did not submit that lock's token (§5.4). Removing the target also changes its parent's membership, so a lock on the parent collection requires its token too.
  3. Stats the target first (`404 Not Found` if missing) and blocks virtual collections, mount roots, the `path_prefix` root, and vault roots (`403 Forbidden`).
  4. Removes the tree recursively.
  5. On success, destroys every lock rooted at or below the target, including locks held by the request itself (RFC 4918 §9.6), and returns `204 No Content`.
  6. If some members cannot be removed, returns `207 Multi-Status` listing each failed member href with its status (RFC 4918 §9.6.1). Ancestors of a failed member are not removed and are not listed. The fast path is a single `RemoveAll`. Only when it fails with an I/O error on a collection does `deleteRemaining` retry member by member to determine exactly what remains. A policy refusal (`403`/`405` from vault-root, scope, or read-only guards) happens before anything is removed and is returned as-is, never retried member by member. A failure on the target alone (for example a single file) is a plain status.

### 3.7 `COPY` & `MOVE`

#### `Destination` Header Validation & Rewrite

Every `COPY` and `MOVE` validates the `Destination` header in `dav.Handler` before reaching the WebDAV engine:

1. Header MUST be present and parse as a valid URL (`400 Bad Request`).
2. URL MUST NOT contain userinfo, a query, or a fragment (`400 Bad Request`). Any literal `?` or `#` in the header is rejected, including an empty query or fragment such as a trailing `?`. Percent-encoded `%3F` and `%23` in the path are ordinary name characters. Silently dropping a query or fragment would change the target resource.
3. If `Scheme` or `Host` is present (standard for WebDAV clients sending absolute `https://...` URLs), `Scheme` MUST match `public_url.Scheme` (`https`, case-insensitive) and `Host` MUST match `public_url.Host` (case-insensitive, with explicit `:443` normalized away). Mismatches return `502 Bad Gateway`, signalling a destination on another server (RFC 4918 §9.8.5).
4. `u.Path` is NFC-normalized and cleaned, MUST then pass path validation (§2.2), and MUST equal `/dav` or begin with `/dav/` (`403 Forbidden`).
5. `dav.Handler` rewrites `Destination` to the percent-escaped **path-only** form (`(&url.URL{Path: cleanPath}).EscapedPath()`). This ensures downstream parsing never fails with `502` when a reverse proxy rewrites the HTTP `Host` header.

#### Shared Rules (`COPY` & `MOVE`)

- **Self-target**: `dst == src` → `403 Forbidden`.
- **Parent-into-child**: Copying or moving a collection into its own descendant (`isChildPath(src, dst)`) → `403 Forbidden`.
- **Child-onto-ancestor**: Copying or moving a resource onto one of its own ancestors with `Overwrite: T` → `403 Forbidden`, because the implicit destination delete would destroy the source (matches Apache `mod_dav`). With `Overwrite: F` the existing ancestor yields `412`.
- Both checks run before lock confirmation, so they are never masked by a `423` from conflicting temporary locks.
- **Missing destination parent** (or non-directory parent): `409 Conflict` (checked before modifying any destination resource).
- **`Overwrite` header**:
  - Allowed values: `"T"`, `"F"`, or omitted. Any other value returns `400 Bad Request`.
  - Omitted `Overwrite` defaults to `"T"` on **both `COPY` and `MOVE`** per RFC 4918 §9.8.4 and §9.9.3 (upstream `x/net/webdav` treated omitted `Overwrite` as `"F"` on `MOVE`).
  - If destination exists and `Overwrite: F`, returns `412 Precondition Failed`.
  - If destination exists and `Overwrite: T`, the operation behaves as if `DELETE` (Depth `infinity`) were applied to the destination first (RFC 4918 §9.8.4, §9.9.3), subject to vault-root and scope guards. This includes confirming that no member of the destination is locked by another principal (§5.4).
  - **Destination locks on overwrite** (RFC 4918 §7.5): A lock rooted at the destination URL itself survives an overwriting `COPY`/`MOVE`, and the new resource falls within its scope. This supports save-by-rename clients that write a temporary file and `MOVE` it over a locked original. Locks rooted strictly below an overwritten destination collection are destroyed along with those members.
  - **Atomic replacement for non-collections**: When neither source nor destination is a collection, the destination is replaced atomically rather than deleted first. Same-root `MOVE` uses `rename(2)` over the destination, and `QuotaFS.Rename` releases the replaced file's bytes from the account. `COPY` (or cross-mount `MOVE`) stages the new content and commits it over the destination exactly like `PUT` (§3.5). A failed request therefore leaves the existing destination intact, consistent with Invariant 4. Like `PUT`, an overwriting `COPY` reserves the full source size before the commit settles the net difference, so it can return `507` near the quota limit even when the net change is small. The replaced destination's dead properties are discarded and the source's are copied, exactly as with delete-then-copy. Overwriting a collection, or replacing a file with a collection or vice versa, is inherently non-atomic: the destination tree is removed before the copy or rename, and a failure afterwards can leave the destination absent or partial.
- **Status codes**: `201 Created` when destination did not previously exist; `204 No Content` when an existing destination was overwritten; `207 Multi-Status` on partial failure as described below.

#### `COPY` Specifics

- **Lock confirmation**: Confirms locks on the **destination only** (RFC 4918 §7.5.1), so copying from a source locked by another client is permitted. When an existing destination collection is overwritten, the confirmation covers the whole destination tree. Locks are never copied.
- **`Depth` header**: Must be `0`, `infinity`, or omitted (omitted defaults to `infinity`); any other value returns `400 Bad Request`.
- **Resource caps**:
  - Total copied entries capped at **`100,000`** (`defaultMaxCopyEntries`); exceeding returns `507 Insufficient Storage`.
  - Directory recursion capped at **`1,000`** levels (`maxCopyDepth`); exceeding returns `507 Insufficient Storage`. This is a resource limit, not a server fault, so it is never reported as `500`. The same cap applies to the copy phase of a cross-mount `MOVE`.
- **Quota & dead properties**: Each copied regular file reserves quota for `srcStat.Size()`, stages through `StagedFileSystem`, and copies xattr dead properties via `DeadPropsFileSystem` (dead properties are also copied for collections).
- **Failure cleanup**: If the top-level destination did not exist before the `COPY` and an error occurs mid-copy, `davd` performs best-effort recursive removal of the newly created destination tree via `RemoveCreatedTree` and returns the single status of the error that aborted the copy.
- **Partial failure**: If the destination cannot be rolled back (it existed before the request and was modified, or cleanup of a new destination fails), the response is `207 Multi-Status` listing the destination href of the member that failed, with its status (RFC 4918 §9.8.5). The copy stops at the first failure, so members after it are not attempted. A partial failure is never reported as success, nor as a bare error status implying nothing changed. A failure that leaves an existing destination untouched (a refused delete, a `412`, or a failed atomic file overwrite) is a plain status.

#### `MOVE` Specifics

- **Lock confirmation**: Confirms locks on **both source and destination**, with infinite depth for collections. A `MOVE` changes the membership of both parent collections, so the source tree and any overwritten destination tree MUST be free of other principals' locks, and locks on either parent collection require their tokens (§5.4).
  - A lock token is required only for resources that are actually locked. A client holding the source's lock token MUST be able to `MOVE` it to an unlocked destination without also supplying a token for the destination.
- **Locks do not move** (RFC 4918 §7.5, §9.9): A successful `MOVE` destroys every lock rooted at or below the source. The moved resource is unlocked at its new URL unless the destination is covered by an existing lock (rooted at the destination itself or a depth-infinity lock on an ancestor), in which case it joins that lock. A `MOVE` that fails or returns `207` leaves source locks in place.
- **`Depth` header**: If present, MUST be `infinity` (`400 Bad Request` otherwise).
- **Same-root `MOVE`**: Executes an atomic `Rename` inside the storage root (preserving xattr dead properties and leaving quota unchanged).
- **Cross-mount `MOVE`** (e.g., `/dav/home/...` ↔ `/dav/shared/<name>/...`):
  - `CompositeFS.Rename` returns `ErrCrossMount` (after checking the vault-root guard so a vault `MOVE` never copies anything).
  - The handler falls back to **non-atomic** `copyFiles` (subject to the same `100,000`-entry cap and destination quota enforcement) followed by `RemoveAll(src)`, transferring quota usage from the source account to the destination account.
  - If the copy succeeds but deleting the source fails, the server returns **`207 Multi-Status`** containing a `<D:response>` for the failed source href and its mapped error status.

### 3.8 `PROPFIND` & `PROPPATCH`

#### XML Body Guard

Request bodies for `PROPFIND`, `PROPPATCH`, and `LOCK` are wrapped in `http.MaxBytesReader` with a fixed **`1 MiB`** limit (`maxXMLBodyBytes`). Oversized bodies return `413 Content Too Large`. Go's XML decoder ignores DTDs and never resolves external entities (no XXE). The vendored `internal/xml` parser also rejects invalid empty prefixed namespace declarations (`xmlns:p=""`) per XML Namespaces 1.0 §3 (`400 Bad Request`).

All XML response bodies (`207` multistatus, `LOCK` responses, and `<D:error>` bodies) use `Content-Type: application/xml; charset=utf-8` (RFC 7303). RFC 4918 §8.2 permits either `application/xml` or `text/xml`; `davd` uses one type everywhere.

#### `PROPFIND`

- **Request body**: An empty body is treated as `<D:allprop/>` (RFC 4918 §9.1). A missing target returns `404 Not Found`.
- **`Depth` enforcement**:
  - `Depth: 0` and `Depth: 1` are allowed.
  - `Depth: infinity` and omitted `Depth` (which RFC 4918 §9.1 defaults to `infinity`) are **rejected** with `403 Forbidden`, `Content-Type: application/xml; charset=utf-8`, and body:
    ```xml
    <?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>
    ```
  - Any other `Depth` value returns `400 Bad Request`.
- **Low-syscall batched traversal (`walkFS`)**:
  - For `Depth: 1` on directories implementing `fs.ReadDirFile`, entries are read in batches of **`256`** (`propfindDirBatchSize`) and each entry's `FileInfo` is reused directly (wrapped via `FileInfoWrapper`), avoiding per-entry `open`/`stat` syscalls and content sniffing.
- **Hrefs**: Each `<D:href>` is an absolute path (no scheme or host) beginning with `/dav`, NFC-normalized and percent-encoded per RFC 3986. Collection hrefs end with `/` (§2.2).
- **Streaming multistatus & gzip**:
  - Output streams incrementally through a pooled `32 KiB` `bufio.Writer` (`xmlBufioPool`) with status `207 Multi-Status`.
  - When the client requests only known `DAV:` live properties (`pf.Prop != nil && !needsDeadProps(pf.Prop)`), `multistatusWriter.writeLiveProps` writes `<D:response>` elements directly to the `bufio.Writer` with zero reflection or per-entry struct allocations.
  - Dead properties are read via `DeadPropsFileSystem` **only** when `allprop`, `propname`, or an explicit non-live property is requested.
  - If `Accept-Encoding` explicitly lists `gzip` with a non-zero `q` value (`q=0` and `q=0.0` opt out, and `*` alone does not enable compression), the multistatus XML stream is compressed on the fly using a pooled `gzip.BestSpeed` writer (`gzipWriterPool`) with `Content-Encoding: gzip` and `Vary: Accept-Encoding`.

#### `PROPPATCH`

`PROPPATCH` is atomic: either every instruction in the `<D:propertyupdate>` is applied, or none is (RFC 4918 §9.2).

1. Confirms locks on the target resource and verifies existence (`404 Not Found` if missing).
2. Reads up to `1 MiB` of `<D:propertyupdate>` XML (`413` if exceeded, `400` if malformed).
3. Rejects attempts to modify protected live properties. Each offending property gets a `403 Forbidden` propstat carrying `<D:cannot-modify-protected-property/>`, and every other property in the request gets `424 Failed Dependency`. Nothing is written.
4. Applies dead-property sets and removals atomically via `DeadPropsFileSystem.PatchDeadProps` (stored in the `user.davd.props` xattr).
5. If the result would exceed the `3 KiB` per-resource xattr cap, nothing is written. The response is a `207` in which the `set` properties get a `507 Insufficient Storage` propstat and every other property gets `424 Failed Dependency` (RFC 4918 §9.2.1). The cap is never reported as a bare top-level `507`.
6. Returns `207 Multi-Status` describing the resulting propstats.

---

## 4. Properties & ETags

### 4.1 Live Properties (`DAV:`)

| Property | Files | Collections | Source / Notes |
| --- | --- | --- | --- |
| `DAV:resourcetype` | `<D:resourcetype/>` | `<D:collection/>` | Protected live property |
| `DAV:displayname` | Basename | Basename (empty at `/`) | XML-escaped `FileInfo.Name()` |
| `DAV:getcontentlength` | Byte size | Omitted (`404` if requested) | `FileInfo.Size()` |
| `DAV:getlastmodified` | HTTP-date (GMT) | HTTP-date (GMT) | Exposed on collections for client sorting |
| `DAV:getcontenttype` | Extension MIME type | Omitted (`404` if requested) | Never sniffs file bytes; falls back to `application/octet-stream` |
| `DAV:getetag` | Strong quoted ETag | Omitted (`404` if requested) | Inode-based (§4.3) |
| `DAV:supportedlock` | Exclusive + shared write | Exclusive + shared write | Advertises both `<D:exclusive/>` and `<D:shared/>` `<D:write/>`. Empty on read-only resources, virtual collections, and `path_prefix` ancestors, where `LOCK` is rejected (`AccessReporter.Writable`, which needs no syscalls) |
| `DAV:lockdiscovery` | Active locks | Active locks | **Required for Class 2** (RFC 4918 §15.8, §18.2). Lists every unexpired lock whose scope covers the resource (locks rooted at the resource and depth-infinity locks rooted at an ancestor), each as `<D:activelock>` with `lockscope`, `locktype`, `depth`, `owner` (when supplied), `timeout` (remaining seconds), `locktoken`, and `lockroot` (a percent-encoded `/dav/...` href). `locktoken` is included only for the caller's own locks; other principals' locks are listed without it. Request-scoped temporary locks are never listed. Empty when unlocked. Included in `allprop` and `propname`. Served by the optional `webdav.LockLister`, implemented by `memLS` and `compositeLockSystem` |
| `DAV:quota-available-bytes`, `DAV:quota-used-bytes` | Account quota | Account quota | RFC 4331, so Finder and Windows Explorer can display capacity. Returned only when requested by name or via `<D:include>`, never by `allprop`. They are listed by `propname` only where they have a value. `quota-used-bytes` is the owning account's committed bytes. `quota-available-bytes` is the smaller of the remaining account quota and the free space above the 1% disk floor; it is `0` where the caller cannot write. Virtual collections, and deployments without a quota manager, report `404`. Served via the optional `webdav.QuotaReporter`, implemented by `CompositeFS` with `QuotaManager.Available` |
| `DAV:creationdate`, `DAV:getcontentlanguage` | Not exposed | Not exposed | Protected names; not populated in v1 (`404` if explicitly requested) |

### 4.2 Dead Properties

Dead properties are stored on the resource itself in the `user.davd.props` extended attribute (accessed via open file descriptors, capped at `3 KiB` serialized JSON per resource). They move atomically with same-root `MOVE`, are deleted automatically with `DELETE`, and are explicitly copied during `COPY` and cross-mount `MOVE`. Virtual collections (`/` and `/shared`) hold no dead properties.

- **Value fidelity**: Property values round-trip with their `xml:lang`, child elements, attributes, and namespace bindings preserved (RFC 4918 §4.3–§4.4). At `PROPPATCH` time, each value is re-encoded token by token with a namespace-aware encoder, which re-declares every namespace the value uses. Namespaces bound on ancestor elements (such as `<D:propertyupdate>`) therefore survive. Prefixes may be renamed (for example `Y:child` becomes `_:child xmlns:_="urn:y"`), which is namespace-equivalent. QNames inside text or attribute values are not rewritten. A value may contain elements with the property's own name.
- **Storage requirements**: `data_dir` MUST support `user.*` xattrs. Backups and migrations MUST preserve xattrs (for example `rsync -X`, `tar --xattrs`), or dead properties are silently lost.

### 4.3 Strong ETags & Preconditions

For regular files, `storage.FileInfo` generates a strong quoted ETag directly from the POSIX `stat` tuple:

```text
"<inode_hex>-<size_hex>-<mtime_ns_hex>"
```

Because every committed `PUT` stages into a new temp file in `.davd-tmp/` and atomically renames it into place, **every write allocates a distinct inode**, guaranteeing a distinct ETag even when two writes occur within the same filesystem timestamp tick with identical byte length.

- **`If-Match`**: Strong comparison (`W/` weak tags never match; `*` matches any existing resource).
- **`If-None-Match`**: Weak/opaque comparison (`*` matches any existing resource, causing `412` on `PUT` if the resource already exists).
- **Scope of validity**: The ETag is strong only while `davd` is the sole writer of a storage root. An out-of-band in-place edit that preserves inode, size, and mtime (for example a same-length overwrite followed by `touch -r`) would leave the ETag unchanged. Restoring or migrating storage changes inodes and therefore every ETag, so sync clients will re-download.

#### Conditional Requests on Other Methods

RFC 9110 §13 preconditions apply to every method, not only `GET`/`HEAD`/`PUT`. `checkPreconditions` evaluates them for `PUT`, `DELETE`, `PROPPATCH`, `COPY`, `MOVE`, and `LOCK` (create and refresh); `GET`/`HEAD` use `http.ServeContent`:

- `DELETE`, `PROPPATCH`, `LOCK`, and `MOVE` evaluate `If-Match`, `If-Unmodified-Since`, and `If-None-Match` against the request target. `COPY` and `MOVE` evaluate them against the **source**. Evaluation follows the RFC 9110 §13.2.2 order and fails with `412 Precondition Failed`.
- Preconditions are evaluated after authorization, path validation, and lock confirmation (`LOCK` has none), and before any state change.
- If the target of `DELETE`, `PROPPATCH`, `COPY`, or `MOVE` does not exist, preconditions are ignored and the method returns `404` (RFC 9110 §13.2.1). `PUT` and `LOCK` can create the resource, so `If-Match` on a missing target fails with `412`.
- Collections have no ETag, so `If-Match: <etag>` never matches a collection, `If-Match: *` matches any existing resource, and `If-Unmodified-Since` uses `DAV:getlastmodified`.

---

## 5. Locking & `If` Header Evaluation (RFC 4918 Class 2)

### 5.1 Per-Root Architecture & Isolation

`dav.LockManager` maintains **one in-memory `webdav.LockSystem` (`NewMemLS`) per physical storage root**, keyed by `RootKey` (`user:<user_id>` for homes, `share:<share_name>` for shares), with root-relative resource paths:

- **Shared spaces**: All authorized users of `/dav/shared/<name>` share the same `share:<name>` lock store, so User A's exclusive lock blocks User B's conflicting writes (`423 Locked`), while shared write locks coexist.
- **Private homes**: Each user's `user:<user_id>` lock store is completely isolated from all other users.
- **External lock tokens**: `LockManager` maps internal store tokens to cryptographically random RFC 9562 `urn:uuid:<uuid>` tokens and records `(rootKey, rawToken, principalID, expiry)`.
- **Principal ownership enforcement**: `Refresh`, `Unlock` (`403 Forbidden` if another principal owns the token), and positive `Confirm` conditions verify `rec.principalID == c.principalID`. A user cannot refresh, release, or satisfy a lock belonging to another principal even if they obtain the token string. Lock tokens MUST NOT be written to access or error logs.
- **Single-instance deployment**: Lock state lives in process memory, so all requests for a storage root MUST be served by a single `davd` process. Running multiple replicas behind a load balancer silently breaks Class 2 semantics.
- **No administrative lock break (v1 limitation)**: `davd` offers no way to list or forcibly release other principals' locks. `davd admin` runs as a separate process and cannot reach the server's in-memory lock state, and the `/_/*` portal has no admin role. A stuck lock is cleared when its owner sends `UNLOCK`, when it expires (at most `1 hour` after its last refresh, §5.2), or when `davd` restarts. Any writer in a shared space can hold a depth-infinity lock on the share root and keep refreshing it, blocking other writers for as long as the holder keeps refreshing. Operators whose only remedy is a restart should be aware of this. Clients can inspect who holds a lock through `DAV:lockdiscovery` (§4.1).

### 5.2 Resource Caps & Lifecycle

| Limit | Fixed Value | Enforcement |
| --- | --- | --- |
| Max active locks per principal (across all roots) | **`256`** (`MaxLocksPerPrincipal`) | Excess `LOCK` returns `503 Service Unavailable` with `Retry-After: 60` and no lock created (`webdav.ErrTooManyLocks`). `423 Locked` is reserved for genuine lock conflicts, which clients treat differently. Request-scoped temporary locks are exempt from the cap and not counted, so a principal at the cap can still write without `If` headers |
| Max lock TTL (`LOCK` create or refresh) | **`1 hour`** (`MaxLockTTL`) | `Timeout: Infinite` or values `> 3600s` are clamped to `Second-3600` |
| Persistence across restarts | Ephemeral (in-memory only) | Cleared on server restart; clients re-lock |

Expired locks are reaped lazily before every `Create`, `Refresh`, `Unlock`, `Confirm`, and `ActiveLocks` call. Locks are also destroyed eagerly when the resource they are rooted at is removed: by a successful `DELETE`, by the source side of a successful `MOVE`, and, for members of an overwritten destination collection, by a successful `COPY`/`MOVE` (RFC 4918 §9.6, §9.9). Without this, a recreated path would stay locked until the stale lock expired. A lock rooted at an overwritten destination itself is kept (§3.7). Destruction goes through the optional `webdav.LockRemover`, implemented by `memLS` and `compositeLockSystem`, which also drops the external token records and per-principal counts. A lock held by the current request's `Confirm` is destroyed when the request releases it. Request-scoped temporary locks are never destroyed this way.

### 5.3 `LOCK` & `UNLOCK` Semantics

- **Create `LOCK`** (non-empty `<D:lockinfo>` XML body, max `1 MiB`):
  - Supports `<D:locktype><D:write/></D:locktype>` with either `<D:exclusive/>` or `<D:shared/>` scope; other scopes/types return `501 Not Implemented`.
  - `Depth` MUST be `0`, `infinity`, or omitted (defaults to `infinity`; `400 Bad Request` otherwise).
  - Target MUST be within `path_prefix` and on a writable mount (`403 Forbidden` otherwise).
  - A conflicting lock (on the target, on an ancestor with depth `infinity`, or on a descendant when requesting depth `infinity`) returns `423 Locked` with a `<D:no-conflicting-lock>` error body listing the conflicting lock roots (RFC 4918 §9.10.6, §16). The per-principal lock cap is not a conflict; it returns `503` (§5.2).
  - If the target resource does not exist, `davd` creates an empty file via `StagedFileSystem` (`409 Conflict` if the parent directory does not exist), releases the lock on failure, and responds with **`201 Created`** and `Lock-Token: <urn:uuid:...>`. If the resource already exists, responds with **`200 OK`** and `Lock-Token: <urn:uuid:...>`. Both responses carry a `<D:prop><D:lockdiscovery>` body describing the new lock, including the granted (clamped) `timeout`.
- **Refresh `LOCK`** (empty request body):
  - Extracts the single lock token from the `If` header (`400 Bad Request` if missing/malformed).
  - Clamps the requested `Timeout` to `1 hour` and responds with `200 OK` and updated `<D:lockdiscovery>` XML (`412 Precondition Failed` if unknown, expired, or owned by another principal). Refresh failures are `412` because the token is carried in the `If` header, whose failure semantics are defined by RFC 4918 §10.4.1.
- **`UNLOCK`**:
  - Requires `Lock-Token: <token>` coded-URL format (`400 Bad Request` otherwise).
  - The Request-URI may be **any** resource within the lock's scope, not only the lock root (RFC 4918 §9.11).
  - Returns `204 No Content` on success, `403 Forbidden` if owned by another principal (the token is valid but the caller lacks permission to release it, RFC 4918 §9.11.1), and `409 Conflict` with a `<D:lock-token-matches-request-uri>` error body if the lock does not exist, has expired, or does not cover the Request-URI. A mismatched Request-URI never releases the lock.

### 5.4 `If` Header Evaluation & Lock-Token Submission

RFC 4918 separates two checks that MUST both pass before a state-changing method proceeds: **(A)** the `If` header, if present, must evaluate to true; and **(B)** every lock affecting the request must have its token submitted by its owner. Passing (A) never implies (B) (Invariant 7).

#### (A) `If` header evaluation (RFC 4918 §10.4)

- Parsed as a disjunction (OR) of state lists, where each list is a conjunction (AND) of `Condition{Not, Token, ETag}` items. Invalid syntax returns `400 Bad Request`.
- **Untagged lists** apply to the Request-URI. For two-resource methods, `davd` also accepts untagged token conditions that cover the `Destination`, or that cover the source and `Destination` together. This keeps clients working that put the destination token, or both tokens, in one untagged list. The leniency affects only (A); (B) still confirms every target independently.
- **Tagged lists** apply to the tagged resource. The tag URL is canonicalized exactly like a `Destination` (§3.7: host check against `r.Host` **or** `Handler.PublicHost`, path NFC-normalized, validated per §2.2, and required to fall under `/dav`). This lets tagged `If` headers survive reverse proxies that rewrite `Host`, and lets macOS clients tag NFD paths. A tag that fails canonicalization (wrong host, `..`/NUL/staging segment, or a path outside `/dav`) makes only its list evaluate to false; it never fails the whole request. `dav.Handler` supplies the path rules through the forked handler's `CanonicalizePath` hook.
- **Token conditions**: A token matches when it identifies an unexpired lock, owned by the caller, whose scope covers the list's resource. `Not` inverts the result.
- **ETag conditions**: Evaluated with strong comparison (honoring `Condition.Not`) against the list's resource.
- If **every** state list fails, the request fails with **`412 Precondition Failed`** per RFC 4918 §10.4.1.
- A tagged list that matches only shows the `If` header is true. It MUST NOT be treated as confirming locks on the Request-URI or `Destination`. Treating it that way, as upstream `x/net/webdav` does, lets a client holding any lock modify resources locked by someone else. `davd` therefore runs (B) separately whenever a tagged list matches: the Request-URI and `Destination` must each be unlocked, or covered by a caller-owned token submitted anywhere in the `If` header, or the request fails with `423 Locked`.

#### (B) Lock-token submission (RFC 4918 §6, §7.4, §9.10.6)

The request's **affected set** is:

| Method | Affected resources |
| --- | --- |
| `PUT`, `PROPPATCH`, `LOCK` (existing target) | Request-URI |
| `PUT`, `MKCOL`, `LOCK` creating a resource | Request-URI and its parent collection (membership change) |
| `DELETE`, `MOVE` (source) | Source **and every member** (depth `infinity`), and the source's parent collection |
| `COPY`, `MOVE` (destination) | Destination and, if it exists and is overwritten, **every member**, and the destination's parent collection |

For every unexpired lock that covers any resource in the affected set, the caller MUST have submitted that lock's token somewhere in the `If` header, and MUST own it. A lock covers a resource when it is rooted at the resource, or rooted at an ancestor with depth `infinity`. A lock on a collection, of any depth, also covers that collection's **membership**: adding or removing an internal member of a locked collection requires its token (RFC 4918 §7.4). Otherwise the request fails with `423 Locked` and a `<D:lock-token-submitted>` error body listing the root of each unsatisfied lock, as `/dav/...` hrefs. If the blocking lock cannot be identified (a conflict with another request's temporary lock), the body names the request's targets instead.

- A token is required only for resources that are actually locked. Submitting the source's token is sufficient to `MOVE` a locked file to an unlocked destination. After a list matches in (A), `confirmIfList` confirms each target separately: a target covered by a submitted, caller-owned token is confirmed with that token, and an uncovered target gets a temporary lock, which fails with `423` if anyone else holds a lock on it.
- **Implementation via temporary locks**: `confirmLocks` enforces (B) by acquiring temporary locks on the affected resources for the duration of the request, exempting locks whose tokens the caller submitted. The temporary locks MUST be taken on the real Request-URI and `Destination`, never on `If`-tag resources. For `DELETE`, the `MOVE` source, and `COPY`/`MOVE` destinations they have depth `infinity` when the request submits no lock tokens. Otherwise they are zero-depth, because a depth-infinity temporary lock would conflict with the caller's own submitted member locks; the member check below then honors those tokens. Temporary locks are marked `LockDetails.Temporary`.
- **Members and membership**: Temporary locks and `Confirm` cannot see locks on members or depth-0 locks on a parent, and the token paths take no temporary locks at all. After the targets are confirmed, `confirmLocks` therefore calls the optional `webdav.LockScopeChecker` on every path, implemented by `memLS` and `compositeLockSystem`. It fails the request with `423` if a non-temporary lock is rooted below a target whose members are affected, or rooted at the parent of a target whose parent's membership changes, unless the caller submitted that lock's token and owns it. Membership changes come from `DELETE`, `MKCOL`, a `PUT` or `LOCK` that creates a resource, the `MOVE` source and destination, and the `COPY` destination; overwriting an existing member's content with `PUT` is not one. Temporary locks are ignored so concurrent requests in one collection do not block each other.
- **Cross-root operations**: Positive token conditions are routed by `rootKey` to each root's `LockSystem`. When a two-resource operation (`MOVE` across mounts) spans two roots, `compositeLockSystem.Confirm` locks the two root stores in **deterministic ascending `rootKey` order** and releases the first if the second fails, preventing deadlocks.

---

## 6. Error Mapping & HTTP Status Summary

| Status | Meaning on `/dav/*` |
| --- | --- |
| `200 OK` | `GET`/`HEAD` full body, `OPTIONS`, `LOCK` on existing resource or refresh |
| `201 Created` | `PUT`/`COPY`/`MOVE` creating a new resource, `MKCOL`, `LOCK` creating an empty resource |
| `204 No Content` | `PUT`/`COPY`/`MOVE` overwriting an existing resource, `DELETE`, `UNLOCK` |
| `206 Partial Content` | `GET` with valid `Range` header |
| `207 Multi-Status` | `PROPFIND`, `PROPPATCH` (including per-property `403`/`424`/`507`), partial failure of `DELETE`/`COPY`/`MOVE` |
| `304 Not Modified` | `GET`/`HEAD` conditional cache hit (`If-None-Match` / `If-Modified-Since`) |
| `400 Bad Request` | Missing/malformed `Destination` or one with userinfo/query/fragment, invalid `Depth`/`Overwrite`/`Timeout`/`If`/`Lock-Token`, malformed XML, short `PUT` body, `PUT` with `Content-Range` |
| `401 Unauthorized` | Missing or invalid/expired/revoked/stale `/dav` credential (emits `Basic` then `Bearer` challenges; see [AUTH.md](./AUTH.md)) |
| `403 Forbidden` | Missing trusted HTTPS, `..`/NUL/`.davd-tmp` path, symlink access, `PROPFIND Depth: infinity` (`<D:propfind-finite-depth/>`), read-only/out-of-scope access, vault-root delete/move/overwrite, self or parent-into-child `COPY`/`MOVE`, `UNLOCK` of another principal's lock |
| `404 Not Found` | Resource or `/dav/shared` (when user has no shares) does not exist |
| `405 Method Not Allowed` | `POST`, `GET`/`HEAD`/`PUT` on a collection, `MKCOL` on an existing resource or virtual/mount root. Always carries `Allow` (§3.2) |
| `409 Conflict` | Missing parent collection on `PUT`/`MKCOL`/`COPY`/`MOVE`/`LOCK`; unknown/expired/non-covering lock on `UNLOCK` (`<D:lock-token-matches-request-uri>`) |
| `412 Precondition Failed` | Failed `If-Match`/`If-Unmodified-Since`/`If-None-Match`, `Overwrite: F` on existing destination, all `If` state lists failed, unknown or foreign lock on `LOCK` refresh |
| `413 Content Too Large` | XML body `> 1 MiB` (`PROPFIND`/`PROPPATCH`/`LOCK`) or `MaxBytesError` on `PUT` |
| `415 Unsupported Media Type` | `MKCOL` with any request body (`Content-Length > 0` or non-empty chunked body) |
| `423 Locked` | A lock affecting the request (§5.4 (B)) whose token was not submitted (`<D:lock-token-submitted>`), or a `LOCK` conflicting with an existing lock (`<D:no-conflicting-lock>`) |
| `429 Too Many Requests` | Per-IP, per-`key_id`, or per-principal rate limit exceeded, with `Retry-After: 60` (see [AUTH.md](./AUTH.md) §6) |
| `501 Not Implemented` | Unrecognized HTTP method; unsupported `<D:locktype>` or `<D:lockscope>` in `LOCK` |
| `502 Bad Gateway` | `Destination` scheme or host does not match `public_url` |
| `503 Service Unavailable` | `LOCK` by a principal that already holds `256` active locks (with `Retry-After: 60`) |
| `507 Insufficient Storage` | Account quota exceeded, `< 1%` filesystem free-space floor hit, `COPY` `> 100,000` entries or `> 1,000` levels deep. In `PROPPATCH`, the dead-property `> 3 KiB` cap is reported as a per-property `507` inside a `207` |

All `4xx`/`5xx` responses that carry a WebDAV precondition or postcondition code (RFC 4918 §16) use an `application/xml` `<D:error>` body. All other error responses use a short `text/plain` body.

---

## 7. Client Interoperability & Reverse-Proxy Contract

### 7.1 Native Client Behaviors

| Client | Observed Behavior | `davd` Handling |
| --- | --- | --- |
| **macOS Finder** | Uploads with `Transfer-Encoding: chunked` + `X-Expected-Entity-Length`; performs zero-byte `PUT` → `LOCK` → `PUT` → `UNLOCK`; sends NFD filenames; creates `._*` AppleDouble sidecars; only checks first `WWW-Authenticate` header | Reserves quota from `X-Expected-Entity-Length`; full Class 2 locking; NFC normalization; stores `._*` intact; emits `Basic` challenge before `Bearer` |
| **Windows Explorer / WebClient** | Issues `PROPPATCH` for `Win32CreationTime`, `Win32LastModifiedTime`, `Win32FileAttributes`; relies on `MS-Author-Via: DAV` and Class 2 locks; the Mini-Redirector may probe the server root (`OPTIONS /`) before the mapped `/dav/...` URL; default `FileSizeLimitInBytes` caps downloads at 50 MB | Persists `Win32*` dead properties in `user.davd.props` xattrs; emits `MS-Author-Via: DAV` and `DAV: 1, 2`. `OPTIONS /` returns `200` with `DAV: 1, 2`, `MS-Author-Via: DAV`, and `Allow` without authentication (still behind the trusted-proxy HTTPS check and per-IP rate limit). Users needing files larger than 50 MB must raise the client-side registry limit |
| **`rclone` / Cyberduck / GNOME Files / KDE** | Mounts `/dav/` or `/dav/home/<vault>/`; sends `PROPFIND Depth: 1` with `Accept-Encoding: gzip`; sends `Expect: 100-continue` on large `PUT`s | Filtered ancestor traversal for scoped tokens; streaming gzipped `PROPFIND`; pre-body lock/precondition/quota checks for early `100-continue` rejection |

### 7.2 Reverse-Proxy Requirements for WebDAV

Because `davd` speaks HTTP/1.1 behind a TLS-terminating reverse proxy (see reference configs in [deploy/Caddyfile](../deploy/Caddyfile) and [deploy/nginx.conf](../deploy/nginx.conf)):

- **Disable buffering & body caps**: Disable request and response buffering (`flush_interval -1` in Caddy; `proxy_request_buffering off`, `proxy_buffering off`, `client_max_body_size 0` in Nginx) so multi-GB transfers stream in constant memory.
- **Forward the request URI verbatim**: The proxy MUST NOT decode, re-encode, or normalize the path, so percent-encoded and Unicode names reach `davd` unchanged. In Nginx this means `proxy_pass http://upstream;` **without** a URI part; `proxy_pass http://upstream/;` or any rewrite re-encodes the decoded path. Caddy's `reverse_proxy` forwards the original URI by default.
- **Allow WebDAV methods**: Forward `PROPFIND`, `PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, and `UNLOCK`. WAFs and method allow-lists commonly drop them.
- **Pass WebDAV headers untouched**: Forward `Authorization`, `Destination`, `Depth`, `Overwrite`, `If`, `Lock-Token`, `Timeout`, `If-Match`, `If-None-Match`, `If-Unmodified-Since`, and `X-Expected-Entity-Length`.
- **`Host` preservation**: Preserve `Host` (`proxy_set_header Host $host`). Even if an intermediary rewrites `Host`, `davd`'s `Destination` path-only rewrite and `Handler.PublicHost` check prevent spurious `502`/`412` errors.
- **`Expect: 100-continue`**: Some proxies answer `100 Continue` locally before forwarding the request; operators relying on early upload rejection should verify end-to-end behavior through their proxy configuration.

---

## 8. Vendored `golang.org/x/net/webdav` Fork Policy

### 8.1 Rationale & Maintenance

`golang.org/x/net/webdav` is vendored into `internal/dav/webdav/` rather than wrapped externally because atomic staged `PUT`, `If`-header parsing (`parseIfHeader`), precise `507`/`413`/`403` error mapping, batched low-syscall `PROPFIND`, `WrapFileInfo`, `PublicHost` matching, and cross-mount `MOVE` all require changes to unexported internals.

- **Pinned upstream commit**: Recorded in `internal/dav/webdav/doc.go` (currently `fd4c9ad541370b6cd20aa7915cb34d3802ecc41c` from `https://go.googlesource.com/net`, subdirectory `webdav`), along with the complete 29-item divergence list.
- **Upstream security monitoring**: Because `govulncheck` does not scan vendored forks, `.github/workflows/upstream-webdav-diff.yml` runs weekly (Mondays at `09:00 UTC`, plus `workflow_dispatch`) to diff `webdav/` between the pinned commit and upstream `HEAD` and automatically open or update a GitHub issue whenever upstream changes.
- **Update rule**: Whenever upstream fixes are ported into `internal/dav/webdav/`, update the pinned commit comment and divergence list in `internal/dav/webdav/doc.go` in the same pull request. Closing a §10 gap inside the fork adds a divergence and MUST update the list in `doc.go`, §8.2, and §10 in the same pull request.
- **Upstream defects**: The lock defects fixed in divergences 8, 9, 10, 11, 14, and 16 were inherited from upstream `x/net/webdav`. Fixes SHOULD also be reported upstream.

### 8.2 Tracked Divergences from Upstream

1. Rewritten `PUT` (`StagedFileSystem`, `QuotaReserver`, `If-Match`/`If-None-Match`, pooled `64 KiB` copy buffers, `201`/`204`, precise status mapping).
2. Batched low-syscall `PROPFIND` walk (`ReadDir(256)`, `FileInfoWrapper`, on-demand `DeadPropsFileSystem`, zero-reflection `writeLiveProps`, pooled `32 KiB` `bufio.Writer` + `gzip.BestSpeed`).
3. `Depth: infinity` / omitted `Depth` rejection (`403 <D:propfind-finite-depth/>`), parent-into-child `COPY`/`MOVE` rejection, `100,000`-entry `COPY` cap, dead-property copying, and partial destination cleanup via `CreatedTreeRemover`.
4. Omitted `Overwrite` treated as `"T"` on `MOVE`, strict `Overwrite` validation, `404`/`409` status mapping, and cross-mount `MOVE` via copy + delete (`ErrCrossMount`, `207` on partial delete failure).
5. `1 MiB` `http.MaxBytesReader` cap on `PROPFIND`, `PROPPATCH`, and `LOCK` XML bodies (`413`).
6. `POST` rejected (`405`) and omitted from `Allow`; `GET`/`HEAD` browser hardening (`CSP: sandbox`, `nosniff`, `Content-Disposition: attachment` for active MIME types); bare `*os.File` preserved for `sendfile`; `Handler.PublicHost` accepted in tagged `If` headers.
7. `LOCK` creation via `StagedFileSystem` (`409` on missing parent), shared write locks (RFC 4918 §6.1), full `Condition.Not` + `Condition.ETag` evaluation in `If` headers (RFC 4918 §10.4.3), and rejection of invalid empty prefixed `xmlns` declarations in `internal/xml`.
8. Tagged `If`-list lock confirmation: a matching tagged list only proves the `If` header true; the Request-URI and `Destination` are then confirmed separately against all submitted tokens (`423` otherwise) (§5.4).
9. Member and membership lock protection: depth-`infinity` temporary locks for `DELETE`, the `MOVE` source, and `COPY`/`MOVE` destinations; `LockScopeChecker` checks for locks on members and on parent collections; `LockDetails.Temporary`; and `403` for parent/child `COPY`/`MOVE` before lock confirmation (§3.7, §5.4).
10. Lock destruction on removal: `LockRemover` destroys locks rooted in a deleted tree, in a `MOVE` source, and below an overwritten destination (held locks on release). A lock rooted at the overwritten destination survives (RFC 4918 §7.5). Depth-infinity temporary locks are used only when no tokens are submitted (§5.2, §5.4).
11. `DAV:lockdiscovery` in `PROPFIND` via `LockLister` (own tokens only), and a shared `<D:activelock>` renderer that emits `lockroot` as a prefixed, percent-encoded href in both `PROPFIND` and `LOCK` responses (§4.1).
12. `PUT` with `Content-Range` rejected with `400` before any lock, quota, or staging work (§3.5).
13. `MKCOL` rejects any request body with `415`, including chunked bodies of unknown length, by probing for a single byte (§3.6).
14. Untagged `If` lists use the same two-step confirmation as tagged lists: the list is evaluated against the request's resources, then each target is confirmed separately, so locks are required only on targets that are actually locked (§5.4).
15. Atomic file-onto-file overwrite: `COPY`/`MOVE` with `Overwrite: T` skip the up-front destination delete when neither side is a collection, relying on `rename(2)` or a staged commit to replace the destination atomically (§3.7).
16. RFC 4918 §16 lock error bodies: `423` carries `<D:lock-token-submitted>` (lock confirmation) or `<D:no-conflicting-lock>` (`LOCK`) listing blocking lock roots, and `UNLOCK` checks the Request-URI against the lock's scope and returns `409` with `<D:lock-token-matches-request-uri/>` (§5.3, §5.4).
17. RFC 9110 conditional requests on every mutating method: `If-Match`, `If-Unmodified-Since`, and `If-None-Match` are evaluated in §13.2.2 order for `PUT`, `DELETE`, `PROPPATCH`, `COPY`, `MOVE`, and `LOCK` (§4.3).
18. Every `405` response carries the target's `Allow` header, computed by the same `allowedMethods` helper as `OPTIONS`; `POST` is rejected inside the engine rather than by `dav.Handler` so the header can be computed (§3.2).
19. Methods the engine does not implement return `501 Not Implemented` instead of `405` (RFC 9110 §9.1; §3.2).
20. Permission-aware `Allow` and `DAV:supportedlock` via the optional `AccessReporter`: read-only, virtual, and out-of-scope targets omit mutating methods and lock entries, and mount, vault, and `path_prefix` roots omit `DELETE`/`MOVE` (§3.3, §4.1).
21. `207 Multi-Status` for partial `DELETE` and `COPY` failures: `DELETE` retries a failed collection removal member by member (never after a policy refusal), and `COPY` reports the failed member when the destination was modified and cannot be rolled back (§3.6, §3.7).
22. `PROPPATCH` exceeding the dead-property cap answers `207` with `507` for the set properties and `424` for the rest, instead of a top-level `507` (§3.8).
23. `ErrTooManyLocks`: `LockSystem.Create` may refuse a lock for capacity reasons, which `LOCK` answers with `503` + `Retry-After` instead of `423` (§5.2).
24. The `1,000`-level `COPY` recursion cap (`maxCopyDepth`) returns `507` instead of `500` (§3.7).
25. `207` multistatus responses use `Content-Type: application/xml; charset=utf-8`, matching every other XML response (§3.8).
26. `Handler.CanonicalizePath` hook: tagged `If` resource URLs are canonicalized like request and `Destination` paths, and a tag that fails canonicalization or lies outside the prefix makes its list false instead of failing the request (§5.4).
27. RFC 4331 `DAV:quota-available-bytes` and `DAV:quota-used-bytes` live properties via the optional `QuotaReporter`, excluded from `allprop`; live-property finders can report a property as unavailable (`404`) (§4.1).
28. `GET`/`HEAD` responses carry `Cross-Origin-Resource-Policy: same-origin` alongside the CSP sandbox and `nosniff` hardening (§3.4).
29. Dead-property value decoding tracks element depth, so a value containing an element with the property's own name is stored intact instead of being rejected with `400` (§4.2).

---

## 9. Conformance, Performance & Fuzz Verification

Changes to `internal/dav/` or `internal/dav/webdav/` MUST satisfy all four verification layers:

1. **Unit & race suite (`go test -race -count=1 ./internal/dav/... ./internal/authz/...`)**:
   - Method semantics, preconditions (`If-Match`/`If-None-Match`), staged `PUT` abort safety, quota reservation & `507` early rejection, `Destination` validation & host rewriting, `Overwrite` defaults, cross-mount `MOVE` + `207` partial failure, `COPY` entry cap + `RemoveCreatedTree` cleanup, per-root lock isolation/caps/principal ownership, `path_prefix` filtered ancestor traversal, and vault-root `403` guards.
   - **Lock-integrity regressions** (covered by `TestTaggedIfListDoesNotBypassLocksOnRequestTargets`, `TestLocksProtectCollectionMembersAndMembership`, `TestRemovedResourcesReleaseTheirLocks`, and `TestUntaggedIfListsConfirmOnlyLockedTargets`). Each scenario uses two principals sharing one space:
     - A tagged `If` list carrying the caller's own token for resource X MUST NOT permit `PUT`/`DELETE` of resource Y locked by another principal (`423`).
     - `DELETE` or `MOVE` of a collection whose member is locked by another principal MUST fail (`423`).
     - `PUT` of a new member into a collection depth-0-locked by another principal MUST fail (`423`).
     - After `DELETE` or `MOVE` of a locked resource, another principal can `PUT` the old path without `423`.
     - `MOVE` of a locked file to an unlocked destination with only the source token MUST succeed.
   - **Litmus caveat**: `litmus` exercises none of the scenarios above, so passing the `locks` suite is not evidence that they are handled.
2. **RFC 4918 `litmus` suite (`tests/litmus/run.sh`)**:
   - Runs `basic`, `copymove`, `props`, `locks`, and `http` suites in CI against a live `davd` instance behind the Caddy TLS proxy targeting `/dav/home/litmus-vault/` (inside a vault so `litmus` can freely create and delete its test collection).
3. **Performance & syscall invariants** (`internal/dav/perf_test.go`, `internal/dav/syscall_linux_test.go`):
   - **10,000-entry `PROPFIND Depth: 1`**: `< 100 ms` p99, `< 2 MiB` heap allocation per request, and `strace` assertion (mandatory in Linux CI via `DAVD_REQUIRE_STRACE=1`) proving entries are not re-opened per file.
   - **Zero-copy `GET`**: `strace` assertion verifying `GET` through the full HTTP middleware chain uses `sendfile`.
   - **Memory flatness**: Concurrent multi-megabyte `PUT` and `GET` transfers maintain flat RSS (`< 64 MiB` target under 50 concurrent 1 GiB transfers).
4. **Fuzz targets**:
   - `FuzzDestinationValidation` (`internal/dav/fuzz_test.go`)
   - `FuzzReadPropfind`, `FuzzReadProppatch`, `FuzzReadLockInfo`, `FuzzParseIfHeader` (`internal/dav/webdav/fuzz_test.go`)

---

## 10. Known Conformance Gaps

This section lists every place where the implementation does not yet meet this specification. Each entry is referenced inline as **(gap G*n*)**. Remove an entry, along with its inline references, in the pull request that closes it. Entries are ordered by severity.

There are currently no known conformance gaps. When a new gap is identified, add a row to this table using the next unused ID (G27 onward); do not reuse retired IDs.

| ID | Severity | Requirement | Current behavior |
| --- | --- | --- | --- |
