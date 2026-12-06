# `davd` Storage Engine, Quotas & Data Lifecycle Specification

This document specifies `davd`'s local POSIX storage engine (`internal/storage`), `os.Root` filesystem confinement, atomic staged uploads, extended-attribute dead properties, zero-copy read contracts, per-account quotas and free-space floors, reconciliation, and deleted-user retention.

> **Status convention.** This specification describes the target design. Requirements the implementation does not yet satisfy are tagged **[Planned]** inline and summarized as `Planned` or `Partial` in §1; everything untagged is implemented. The key words MUST, MUST NOT, SHOULD, and MAY follow RFC 2119. Function, type, and constant names are implementation notes: they may change without changing the contract.

---

## 1. Overview & Storage Invariants

`davd` stores all persistent state under a single local POSIX directory (`data_dir`, default `/data`). File storage is accessed behind a narrow `UserFS` interface implemented in v1 by `LocalFS`, which confines every filesystem operation to a per-request `*os.Root` descriptor.

| Capability | Mechanism | Status |
| --- | --- | --- |
| **Descriptor-relative confinement** | Per-request `os.Root` + component-wise `openat(O_NOFOLLOW)` and `*at` syscalls for **every** operation (§3.3) | Partial — reads and dead properties walk component-wise; `Stat`, `Mkdir`, `RemoveAll`, `Rename`, and the `StageWrite` parent check still resolve through `os.Root`, which follows in-root symlinks at intermediate components |
| **Symlink & special-file invisibility** | Symlinks, FIFOs, sockets, and devices hidden from listings and refused, without blocking, at any path component (§3.3, §3.4) | Partial — symlinks are hidden and refused at the final component; special files are listed, and opening a FIFO blocks |
| **Atomic, durable writes** | Per-root `.davd-tmp/<uuid>.tmp` staging + `fsync(file)` → rename → `fsync(parent)` | Implemented |
| **Dead-property preservation on overwrite** | Commit copies `user.davd.props` from the replaced file onto the staged inode before rename (§4.1, §5) | Planned — a `PUT` overwrite currently drops the target's dead properties |
| **FD-relative dead properties** | `user.davd.props` xattr via `Fgetxattr`/`Fsetxattr`/`Fremovexattr`, `3 KiB` cap, `fsync` before acknowledgement | Partial — `fsync` after `PROPPATCH` is planned |
| **Zero-copy downloads** | Regular-file `OpenRead` returns bare `*os.File` (keeps `net/http` `sendfile` active) | Implemented |
| **Per-account quotas** | `QuotaManager` + `QuotaFS` atomic reservations and `commitMu` overwrite settlement (§7.2) | Implemented (stepped growth, out-of-lock `fsync`, and per-file delete accounting are planned) |
| **Free-space & inode floors** | 1% byte floor net of all in-flight reservations + 1% inode floor (§7.3) | Partial — byte floor ignores other accounts' in-flight reservations; inode floor not implemented |
| **Quota & NFC reconciliation** | Startup + daily consistent per-account snapshots + offline `davd admin reconcile` (§7.5) | Partial — snapshots can race concurrent writes; `davd admin reconcile` does not take `davd.lock` |
| **30-day deleted-user retention** | Soft delete + crash-safe, race-free purge (§8) | Partial — purge is not guarded against concurrent re-enable; purged accounts stay in memory |
| **Lazy per-request roots** | Only roots addressed by the request are opened (§1 invariant 2) | Planned — every authorized root is opened on each request |
| **Format & single-instance guards** | `<data_dir>/davd.format` (`version: 1`) + `<data_dir>/davd.lock` (`flock(2)`) | Implemented |

### Core Invariants

1. **One exclusive local POSIX filesystem**: `data_dir`, `users/`, `shares/`, every root beneath them, and `davd.db` MUST reside on a single local POSIX filesystem (identical `st_dev`; no bind mounts or nested mount points under `data_dir`) that supports `user.*` extended attributes, is case-sensitive, and performs no filename Unicode normalization (for example ext4, XFS, Btrfs, or ZFS with `casesensitivity=sensitive` and `normalization=none`). `data_dir` MUST be exclusive to `davd` (no concurrent external writers, no NFS). `davd` probes xattr support and **[Planned]** verifies the single-device requirement at startup, failing closed on either.
2. **Per-request `os.Root`, zero handle cache**: Each authenticated request opens only the root(s) it addresses—the target, plus the destination for `COPY`/`MOVE`—lazily on first use, and closes them before returning. Listing the virtual `/dav/shared/` collection uses configured share names and MUST NOT open share roots. This eliminates handle-cache ref-counting and eviction races at the cost of one `openat` per touched root. **[Planned: lazy opening; today every authorized root is opened per request.]**
3. **Only regular files and directories cross the API boundary**: `davd` never creates symlinks, FIFOs, sockets, or device nodes. Any created out-of-band—at any path component—are omitted from directory listings and rejected on open, stat, write, delete, rename, and property access, and rejecting them MUST NOT block the request. **[Partial: see §3.3.]**
4. **No acknowledged write can silently corrupt or lose data**: Committed `PUT`s and `COPY`s always `fsync` the staged file, atomically rename into place, and `fsync` the parent directory; dead-property changes are `fsync`ed before `PROPPATCH` returns **[Planned]**; uncommitted uploads are always discarded.
5. **Overwrites replace content, not metadata**: A `PUT` over an existing file replaces its content atomically while preserving its dead properties (RFC 4918 §9.7.1). A `COPY` over an existing file atomically replaces both content and dead properties with the source's. **[Planned.]**
6. **Read path preserves `sendfile`**: Regular-file reads MUST return a bare `*os.File` through `LocalFS`, `QuotaFS`, and `CompositeFS` so `net/http` uses kernel `sendfile`.
7. **Single-writer lock before storage initialization**: `davd.lock` MUST be acquired before `LocalStore.Init()` runs `CleanupOrphans`, ensuring a second server instance can never delete in-flight `.davd-tmp/` uploads belonging to a live process (see [UPGRADES.md](./UPGRADES.md) §5.1). Offline tools that rewrite usage accounting (`davd admin reconcile`) MUST hold the same lock **[Planned]**.
8. **Accounting tracks visible disk state**: After every storage operation completes—including failure paths—an account's in-memory `used` equals the bytes that operation left visible on disk. Only out-of-band changes may introduce drift, and reconciliation heals it.

---

## 2. On-Disk Layout & Filesystem Requirements (`storage_format = 1`)

### 2.1 Directory Tree

```text
<data_dir>/                           mode 0700 (exclusive local POSIX volume)
├── davd.db                           mode 0600 — SQLite WAL database
├── davd.db-wal / davd.db-shm         Transient SQLite WAL sidecars (while open)
├── davd.key                          mode 0600 — 32-byte random master key (HKDF root)
├── davd.format                       mode 0600 — {"version":1}\n storage format marker
├── davd.lock                         mode 0600 — advisory flock(2) with holder JSON metadata
├── users/                            mode 0700
│   ├── <canonical_user_id>/          mode 0700 — hex(SHA-256(issuer + "\x00" + sub))
│   │   ├── .davd-tmp/                mode 0700 — per-root atomic PUT staging (hidden/forbidden)
│   │   └── <vault>/...               mode 0700 dirs, 0600 files
│   └── .davd-purge-<user_id>/        Transient — home being purged; never openable as a root (§8)
└── shares/                           mode 0700
    └── <share_name>/                 mode 0700 — configured share root
        ├── .davd-tmp/                mode 0700 — per-root atomic PUT staging (hidden/forbidden)
        └── ...                       mode 0700 dirs, 0600 files
```

- Every user home and every share has its own `.davd-tmp/` directory so atomic renames never cross root boundaries or fail with `EXDEV`.
- `<data_dir>/davd.format` is strictly decoded (`DisallowUnknownFields`, single JSON object, `version >= 1`). `davd` fails closed if `version > CurrentFormatVersion` (`1`). See [UPGRADES.md](./UPGRADES.md) §6.1 for migration rules.
- `<data_dir>/davd.lock` holds a non-blocking exclusive `flock(2)` (`LOCK_EX|LOCK_NB`) and writes diagnostic JSON (`pid`, `command`, `version`, `started_at`) so contention errors identify the holding process.
- Names beginning with `.` directly under `users/` and `shares/` can never be opened as roots because root identifiers must start with an ASCII letter or digit (§3.2); `davd` uses this namespace for internal bookkeeping.

### 2.2 Startup Storage Initialization (`LocalStore.Init`)

After acquiring `davd.lock` and verifying `davd.format`, `LocalStore.Init()` executes in order:

1. Create `users/` and `shares/` with mode `0700` if absent.
2. **[Planned]** Verify `data_dir`, `users/`, `shares/`, and every existing first-level root beneath them report the same `st_dev` (one `fstatat` per entry). Any mount point aborts startup with `ErrMultipleFilesystems`, because the free-space floor, the xattr probe, and atomic rename all assume a single filesystem.
3. Run `ProbeXattrSupport(data_dir)`: creates a temporary probe file `.davd-xattr-probe-*`, writes `user.davd.probe = "ok"` via `Fsetxattr`, reads it back via `Fgetxattr`, verifies byte equality, removes the attribute via `Fremovexattr`, and unlinks the file. Failure aborts startup (`ErrXattrUnsupported`). **[Planned]** Stale `.davd-xattr-probe-*` files left by a crash mid-probe are removed first.
4. Run `CleanupOrphans(data_dir)`: scans `users/*/.davd-tmp` and `shares/*/.davd-tmp` via `os.Root` (refusing symlinked `.davd-tmp` with `ErrSymlink`) and removes all leftover staged files from prior unclean exits.
5. **[Planned]** Resume interrupted purges by resolving every `users/.davd-purge-*` directory (§8, step 3).

### 2.3 Security Boundary & Explicit Non-Goals

- **Defended against**: Path traversal (`../`), percent-encoded traversal, NUL injection, symlink escapes, and symlink-swap TOCTOU races (enforced at the syscall level by `os.Root` and component-wise `openat(O_NOFOLLOW)`).
- **Not defended against**: Out-of-band hard links or kernel bind mounts placed inside `data_dir` by another host process (POSIX `os.Root` cannot distinguish a hard link to an external inode). Operators MUST keep `data_dir` dedicated exclusively to `davd`.
- **Filename semantics**: `davd` treats names as case-sensitive NFC strings. Case-insensitive or normalizing filesystems break name uniqueness (two WebDAV names can map to one inode) and are unsupported (§1 invariant 1).

---

## 3. `UserFS` Abstraction & Path Confinement

### 3.1 `UserFS` Interface

All higher layers (`authz`, `dav`, `QuotaFS`) interact with storage exclusively through `storage.UserFS` (one instance per opened root per request). Unless stated otherwise, every method resolves the parent directory with `openNoFollow` (§3.3) and performs its final step with a descriptor-relative `*at` syscall, so a symlink at any path component yields `ErrSymlink` **[Planned for `Stat`, `StageWrite`, `Mkdir`, `RemoveAll`, `Rename`]**.

| Method | Contract |
| --- | --- |
| `OpenRead(ctx, name)` | Opens an existing regular file (returned as bare `*os.File`) or directory (wrapped in `filteredDir`); refuses symlinks at any component and refuses FIFOs, sockets, and devices with `os.ErrPermission` without blocking |
| `Stat(ctx, name)` | Returns `*FileInfo` via `fstatat(AT_SYMLINK_NOFOLLOW)`; refuses symlinks (`ErrSymlink`) and special files (`os.ErrPermission`) |
| `WrapFileInfo(fi)` | Wraps a raw `os.FileInfo` (from bare `*os.File.Stat()`) with strong `ETag` and extension-based `ContentType` |
| `StageWrite(ctx, name)` | Opens a `StagedUpload` (§3.1.1) in `<root>/.davd-tmp/` targeting `name` |
| `Mkdir(ctx, name)` | `mkdirat` (`0700`) and `fsync`s parent |
| `RemoveAll(ctx, name)` | Removes target tree bottom-up via `unlinkat` (refusing `.` and symlinks) and `fsync`s parent |
| `Rename(ctx, old, new)` | Atomic `renameat` within the same root (refusing `.` and symlinks) and `fsync`s parent directory(ies) |
| `DeadProps(ctx, name)` | Reads `user.davd.props` from an `O_NOFOLLOW`-opened FD |
| `PatchDeadProps(ctx, name, patches)` | Atomically applies set/remove dead-property patches, enforces `MaxDeadPropsSize`, and `fsync`s the inode before returning **[Planned: `fsync`]** |
| `Close()` | Closes the underlying `*os.Root` and root directory descriptor |

#### 3.1.1 `StagedUpload` Contract

| Method | Contract |
| --- | --- |
| `Write(p)` | Appends to the staged file |
| `Size()` | Returns bytes written so far |
| `SetDeadProps(props)` | **[Planned]** Stages an explicit dead-property set to apply to the new inode, overriding preservation (used by `COPY`) |
| `Sync(ctx)` | **[Planned]** Applies dead properties to the staged inode—the `SetDeadProps` set if given, otherwise a copy of the existing target's `user.davd.props` when the target is a regular file—then `fsync`s and closes the staged file. Idempotent. Callers MUST NOT hold an account `commitMu` while calling it |
| `Commit(ctx)` | Calls `Sync` if not yet called, re-validates the target, renames into place, and `fsync`s the parent. Returns `(*FileInfo, existed, error)`; the `*FileInfo` is non-nil **if and only if** the rename took effect, even when `error` is non-nil (§4.1) |
| `Close()` | Idempotent; discards the staged file unless `Commit` renamed it |

### 3.2 Path Validation & Unicode Normalization

Every `LocalFS` method passes its path through `cleanRelPath`:

1. Reject NUL bytes (`\x00`) with `ErrInvalidPath`.
2. Reject any raw `..` path segment before normalization with `ErrPathTraversal`.
3. Normalize to **Unicode NFC** (`golang.org/x/text/unicode/norm`, zero-alloc fast check via `norm.NFC.IsNormalString`). Re-check for NUL bytes.
4. Split on `/`, discarding empty and `.` segments; reject any `..` segment (`ErrPathTraversal`) and any segment equal to `.davd-tmp` under case folding (`strings.EqualFold`, so it stays unreachable even on case-insensitive filesystems) (`ErrForbiddenPath`).
5. Return `"."` for the root directory or the clean relative path otherwise.

Root identifiers (`userID` in `OpenUser`, `shareName` in `OpenShare`) are validated against `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` with maximum length `128` (`validateRootID`), preventing directory escape when opening roots under `users/` or `shares/` and reserving dot-prefixed names for internal use (§2.1).

`OpenUser`/`OpenShare` open the existing root directly and create it (`0700`) only on `ENOENT`, keeping `MkdirAll` off the hot path **[Planned]**.

### 3.3 Component-Wise `O_NOFOLLOW` Resolution (`openNoFollow`)

To prevent symlink traversal at every path component while still returning a bare `*os.File`:

1. Start from the confined root directory descriptor (`l.rootDir`, opened via `root.Open(".")`).
2. Open each **intermediate** segment with `unix.Openat(curFD, seg, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)`. The kernel returns `ELOOP` for a symlink and `ENOTDIR` for a non-directory, so no per-component `fstat` is needed **[Planned: currently opens with `O_RDONLY` and verifies `S_IFDIR` via `fstat`]**. Close the previous intermediate descriptor before advancing.
3. Open the **final** segment with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC`, `fstat` it, and reject anything other than `S_IFREG` or `S_IFDIR` with `os.ErrPermission` before any read. Then clear `O_NONBLOCK` with `fcntl(F_SETFL)` and wrap the descriptor with `os.NewFile`. `O_NONBLOCK` keeps a FIFO open from blocking until a writer appears; `O_NOCTTY` keeps a terminal device from becoming the controlling TTY. **[Planned: the final open is currently blocking, so an out-of-band FIFO hangs the request.]**
4. Map `ELOOP` to `ErrSymlink` and `ENOENT` to `os.ErrNotExist`.

Mutating operations call `openNoFollow(parentRel(rel))` to obtain a directory descriptor and then act on the final name with `fstatat(AT_SYMLINK_NOFOLLOW)`, `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`, `mkdirat`, `unlinkat`, or `renameat`. Staged commits use `renameat(stagingFD, "<id>.tmp", parentFD, name)`. **[Planned: these operations currently use `os.Root` path resolution, which confines to the root but follows in-root symlinks at intermediate components.]**

In `OpenRead`, after `openNoFollow`:
- Directories are wrapped in `&filteredDir{File: f}`.
- Regular files are returned directly as the bare `*os.File`.

### 3.4 Filtered Directory Listings (`filteredDir`)

`filteredDir` wraps directory handles to guarantee that only regular files and directories are exposed, and to minimize syscalls during `PROPFIND` and reconciliation:

- Calls `d.File.ReadDir` in batches, then runs descriptor-relative `unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)` inside a single `SyscallConn().Control` closure.
- Filters out `.davd-tmp` (case-insensitively), any entry where `e.Type()&fs.ModeSymlink != 0`, and any entry whose `st.Mode&S_IFMT` is not `S_IFREG` or `S_IFDIR` (the `fstatat` check also covers filesystems where `getdents` returns `DT_UNKNOWN`). **[Planned: FIFOs, sockets, and devices are currently listed.]**
- Silently skips entries that disappear concurrently (`ENOENT`).
- Packs surviving entries into a contiguous `[]statFileInfo` slice (`confinedDirEntry`), avoiding double wrapper allocations.
- For bounded `ReadDir(n)` (`n > 0`), loops until `n` visible entries are collected or `io.EOF` is reached so callers never mistake a batch containing only hidden entries for end-of-directory.

---

## 4. Atomic Writes, Durability & Staging Lifecycle

### 4.1 Staged Upload Flow (`StageWrite` → `Sync` → `Commit` / `Close`)

```mermaid
sequenceDiagram
    participant C as Caller (QuotaFS)
    participant L as LocalFS
    participant FS as POSIX Filesystem

    C->>L: StageWrite(ctx, target)
    Note over L: Validate target; resolve parent no-follow (must be real dir);<br/>fstatat target (refuse dir/symlink/special); ensure .davd-tmp/ (0700)
    L->>FS: openat(.davd-tmp, <32-hex>.tmp, WRONLY|CREAT|EXCL|NOFOLLOW, 0600)
    L-->>C: StagedUpload handle

    loop Streaming upload (64 KiB pooled buffer)
        C->>L: Write(chunk)
        L->>FS: write(tmpFD, chunk)
    end

    alt Upload completed cleanly
        C->>L: Sync(ctx) — outside commitMu
        L->>FS: fgetxattr(target) → fsetxattr(tmpFD) (preserve dead props)
        L->>FS: fsync(tmpFD) → fstat → close
        Note over C: Acquire account commitMu; fstatat target for oldSize
        C->>L: Commit(ctx)
        Note over L: Re-check target (refuse dir/symlink/special, detect existed)
        L->>FS: renameat(.davd-tmp/<id>.tmp → target)
        L->>FS: fsync(parent(target))
        L-->>C: (*FileInfo, existed, err)
        Note over C: Settle(newSize − oldSize); release commitMu
    else Error, disconnect, or quota exceeded
        C->>L: Close()
        L->>FS: close → unlinkat(.davd-tmp/<id>.tmp)
        Note over FS: Existing target file remains byte-for-byte intact
    end
```

Key guarantees:
- **Collision-free temp names**: 16 bytes (128 bits) from `crypto/rand`, hex-encoded (`<32-hex>.tmp`), opened with `O_CREAT|O_EXCL|O_NOFOLLOW` and mode `0600`.
- **Swap-safe target**: `StageWrite` and `Commit` both check the target so a directory, symlink, or special file yields an early, well-mapped error (`ErrIsDir`, `ErrSymlink`, `os.ErrPermission`). Safety against a swap after the check rests on `rename(2)` itself: it replaces a symlink directory entry rather than following it and fails with `EISDIR` when the target is a directory, so a mid-upload swap can never redirect the write.
- **Dead-property preservation**: `Sync` copies `user.davd.props` from an existing regular-file target onto the staged inode before `fsync`, so content and properties become visible together in one rename. The per-request WebDAV lock on the target (§5) excludes concurrent `PROPPATCH` between `Sync` and `Commit`. **[Planned.]**
- **Explicit commit only**: `Close()` is idempotent and **always** unlinks the temp file unless `Commit()` renamed it.
- **Per-upload `fsync` cost**: Syncing the temp file before rename and the parent directory after rename adds two `fsync`s per upload (not per byte), guaranteeing crash durability without acknowledging data that could be lost on power failure. The file `fsync`—the expensive one for large uploads—runs outside the account lock **[Planned]**.
- **Post-rename failure**: If the parent-directory `fsync` fails after the rename, the new content is already visible but its durability is unknown. `Commit` MUST return the non-nil `*FileInfo` together with the error so `QuotaFS` settles accounting to the visible bytes (§1 invariant 8). The request fails with `500`; `davd` logs `ERROR storage_fsync_failed` and marks the `data_dir` readiness check failing until restart, because page-cache state after an `fsync` failure is undefined. **[Planned: currently the reservation is released without settling, and readiness is unaffected.]**

### 4.2 Directory & Metadata Durability

- **`Mkdir`**: `mkdirat(parentFD, name, 0o700)` followed by `fsync(parent)`.
- **`RemoveAll`**: Refuses `"."` (`ErrForbiddenPath`) and symlinks (`ErrSymlink`), removes the tree bottom-up, then `fsync`s the parent.
- **`Rename`**: Refuses `"."` (`ErrForbiddenPath`) and symlink source or destination (`ErrSymlink`), executes atomic `renameat`, then `fsync`s `newParent` and (when moving across directories) `oldParent`.
- **`PatchDeadProps`**: After `Fsetxattr`/`Fremovexattr`, `fsync`s the target descriptor before the `207` response is sent. **[Planned.]**

### 4.3 Cross-Mount `MOVE` (Home ↔ Share)

A `MOVE` between different roots cannot use `rename(2)` and is executed as a full `COPY` (each file staged and committed as in §4.1) followed by `RemoveAll` of the source:

- The source is deleted only after every member has been copied and committed. A copy failure leaves the source untouched and returns the copy error; a source-deletion failure returns `207 Multi-Status`.
- The operation is **not atomic**. A crash between copy and delete leaves the data in both locations—never in neither.
- Accounting follows the individual operations: the destination account is charged as each copied file commits, and the source account is credited as files are removed.

---

## 5. Dead Properties (`user.davd.props` Extended Attributes)

WebDAV dead properties are stored directly on each file or directory inode in the single extended attribute `user.davd.props` rather than in SQLite:

- **FD-relative operations**: `DeadProps` and `PatchDeadProps` open the target with `openNoFollow` and operate exclusively on its open file descriptor via `unix.Fgetxattr`, `unix.Fsetxattr`, and `unix.Fremovexattr`.
- **Platform error mapping**: Missing attribute errors (`unix.ENODATA` on Linux; `unix.ENOATTR` or `unix.ENODATA` on macOS) are treated as an empty property map.
- **Serialized envelope**:
  ```json
  {"p":[{"xml_name":{"Space":"urn:example","Local":"tag"},"lang":"en","inner_xml":"..."}]}
  ```
  Properties are sorted deterministically by `(XMLName.Space, XMLName.Local)` before marshaling so serialized size is reproducible.
- **Size limit (`3 KiB`)**: Serialized JSON MUST NOT exceed `MaxDeadPropsSize = 3072` bytes (safely below ext4's single-block xattr limit, leaving room for `security.*` and ACL attributes on the same inode). Overflow—or filesystem `ENOSPC`/`E2BIG` from `Fsetxattr`—returns `ErrDeadPropsTooLarge` (mapped to HTTP `507 Insufficient Storage`), leaving the previous xattr untouched.
- **Empty-map cleanup**: Removing the last dead property calls `Fremovexattr` to delete `user.davd.props` cleanly.
- **Single-syscall read fast path**: `fgetxattrFile` allocates a `MaxDeadPropsSize + 512` (`3584 B`) buffer so valid xattrs are fetched in one syscall, falling back to size-probe + allocate only on `ERANGE`.
- **Concurrency**: `PatchDeadProps` is a read-modify-write. It is serialized against `PUT`, `COPY`, `MOVE`, and other `PROPPATCH` requests on the same path by the WebDAV lock system, which takes a temporary zero-depth lock for every mutating request that does not present a lock token (`confirmLocks`), so concurrent patches cannot lose updates.
- **Durability**: Property changes are `fsync`ed before acknowledgement (§4.2). **[Planned.]**
- **Overwrite semantics** (§1 invariant 5):
  - `PUT` over an existing file preserves its properties (§4.1). **[Planned: currently dropped because the replacement is a new inode.]**
  - `COPY` applies the source's properties to the staged inode via `SetDeadProps` before rename, so content and properties appear atomically. **[Planned: currently copied by path after commit, leaving a window—and a failure mode—where the destination has new content but no properties.]**
  - Same-root `MOVE` renames the inode, carrying properties atomically. Cross-mount `MOVE` follows `COPY` (§4.3).
- **Corrupt envelopes**: An undecodable `user.davd.props` is treated as an empty property map on read, with a `WARN dead_props_corrupt` log including the path; the next successful `PROPPATCH` replaces it. A corrupt xattr MUST NOT make `PROPFIND` fail for the resource or its parent collection. **[Planned: decoding errors currently propagate.]**
- **Lifecycle & backup implications**: Because properties live on the inode, they vanish with `RemoveAll`. Host backups of `users/` and `shares/` MUST preserve `user.*` xattrs (see [UPGRADES.md](./UPGRADES.md) §7.1).

---

## 6. Zero-Copy Read Path, `FileInfo` & Content Types

### 6.1 Preserving `sendfile`

Go's `net/http` (`http.ServeContent` → `io.Copy` → `ResponseWriter.ReadFrom`) engages kernel `sendfile` only when the reader is a bare `*os.File` (optionally wrapped in a single `*io.LimitedReader`). Accordingly:

- `LocalFS.OpenRead` returns a bare `*os.File` for regular files.
- `QuotaFS` embeds `UserFS` without wrapping `OpenRead`.
- `CompositeFS.OpenFile` detects `*os.File` and returns it directly without an adapter struct.
- `server.AccessLog`'s `responseWriter.ReadFrom` unwraps at most one `*io.LimitedReader` and forwards `4 MiB` (`sendfileChunkSize`) windows to the underlying `io.ReaderFrom` so write inactivity deadlines stay fresh during multi-GB downloads without disabling `sendfile`.

### 6.2 `FileInfo`, ETags & `ContentType`

Both `*storage.FileInfo` (wrapping `os.FileInfo`) and `*storage.statFileInfo` (built directly from `unix.Stat_t` in `filteredDir`) implement:

- **`ETager` & `ETagAppender`**: Strong quoted ETag `"(inode_hex)-(size_hex)-(mtime_ns_hex)"` (falling back to `"(size_hex)-(mtime_ns_hex)"` only if `Sys()` is not `*syscall.Stat_t`). `AppendETag(dst)` formats directly into a stack buffer with zero heap allocations.
  - A strong validator is justified because `davd` never modifies file content in place: every content change is a staged rename onto a new inode.
  - ETags reveal inode numbers. This is accepted: they are visible only to principals already authorized for the resource and grant no capability.
  - Restoring from backup, `cp -a`, or migrating `data_dir` to another filesystem assigns new inodes, which changes every ETag and causes sync clients to re-validate their entire trees. Operators should expect a one-time full resync after such operations.
- **`ContentTyper`**: Returns `ErrNotImplemented` for directories. For regular files, resolves the MIME type strictly from the lowercase file extension via `mime.TypeByExtension`, falling back to an embedded `fallbackMIMETypes` table (covering `.txt`, `.md`, `.csv`, `.yaml`/`.yml`, `.toml`, `.ico`, `.mp3`, `.mp4`, `.mov`, `.zip`, `.gz`, `.tar`, `.zst`, `.woff`, `.woff2` when `/etc/mime.types` is absent in distroless containers), and finally `application/octet-stream`. **File bytes are never read or sniffed.**

---

## 7. Per-Account Quotas, Free-Space Floors & Reconciliation

### 7.1 Quota Accounts, Precedence & What Is Counted

Quotas are tracked independently per **storage account**:

| Account Key | Scope | Limit Source (`0` = unlimited) |
| --- | --- | --- |
| `user:<user_id>` | User's private home (`/dav/home/`) | Per-user override (`users.quota_bytes` via `davd admin quota set`) if non-NULL; otherwise `default_quota` from `config.yaml` |
| `share:<share_name>` | Shared space (`/dav/shared/<share_name>/`) | `shares[].quota` from `config.yaml` |

- Writes into a shared space are charged to `share:<share_name>`, never to the uploader's personal quota. Cross-mount `MOVE` accounting is described in §4.3.
- At server startup, `buildServerRuntime` preloads every existing user's and share's `used_bytes` and quota limit from SQLite into `QuotaManager`.
- **Limit resolution is in-memory**: The request path reads limits from `QuotaManager` and MUST NOT query SQLite per request. `davd admin quota set` bumps a change epoch that the server polls, as it does `auth_epoch`, and reloads the affected limit. A database error MUST NOT fall back to `default_quota`; the previously loaded limit stays in force. **[Planned: the resolver currently calls `GetUser` on every request and falls back to `default_quota` on error.]**
- **Counted bytes**: An account's usage is the sum of the logical sizes (`st_size`) of its regular files. Directories, extended attributes, empty files, and filesystem block overhead are not charged, and sparse files are charged at their apparent size. Exhaustion of metadata (inodes, directory blocks) is bounded by the floors in §7.3 rather than by per-account quotas.

### 7.2 Reservations, Mid-Stream Growth & Exact Overwrite Settlement

`QuotaManager` maintains per-account atomic counters (`used`, `reserved`, `limit`) guarded by two locks per account: `mu` (counter transitions) and `commitMu` (serializing file-size settlement during `Commit`, `RemoveAll`, and same-root `Rename`).

1. **Pre-reservation**: Before reading a `PUT` or `COPY` body, the WebDAV layer calls `QuotaManager.Reserve(accountKey, expectedBytes)` (`Content-Length`, else `X-Expected-Entity-Length`, else `0`) and attaches the `*QuotaReservation` to `ctx` via `WithPreReservation` so `QuotaFS.StageWrite` adopts it without double-reserving.
   - Fails immediately with `ErrQuotaExceeded` (`507`) if `limit > 0 && used + reserved + expectedBytes > limit` or if a floor (§7.3) would be breached.
2. **Mid-stream growth**: When a body outgrows its reservation (chunked uploads or understated sizes), `quotaStagedUpload.Write` grows the reservation in steps of `max(deficit, QuotaGrowStep)` with `QuotaGrowStep = 8 MiB`. If a full step would breach the quota or a floor, it retries with the exact deficit before rejecting, so the step size never causes a spurious `507`. This bounds lock and `statfs` traffic to roughly one per 8 MiB. **[Planned: currently grows by the exact deficit on nearly every write, costing one `statfs` per chunk.]**
3. **Commit settlement**: `quotaStagedUpload.Commit` first calls `Sync` (§3.1.1) **without** holding any account lock. It then acquires `acct.commitMu`, stats the existing target (if any) for `oldSize`, calls the inner `Commit`, and calls `res.Settle(newSize - oldSize)` whenever the returned `*FileInfo` is non-nil (including the post-rename failure case in §4.1). Serializing `stat + rename + settle` per account guarantees concurrent overwrites of the same path always settle to the exact on-disk size. **[Planned: today the file `fsync` runs while holding `commitMu`, serializing all of an account's commits behind each large `fsync`.]**
4. **Single settlement owner**: Only `QuotaFS` settles reservations. WebDAV handlers MUST only `Release` a reservation on abort and MUST NOT call `Settle` themselves (settling the written byte count would double-charge overwrites). **[Planned: the `PUT` and `COPY` handlers call a redundant `Settle(written)` that is harmless only because `QuotaFS` has already settled.]**
5. **Abort release**: `quotaStagedUpload.Close` calls `res.Release()` (idempotent), releasing all reserved bytes without modifying `used`.
6. **Delete & same-root overwrite accounting**:
   - `QuotaFS.RemoveAll` deletes the tree bottom-up. For each regular file it holds `acct.commitMu` only around `fstatat` + `unlinkat`, then calls `AddUsed(accountKey, -size)`. This credits exactly the bytes actually removed, even on partial failure or cancellation, and never blocks the account's commits for the duration of a large delete. **[Planned: today it holds `commitMu` across a full pre-walk (`computeTreeBytes`) and the whole deletion, and credits nothing if deletion fails partway.]**
   - `QuotaFS.Rename` acquires `acct.commitMu`, stats `newName` (if an existing regular file is being replaced), renames, and subtracts the replaced file's size from `used`.
   - `used` is clamped at `>= 0` on all decrements.

### 7.3 Free-Space & Inode Floors

Regardless of whether an account has a quota limit (`limit == 0` / unlimited), `davd` keeps a fixed reserve on the shared filesystem so SQLite WAL and metadata writes never hit `ENOSPC`. Both floors are measured on `data_dir`, which is valid because all storage shares one filesystem (§1 invariant 1).

- **Byte floor** (`MinFreeSpacePercent = 1`): every `Reserve` and `Grow` calls `checkDiskFloor(extraBytes)` via `unix.Statfs(data_dir)`, computing `avail = Bavail × Bsize`, `total = Blocks × Bsize`, and `floor = total / 100`. The write is rejected with `ErrQuotaExceeded` (`507`) unless `avail > floor + pending + extraBytes`, where `pending` is the **global** sum across all accounts of reserved-but-not-yet-written bytes (each reservation's held bytes minus bytes already written to its staging file). Subtracting `pending` prevents many concurrent uploads, each individually under the floor, from breaching it together. **[Planned: `pending` is not subtracted today.]**
- **Inode floor**: Operations that create a directory entry (`StageWrite` for a new target, `Mkdir`, `COPY`) are rejected with `507` when `Ffree <= Files / 100`. Filesystems that report `Files == 0` (dynamic inode allocation, e.g. Btrfs and ZFS) skip this check. **[Planned.]**
- **Coverage**: The floors apply to every write path, including `MKCOL` and `PROPPATCH` (byte floor only), not just `PUT` and `COPY`. **[Planned: only reservations check the floor today.]**
- **Fail-open fallback**: If `statfs` returns an error or `total == 0` on an unsupported filesystem, the floor checks fail open rather than blocking all writes.

### 7.4 Persistence Coalescing & Metrics Cardinality

- Committed `used_bytes` updates notify `UsageRecorder` (`SQLiteStore.RecordUserUsedBytes` / `RecordShareUsedBytes`), which coalesces writes in memory and flushes them in batches every **1 minute** (`DefaultFlushInterval`) and during graceful shutdown (`FlushCounters`). A crash can lose up to one interval of counter updates; the startup reconciliation (§7.5) restores exact values.
- `QuotaManager.Snapshot(topN)` reports aggregate `TotalUsed`, `TotalReserved`, `AccountCount`, and the top `10` (`topNQuotaAccounts`) highest-usage accounts sorted descending by `UsedBytes` (labeled only by `rank` and `kind = user|share`) so Prometheus metrics never suffer per-user label cardinality explosion.
- Purged accounts are removed from `QuotaManager` (`Remove`), and any pending coalesced counter for them is dropped, so neither memory nor `AccountCount` grows with deleted users. **[Planned: purge currently calls `SetUsed(key, 0)`, which keeps the account and queues a write for a deleted row.]**

### 7.5 Quota & Unicode NFC Reconciliation (`Reconcile`)

`RunReconciler` executes `Reconcile` once at server startup and every **`24 hours`** (`ReconcileInterval`) thereafter. Serving begins before the startup pass completes; until then, enforcement uses the persisted counters loaded in §7.1.

1. Walks every directory under `users/*` and `shares/*` through `OpenLocalFS` (automatically skipping symlinks, special files, and `.davd-tmp`).
2. **Consistent per-account snapshot**: Each account carries a mutation counter incremented by every `Settle` and `AddUsed`. For each account, `Reconcile` records the counter, walks the root summing regular-file sizes, and then—under `acct.mu`—calls `SetUsed(acctKey, bytesUsed)` only if the counter is unchanged. If a write raced the walk, it retries up to 3 times, and the final attempt holds `acct.commitMu` for that account's walk so busy accounts still converge. **[Planned: today `SetUsed` unconditionally overwrites `used`, so commits or deletes during the walk can introduce the drift reconciliation is meant to heal.]**
3. Accounts known to SQLite (users and configured shares) whose root directory does not exist are set to `0`. **[Planned.]**
4. Flushes counters to SQLite.
5. Checks every directory entry name with `norm.NFC.IsNormalString` and reports non-NFC filenames created out-of-band (they are not renamed automatically). The first `100` per pass are logged individually at `WARN`; the remainder are reported only as a count, so a large out-of-band import cannot flood logs every day. **[Planned: cap; every path is currently logged and held in memory.]**
6. Emits structured audit event `reconcile_completed` (`users_scanned`, `shares_scanned`, `total_bytes`, `non_nfc_count`).

**Offline reconciliation (`davd admin reconcile`)**: The CLI MUST acquire `davd.lock` and exits with `ErrDataDirLocked` while a server is running. A separate process cannot update a live server's in-memory counters, and the server would overwrite the CLI's results at its next flush. To heal a running server on demand, restart it; the startup pass reconciles. **[Planned: the CLI currently runs without the lock, and its results are silently overwritten by a running server.]**

---

## 8. User Deletion, Retention & Purge Lifecycle

User removal follows a two-stage soft-delete and fixed-retention purge model:

1. **Soft delete (`davd admin users delete <user-id>`)**:
   - Sets `users.deleted_at = now`, sets `users.disabled = 1`, and revokes all credentials of the user immediately (also incrementing `auth_epoch` so the live server invalidates cached tokens within 1 second).
   - Emits audit event `admin_user_delete` with `purge_after = now + 30 days`.
2. **Recovery window (30 days, `DeletedUserRetention`)**:
   - While within the 30-day window (and before purge runs), `davd admin users enable <user-id>` clears `disabled` and `deleted_at`, restoring access to the untouched home directory.
3. **Permanent purge (`PurgeExpiredDeletedUsers` / `RunRetentionPurger`)**:
   - Runs once at startup and every **`24 hours`** thereafter.
   - For every user with `deleted_at != nil` and `now.Sub(*deleted_at) >= 30 days`:
     1. Validates `user.ID` via `validateRootID`.
     2. Renames `users/<user_id>` to `users/.davd-purge-<user_id>` and `fsync`s `users/`. The dot-prefixed name can never be opened as a root (§3.2), so the data becomes unreachable atomically.
     3. Deletes the user row **conditionally**, in a single statement: `DELETE FROM users WHERE id = ? AND deleted_at IS NOT NULL AND deleted_at <= ?` (the FK cascade removes all `app_tokens` and OAuth rows and clears encrypted refresh tokens). If no row is deleted—because an administrator re-enabled the user concurrently—the home is renamed back and the user is skipped.
     4. Removes `users/.davd-purge-<user_id>` recursively.
     5. Removes the account from `QuotaManager` (§7.4) and emits audit event `user_purged`.
   - **Crash recovery** (`LocalStore.Init`, §2.2 step 5): for each `users/.davd-purge-<user_id>`: if no user row exists, finish step 4; if the row exists and is no longer deleted and `users/<user_id>` is absent, rename it back; otherwise leave it in place and log `ERROR` for operator resolution.
   - **[Planned: today the home directory is removed with `os.RemoveAll` *before* an unconditional row delete, so a re-enable racing the purge loses the user's data, and a crash between the two steps leaves a disabled user with no home.]**

---

## 9. Error Taxonomy & Verification Requirements

### 9.1 Error Mapping

| Storage Error | Cause | WebDAV HTTP Mapping |
| --- | --- | --- |
| `ErrPathTraversal` | `..` segment in raw or normalized path | `403 Forbidden` |
| `ErrForbiddenPath` | Access to `.davd-tmp`, or removing/renaming storage root `.` | `403 Forbidden` |
| `ErrInvalidPath` | NUL byte in path, or invalid root identifier | `403 Forbidden` / startup error |
| `ErrSymlink` | Symlink encountered at any path component on open, stat, write, delete, rename, or property access, or a symlinked `.davd-tmp` | `403 Forbidden` |
| `os.ErrPermission` (special file) | FIFO, socket, or device at the target | `403 Forbidden` |
| `ErrIsDir` | `StageWrite` targeting an existing directory or root `.` | `405 Method Not Allowed` |
| `ErrDeadPropsTooLarge` | Serialized `user.davd.props` exceeds `3 KiB` (or `ENOSPC`/`E2BIG`) | `507 Insufficient Storage` |
| `ErrQuotaExceeded` | Account quota, byte floor, or inode floor exceeded | `507 Insufficient Storage` |
| `ENOSPC` / `EDQUOT` from `write`, `rename`, or `mkdirat` | Filesystem full despite the floors (out-of-band consumption) | `507 Insufficient Storage` **[Planned]** |
| `ENAMETOOLONG` | Path segment exceeds the filesystem's `NAME_MAX` | `400 Bad Request` **[Planned]** |
| `EROFS`, `EIO`, post-rename `fsync` failure | Filesystem read-only or failing | `500 Internal Server Error`; readiness check fails (§4.1) **[Planned]** |
| `ErrXattrUnsupported` | `data_dir` fails `ProbeXattrSupport` at startup | Startup abort (`exit 1`) |
| `ErrMultipleFilesystems` | A storage root is on a different filesystem than `data_dir` | Startup abort (`exit 1`) **[Planned]** |
| `ErrDataDirLocked` | Another `davd` process holds `davd.lock` (including `davd admin reconcile` while a server runs) | Startup/CLI abort (`exit 1`) |
| `ErrFormatTooNew` / `ErrFormatInvalid` | `davd.format` newer than binary or malformed JSON | Startup/CLI abort (`exit 1`) |
| `ErrNotImplemented` | `ContentType` called on a directory | Internal (`getcontenttype` omitted) |

### 9.2 Required Verification Suites

Changes to `internal/storage/` MUST pass:

1. **Unit & race tests (`go test -race -count=1 ./internal/storage/... ./internal/authz/...`)**:
   - Path traversal (`../`), NUL bytes, NFC/NFD path equivalence, `.davd-tmp` invisibility and access denial, symlink hiding (including `DT_UNKNOWN`) and `O_NOFOLLOW` refusal, symlink swap races (`local_test.go`).
   - Symlink refusal at **intermediate** components for every `UserFS` method, and non-blocking refusal plus listing invisibility of FIFOs, sockets, and devices. **[Planned.]**
   - Atomic `PUT` durability & abort safety (uncommitted upload never replaces original; startup `CleanupOrphans`).
   - Dead-property xattr round-trip, atomic rename preservation, removal when empty, `3 KiB` overflow (`507`), preservation across `PUT` overwrite, atomic replacement on `COPY` overwrite, and tolerance of corrupt envelopes. **[Planned: the last three.]**
   - Quota reservation, mid-stream `Grow` (including step fallback to the exact deficit), concurrent overwrite exact settlement, settlement after post-rename `fsync` failure, `RemoveAll` exact crediting under partial failure, `Rename` overwrite accounting, deterministic byte floor via `WithDiskSpaceFunc` including **concurrent reservations across accounts**, inode floor, reconciliation drift healing **with concurrent commits**, non-NFC reporting cap, and 30-day deleted-user purge **including a concurrent re-enable and crash recovery of `.davd-purge-*`** (`quota_test.go`, `quota_dav_test.go`). **[Planned: the bolded cases and the step, `fsync`-failure, partial-failure, inode, and cap cases.]**
   - `davd.format` strict parsing/migration, `davd.lock` mutual exclusion, and `davd admin reconcile` refusing to run while the lock is held (`format_test.go`, `lock_test.go`). **[Planned: the last.]**
2. **Syscall & memory-flatness tests** (`internal/dav/syscall_linux_test.go`, `internal/dav/perf_test.go`):
   - Confirm `GET` preserves kernel `sendfile` through `LocalFS` → `QuotaFS` → `CompositeFS` → `server.AccessLog`.
   - Confirm `PROPFIND Depth: 1` uses batched `ReadDir` without per-entry re-open syscalls.
   - Confirm a chunked `PUT` issues at most one `statfs` per `QuotaGrowStep`, and a request touching only `/dav/home/` opens no share roots. **[Planned.]**
3. **Fuzz target**:
   - `FuzzPathNormalization` (`internal/storage/fuzz_test.go`) asserting every accepted `cleanRelPath` output is NFC-normalized, relative, NUL-free, and free of `..` and `.davd-tmp` segments.
