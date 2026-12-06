// Package webdav is a vendored fork of golang.org/x/net/webdav hardened for davd.
//
// Upstream repository: https://go.googlesource.com/net (subdirectory webdav)
// Pinned upstream commit: fd4c9ad541370b6cd20aa7915cb34d3802ecc41c
//
// # Divergence List from Upstream
//
//  1. Rewritten PUT (webdav.go, davd_ext.go): stages uploads via optional
//     StagedFileSystem with explicit Commit(ctx), evaluates If-Match/If-None-Match
//     and optional QuotaReserver (using Content-Length / X-Expected-Entity-Length)
//     before reading the body, copies with pooled 64 KiB buffers, returns 201 on
//     create and 204 on overwrite, and maps quota (507), MaxBytesError (413),
//     conflict (409), and permission/forbidden (403) errors precisely.
//  2. Efficient batched PROPFIND walk (file.go, prop.go, webdav.go): reads
//     directories in batches via fs.ReadDirFile, reuses entry FileInfo without
//     re-opening entries, applies optional FileInfoWrapper, reads dead properties
//     via optional DeadPropsFileSystem only when requested, buffers multistatus
//     XML output, and gzips responses at gzip.BestSpeed when accepted by client.
//  3. Depth & COPY guards (webdav.go, file.go): rejects PROPFIND Depth: infinity
//     and missing Depth with 403 <D:propfind-finite-depth/>, blocks parent-into-child
//     COPY/MOVE, caps recursive COPY entries (default 100,000), copies dead
//     properties on files and directories, and cleans up newly-created partial
//     destination trees on COPY failure.
//  4. Overwrite & cross-mount MOVE (webdav.go, file.go): treats omitted Overwrite
//     as T on MOVE per RFC 4918 §9.9, validates Overwrite values, maps missing
//     source (404) and missing destination parent (409), and supports cross-mount
//     MOVE via copy + delete when Rename returns ErrCrossMount.
//  5. XML body size limits (webdav.go, xml.go): caps PROPFIND, PROPPATCH, and
//     LOCK request bodies at 1 MiB via http.MaxBytesReader (returning 413).
//  6. Method & response hardening (webdav.go): rejects POST with 405 and omits it
//     from Allow; sets X-Content-Type-Options: nosniff, Content-Security-Policy:
//     sandbox; default-src 'none', and Content-Disposition: attachment for active
//     MIME types on GET/HEAD; preserves bare *os.File in http.ServeContent for
//     zero-copy sendfile; matches Handler.PublicHost in If-header resource tags.
//  7. LOCK creation uses StagedFileSystem when available, returns 409 on
//     missing parent collections, supports shared write locks (RFC 4918 §6.1),
//     evaluates Condition.Not and Condition.ETag conjunctions in If headers
//     (RFC 4918 §10.4.3), and rejects invalid empty prefixed xmlns declarations
//     (XML Namespaces 1.0 §3) in internal/xml.
//  8. Tagged If-list lock confirmation (webdav.go, davd_ext.go): a matching
//     tagged list only proves the If header true for its tagged resource; the
//     Request-URI and Destination are then confirmed separately, each either
//     unlocked or covered by a caller-owned token submitted anywhere in the If
//     header (423 otherwise). Upstream confirmed only the tagged resource, letting
//     any lock holder modify resources locked by another principal.
//  9. Member and membership lock protection (webdav.go, davd_ext.go, lock.go):
//     temporary locks for DELETE, the MOVE source, and COPY/MOVE destinations
//     have infinite depth and are marked LockDetails.Temporary. The optional
//     LockScopeChecker rejects (423) requests that would delete or overwrite a
//     member locked by someone else, or change the membership of a locked parent
//     collection, unless the caller submitted that lock's token. Parent/child
//     COPY/MOVE is rejected (403) before lock confirmation. Upstream used
//     zero-depth temporary locks and ignored members and parent collections.
//  10. Lock destruction on removal (webdav.go, davd_ext.go, lock.go): the
//     optional LockRemover destroys locks rooted in a deleted tree, in a MOVE
//     source, and strictly below an overwritten COPY/MOVE destination. Locks held
//     by the request are destroyed when released. Locks rooted at an overwritten
//     destination survive (RFC 4918 §7.5). Depth-infinity temporary locks are used
//     only when the request submits no lock tokens. Upstream kept locks on removed
//     resources until they expired.
//  11. DAV:lockdiscovery (prop.go, davd_ext.go, lock.go, xml.go): PROPFIND reports
//     the locks covering a resource via the optional LockLister, disclosing lock
//     tokens only to their owner. LOCK and PROPFIND share one <D:activelock>
//     renderer that writes lockroot as a Handler-prefixed, percent-encoded href
//     and Infinite timeouts correctly. Upstream left lockdiscovery unimplemented
//     and wrote the unprefixed, unescaped internal path as lockroot.
//  12. Partial PUT rejection (webdav.go): PUT with Content-Range returns 400
//     before any lock, quota, or staging work (RFC 9110 §14.5). Upstream stored
//     the fragment as the entire resource.
//  13. MKCOL body rejection (webdav.go, davd_ext.go): any request body, including
//     a chunked body of unknown length, returns 415 (RFC 4918 §9.3). Upstream
//     checked only Content-Length > 0.
//  14. Untagged If-list confirmation (webdav.go, davd_ext.go): untagged lists are
//     evaluated against src, dst, or both, and then each target is confirmed
//     separately (a submitted token if one covers it, otherwise a temporary lock).
//     Upstream required a submitted token covering every target, so a MOVE of a
//     locked source to an unlocked destination failed with 412.
//  15. Atomic file-onto-file overwrite (file.go): when neither source nor
//     destination is a collection, MOVE renames over the destination and COPY
//     commits a staged write over it, instead of deleting it first. A failed
//     overwrite therefore leaves the original destination intact. Upstream always
//     ran RemoveAll(dst) before copying or renaming.
//  16. Lock error bodies (webdav.go, davd_ext.go, lock.go): 423 responses carry
//     RFC 4918 §16 <D:lock-token-submitted> or <D:no-conflicting-lock> elements
//     listing the blocking lock roots, found via LockLister. UNLOCK verifies the
//     Request-URI is within the lock's scope (LockLister.LockCovers) and returns
//     409 <D:lock-token-matches-request-uri/>. Upstream sent plain-text bodies and
//     released the lock even when the Request-URI was outside its scope.
//  17. Conditional requests (webdav.go, davd_ext.go): checkPreconditions evaluates
//     If-Match, If-Unmodified-Since, and If-None-Match in RFC 9110 §13.2.2 order
//     for PUT, DELETE, PROPPATCH, COPY, MOVE, and LOCK; collections have no
//     entity tag. Upstream evaluated no preconditions outside GET/HEAD.
//  18. Allow on 405 (webdav.go, davd_ext.go): ServeHTTP adds the target's Allow
//     header, computed by allowedMethods (shared with OPTIONS), to every 405
//     response (RFC 9110 §15.5.6). Upstream sent Allow only on OPTIONS.
//  19. Unimplemented methods (webdav.go): methods the engine does not implement
//     return 501 Not Implemented (RFC 9110 §9.1). Upstream returned 400.
//  20. Permission-aware Allow and supportedlock (davd_ext.go, prop.go): the
//     optional AccessReporter lets the FileSystem report Writable/Removable, so
//     Allow omits methods the caller cannot use and DAV:supportedlock is empty
//     where LOCK is rejected. Upstream derived both from resource type alone.
//  21. Partial DELETE/COPY failures (webdav.go, file.go, davd_ext.go): a DELETE
//     whose RemoveAll fails with an I/O error retries member by member and
//     answers 207 listing the members that remain (never after a policy refusal).
//     A COPY that modified an existing destination, or could not clean up a new
//     one, answers 207 naming the failed member. Upstream returned one status.
//  22. PROPPATCH storage overflow (prop.go, davd_ext.go): when dead properties
//     cannot be stored (ErrInsufficientStorage), PROPPATCH answers 207 with 507
//     for the set properties and 424 for the rest (RFC 4918 §9.2.1). Upstream
//     surfaced the error as a top-level status.
//  23. Lock capacity (lock.go, webdav.go): ErrTooManyLocks lets a LockSystem
//     refuse a LOCK for capacity reasons; the Handler answers 503 with
//     Retry-After instead of 423, which clients treat as a lock conflict.
//  24. COPY depth cap (file.go): exceeding maxCopyDepth (1,000 levels) returns
//     507 Insufficient Storage, like the entry cap. Upstream returned 500.
//  25. Multistatus Content-Type (xml.go): 207 responses use application/xml;
//     charset=utf-8 like every other XML response. Upstream used text/xml.
//  26. Tagged If URL canonicalization (webdav.go): the optional
//     Handler.CanonicalizePath hook canonicalizes tagged If resource paths like
//     request paths, and a tag that fails it or lies outside Prefix makes its
//     list false. Upstream used the raw path and failed the request with 404 on
//     a prefix mismatch.
//  27. RFC 4331 quota properties (prop.go, davd_ext.go): DAV:quota-available-bytes
//     and DAV:quota-used-bytes come from the optional QuotaReporter, are excluded
//     from allprop unless included, and are 404 where no quota applies (via
//     errPropUnavailable, which any live-property finder may return).
//  28. Cross-Origin-Resource-Policy (webdav.go): GET/HEAD responses send
//     Cross-Origin-Resource-Policy: same-origin, so other sites cannot read
//     WebDAV content via no-cors requests carrying cached Basic credentials.
//  29. Nested property values (xml.go): xmlValue tracks element depth, so a dead
//     property value containing an element with the property's own name is
//     stored intact. Upstream stopped at the first matching end tag and the
//     PROPPATCH failed with 400.
package webdav
