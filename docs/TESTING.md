# `davd` Testing & Verification Specification

This document specifies `davd`'s testing philosophy, CI quality gates, build-tag isolation rules, conformance and performance invariants, fuzzing surface, and pre-release verification matrix. It defines the target testing contract across all subsystems. Anything not yet enforced is explicitly labeled **(target)** or **Planned**; unlabeled statements describe current CI behavior.

---

## 1. Overview & Testing Invariants

`davd` tests real behavior against real local primitives—embedded SQLite in temporary directories, real POSIX `os.Root` + `user.*` xattrs, real HTTP/1.1 TCP and Unix listeners, and in-process TLS OIDC mock servers—rather than heavy mocking. Every security boundary, protocol rule, upgrade path, and performance/syscall guarantee in the subsystem specs is verified automatically in CI.

| Layer | Mechanism | Status |
| --- | --- | --- |
| **Static analysis & supply-chain** | `gh actions-lock --verify`, `gofmt`, `go mod tidy -diff`/`go mod verify`, `go vet` (default + `davdtest` + `davddev`), `golangci-lint` v2, `govulncheck` | Implemented |
| **Unit & race suite** | `go test -race -shuffle=on -count=1 ./...` + `-tags davdtest ./cmd/davd/...` on amd64 and native arm64, with `goleak` | Implemented |
| **HTTP authorization matrix** | `go test -race -shuffle=on -count=1 -v -run '^TestAuthorizationMatrix' ./cmd/davd/` — every registered route tested with no auth, disallowed auth, and allowed auth, plus `chi.Walk` route exhaustiveness | Implemented |
| **Linux syscall assertions** | `strace -f -c` verifying zero-copy `sendfile` and batched `PROPFIND` (`DAVD_REQUIRE_STRACE=1`) | Implemented |
| **Performance & memory flatness** | 10k-entry `PROPFIND` latency & peak-heap test, concurrent streaming heap check (asserted in the non-race `perf` job), Go benchmarks compared with `benchstat` | Implemented (`benchstat` comparison is a manual PR step) |
| **RFC 4918 `litmus` conformance** | Live `davd` container behind Caddy TLS proxy (`basic`, `copymove`, `props`, `locks`, `http`, `largefile`) | Implemented |
| **Fuzz testing** | Auto-discovered `Fuzz*` targets (`20 s` each in CI) with failure corpus upload | Partial (7 targets implemented; see §5.1 for planned targets) |
| **Upgrade & migration matrix** | Historical schema upgrades, fail-closed version checks, `davd.lock`, backup/restore round-trip | Implemented |
| **Release artifact checks** | `davdtest` stub-absence verified on the shipped binaries | Implemented |
| **Proxy & client integration** | `rclone` WebDAV + Nginx/Caddy streaming & `Expect: 100-continue` CI job | Planned (highest priority: `deploy/nginx.conf` has no CI coverage) |
| **Upstream fork CVE monitoring** | Weekly diff of vendored `internal/dav/webdav` against `golang.org/x/net` | Implemented |

### Core Invariants

1. **Hermetic & deterministic unit tests**: `go test ./...` MUST NOT require internet access, Docker, or external OIDC providers. Time-sensitive behavior (token expiry, 24 h staleness, 30-day retention, rate-limit windows, lock TTLs, retry grace) uses injected clocks (`now func() time.Time`). Wall-clock waiting is restricted:
   - **Allowed**: polling an observable condition until a deadline (e.g. waiting for a listener to accept, a counter to settle).
   - **Forbidden**: sleeping to *order* goroutines or to "probably" reach a state. Use channels, hooks, or barriers instead. For code that blocks on channels, timers, or `sync.Cond`, run the test inside `testing/synctest` and use `synctest.Wait()` (e.g. `TestPrincipalConcurrencyLimit`). For code that blocks on a `sync.Mutex`, which `synctest` cannot observe, poll with a deadline until the goroutine is visibly parked (e.g. `TestDiskFloorCheckAndReserveAreAtomic`).
2. **Real boundaries over mocks**: Storage tests run against real `os.Root` and real xattrs on `t.TempDir()`; store tests run against real SQLite WAL databases; HTTP/OIDC tests run against `httptest.Server` / `httptest.NewTLSServer`.
3. **Zero silent skips in CI**: Linux CI sets `DAVD_REQUIRE_STRACE=1` so syscall assertions fail hard if `strace` is missing rather than silently skipping. The same rule applies to xattr support: CI MUST run on a filesystem with `user.*` xattrs, and xattr tests fail rather than skip when support is missing.
4. **Order independence & race freedom**: All unit and integration suites MUST pass under `-race` with `-count=1` (no cached pass masking flakiness). CI also runs with `-shuffle=on`; on failure, the printed `-test.shuffle` seed reproduces the order locally.
5. **Strict `davdtest` isolation**: The `davdtest` auth stub (`cmd/davd/dav_dev.go`) is compiled ONLY when `-tags davdtest` is passed explicitly and MUST NEVER appear in release builds. This is verified on the binaries that ship, not only on a CI build (§3).
6. **Spec/CI consistency**: Commands and statuses in this document MUST match `.github/workflows/ci.yml`. A change to CI gates updates this document in the same PR.

---

## 2. CI Pipeline & Quality Gates (`.github/workflows/ci.yml`)

Every pull request, push to `main`, and merge-group run executes seven parallel jobs gated by a single `ci-required` aggregator (which fails if any upstream job fails, cancels, or skips), plus an advisory `govulncheck` job outside the gate:

```text
push / PR / merge_group
  ├── lint         (actions-lock, gofmt, go mod tidy/verify, go vet, golangci-lint v2 [default + davdtest + davddev])
  ├── test         (strace install, go test -race -shuffle=on, davdtest tests, static amd64/arm64 build + stub-absence check)
  ├── test-arm64   (same race/shuffle suite on a native ubuntu-24.04-arm runner)
  ├── perf         (non-race timing & heap assertions, §4.2)
  ├── authz-matrix (full-stack HTTP endpoint authorization matrix & route exhaustiveness under -race -shuffle=on)
  ├── litmus       (Docker Compose Caddy TLS + davd [davdtest] + litmus basic/copymove/props/locks/http/largefile)
  ├── fuzz         (all Fuzz* targets × 20s; uploads testdata/fuzz on failure)
  └── [planned] integration (rclone + curl through Caddy & Nginx proxies, §7.1)
        │
        ▼
   ci-required  (branch protection gate)

  govulncheck      (advisory; not a ci-required dependency)
```

Supported test platforms: Linux (`ubuntu-latest` amd64 and `ubuntu-24.04-arm` arm64) on a filesystem with `user.*` xattr support. macOS is supported for local iteration only; Linux-only tests (`*_linux_test.go`) do not run there.

### 2.1 Static Analysis & Toolchain Pinning (`lint`)

- **Go toolchain**: Every CI job installs Go directly from `go.mod` (`go-version-file: go.mod`), ensuring `go test`, `golangci-lint`, and `govulncheck` all evaluate the exact pinned Go patch release.
- **Action pinning**: `gh actions-lock --verify` guarantees every third-party GitHub Action matches its locked digest.
- **Linters (`.golangci.yml`)**:
  - Correctness: `govet`, `staticcheck`, `unused`, `errcheck`, `errorlint`, `nilerr`, `copyloopvar`, `durationcheck`, `ineffassign`, `unconvert`.
  - Security & resource lifecycle: `gosec`, `bidichk`, `bodyclose`, `noctx`, `containedctx`, `fatcontext`, `sqlclosecheck`, `rowserrcheck`.
  - Quality, logging & testing hygiene: `gocritic`, `revive`, `misspell`, `predeclared`, `sloglint`, `loggercheck`, `nolintlint` (`require-explanation`, `require-specific`), `thelper`, `usetesting`, `modernize`, `intrange`, `usestdlibvars`.
  - Excluded from linting/formatting: `.agents/` and vendored `internal/dav/webdav/` (which preserves upstream style to keep diffs minimal).
  - Run three times: once for the default production build, once with `--build-tags=davdtest ./cmd/davd/...`, and once with `--build-tags=davddev ./cmd/davd/...`.
- **Vulnerability scanning (`govulncheck` job)**: `govulncheck ./...` runs against the pinned `go.mod` toolchain in its own job, which is deliberately **not** a `ci-required` dependency. New advisories, usually Go standard-library CVEs fixed by bumping `toolchain` in `go.mod` (which Dependabot does not do), show up as a failed check without blocking unrelated PRs. Treat a failure as a prompt to bump the toolchain or dependency. Vendored `internal/dav/webdav/` is covered separately by `.github/workflows/upstream-webdav-diff.yml` (see [WEBDAV.md](./WEBDAV.md) §8.1).
- **Module hygiene**: `go mod tidy -diff` and `go mod verify` fail the job if `go.mod`/`go.sum` are untidy or module contents do not match `go.sum`.
- **Test-file lint exclusions**: `errcheck`, `gosec`, `noctx`, and `bodyclose` are disabled for `_test.go`. The cleanup and leak rules in §8.1 are therefore enforced by review and `goleak`, not by the linter.

### 2.2 Unit, Race & Release-Build Checks (`test`)

CI executes:

```sh
DAVD_REQUIRE_STRACE=1 go test -race -shuffle=on -count=1 ./...
go test -tags davdtest -race -shuffle=on -count=1 ./cmd/davd/...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/davd ./cmd/davd
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/davd-arm64 ./cmd/davd
scripts/check-no-davdtest.sh /tmp/davd /tmp/davd-arm64
```

- **Native arm64 tests (`test-arm64`)**: The same two `go test` invocations (with `strace` required) run on a native `ubuntu-24.04-arm` runner, so xattr, `sendfile`, and atomics behavior is tested on both shipped architectures.
- **Stub-absence check**: `scripts/check-no-davdtest.sh` fails if a binary's recorded build settings (`go version -m`) carry the `davdtest` or `davddev` tag, or the binary contains the stub marker `davdtest_basic` or the dev extra-CA marker `davddev_extra_ca`. The build-info check catches the tag even if the stub's strings change; the marker grep is a belt-and-braces check. The same script runs on the release artifacts (§3).

---

## 3. Build-Tag Isolation (`davdtest`, `davddev`)

To allow `litmus` and local reverse-proxy integration tests to run without an external OIDC provider, `cmd/davd/` splits runtime wiring across two mutually exclusive files:

| File | Build Tag | Auth Behavior | Allowed In |
| --- | --- | --- | --- |
| `cmd/davd/dav_prod.go` | `//go:build !davdtest` | Full OIDC portal, OAuth broker, App Passwords, revalidator, quotas, metrics | Production binaries, Docker releases, default `go build`/`go test` |
| `cmd/davd/dav_dev.go` | `//go:build davdtest` | Stub HTTP Basic Auth (`username == password`, non-empty); logs loud `WARN` on startup | `deploy/docker-compose.dev.yml`, `litmus` CI job, `davdtest` unit tests, the VS Code **davd dev server (davdtest)** configuration |
| `cmd/davd/outbound_davddev.go` | `//go:build davddev && !davdtest` | Full production auth; additionally trusts the PEM roots in `DAVD_DEV_EXTRA_CA_FILE` for OIDC requests (logs a loud `WARN`) so the local Caddy CA works without touching the OS trust store | The VS Code **davd dev server (portal)** configuration, with the mock IdP `cmd/davd-devidp` |

Rules for `davdtest` and `davddev`:
- MUST still run behind `RequireHTTPS`, `TrustedProxy`, `os.Root` confinement, vault-root lifecycle protection, and full WebDAV hardening (it replaces only credential verification).
- `Dockerfile` defaults to `ARG BUILD_TAGS=""`; `.github/workflows/release.yml` MUST NEVER pass `BUILD_TAGS=davdtest` or `davddev`.
- `cmd/davd-devidp` (package `internal/devidp`) is a mock OIDC provider that signs in any identity without a password. It is never built into images or releases and refuses non-loopback listen addresses.
- **Shipped-binary guard**: Because release images are built through the `Dockerfile` (not the CI `go build`), `release.yml` first builds every platform to a local directory, runs `scripts/check-no-davdtest.sh` on each platform's `/davd`, and only then builds and pushes. The push reuses the builder cache, so the published layers contain the verified binaries. A Dockerfile-internal check alone is insufficient because the dev stack intentionally builds with `BUILD_TAGS=davdtest`.

---

## 4. Conformance, Performance & Syscall Verification

### 4.1 RFC 4918 `litmus` Suite (`tests/litmus/`)

Executed in CI via:

```sh
docker compose -f deploy/docker-compose.dev.yml --profile litmus run --rm --build litmus
```

- Runs `davd` (`BUILD_TAGS=davdtest`) in a `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root container behind a Caddy TLS reverse proxy (`deploy/Caddyfile.dev`).
- Targets `https://caddy:8443/dav/home/litmus-vault/` (pre-created via `MKCOL`), respecting the vault lifecycle invariant ([AUTH.md](./AUTH.md) §5.1) so `litmus` can create and delete its own sub-collection.
- Runs suites: **`basic`**, **`copymove`**, **`props`** (verifying xattr dead properties), **`locks`** (verifying Class 2 exclusive/shared locks and `If` headers), **`http`**, and **`largefile`** (streaming `PUT`/`GET` beyond 2 GiB through the proxy).
- `litmus` is built from the pinned upstream release in `tests/litmus/Dockerfile` (version + SHA-256), because Debian's package omits the `largefile` suite.
- Fails the CI job if `litmus` exits non-zero **or** prints `FAIL` or `<N> failed` in stdout.

### 4.2 Syscall & Performance Invariants

| Invariant | Test / Benchmark | Target | Enforcement |
| --- | --- | --- | --- |
| **Batched `PROPFIND` syscalls** | `internal/dav/syscall_linux_test.go` (`strace -f -c`) | Zero per-entry `openat` calls during `PROPFIND Depth: 1` | **Asserted**; mandatory in Linux CI (`DAVD_REQUIRE_STRACE=1`) |
| **Zero-copy `GET` (`sendfile`)** | `internal/dav/syscall_linux_test.go` (`strace -f -c`) | `GET` through full `server.New` middleware invokes kernel `sendfile` | **Asserted**; mandatory in Linux CI (`DAVD_REQUIRE_STRACE=1`) |
| **Constant-memory streaming I/O** | `TestConcurrentLargeTransfersMemoryFlatness` (`internal/dav/perf_test.go`) | Live `HeapAlloc < 32 MiB` under concurrent multi-MiB `PUT` & `GET` | **Asserted** in non-race runs (`perf` job); logged under `-race` |
| **Constant RSS at scale** | — | `< 64 MiB` RSS under 50 × 1 GiB concurrent transfers | **Design target**; not tested (candidate for §7.1 integration job) |
| **10,000-entry `PROPFIND Depth: 1`** | `TestPropfind10kP99Latency` & `BenchmarkPropfind10kDepth1` | `< 100 ms` p99 (100 runs after warm-up), `< 2 MiB` peak live heap while the response streams | **Asserted** in non-race runs (`perf` job) at `< 250 ms` / `< 4 MiB`; logged under `-race`. Cumulative `B/op` is tracked by the benchmark via `benchstat` |
| **Streaming `PUT` throughput** | `BenchmarkPutStreaming32MiB` | Near disk/line rate with flat pooled `64 KiB` buffer allocations | Benchmark; compared with `benchstat` on storage/WebDAV changes |
| **Auth hot path** | `BenchmarkAppPasswordAuthenticateCached` | Sub-microsecond mean `ns/op` for cached HMAC verify | Benchmark; compared with `benchstat` on auth changes |

Rules for performance checks:

- **Never assert timing or heap thresholds under `-race`.** The race detector slows execution 5–10× and inflates allocations. Timing/alloc assertions run in the dedicated non-race `perf` job; under `-race` they log only, gated by the `raceEnabled` constant (`internal/dav/race_on_test.go` / `race_off_test.go`).
- **Percentiles need samples.** A "p99" requires ≥ 100 measured runs after warm-up; with fewer runs, report and assert on the median or maximum and name it as such. Thresholds should include headroom for shared CI runners (assert well above the target, e.g. 2–3×, and track the real value in logs).
- **Benchmarks are compared, not eyeballed.** Run `-count=10` on the base and the change and compare with `benchstat`; a statistically significant regression in `ns/op`, `B/op`, or `allocs/op` must be justified in the PR. Go benchmarks report means, so latency percentiles are asserted by tests, not benchmarks.

---

## 5. Fuzz Testing Surface

Every untrusted parser and path/header canonicalizer MUST have a Go fuzz target. CI discovers all `Fuzz*` functions dynamically across `go list ./...`, runs each for `-fuzztime 20s`, and uploads `**/testdata/fuzz/**` artifacts whenever a crash or invariant violation is found.

The 20 s PR run starts from the committed seed corpus each time, so it is a **regression smoke test**, not a bug hunt. `davd` has no scheduled CI jobs; deeper fuzzing is run locally (e.g. `-fuzztime 10m`, §8.2) when changing a parser or canonicalizer covered by §5.1.

Invariants should go beyond "no panic" wherever an oracle exists: round-trip (parse → encode → parse yields the same value), idempotence (normalizing twice equals normalizing once), and differential checks against a simpler reference implementation.

### 5.1 Required Fuzz Targets

| Target | Package | Invariants Checked | Status |
| --- | --- | --- | --- |
| `FuzzParseAppPassword` | `internal/auth` | No panics; valid parses obey fixed base62 lengths & CRC32 checksum; malformed tokens rejected without DB access | Implemented |
| `FuzzParseOAuthCredentials` | `internal/auth` | `ParseOAuthAccessToken`, `ParseOAuthRefreshToken`, `NormalizeTokenPathPrefix` never panic, never cross-accept prefixes, and never accept traversal/NUL | Planned |
| `FuzzDestinationValidation` | `internal/dav` | `Destination` validation + path-only rewrite never panics, rejects cross-origin/userinfo/traversal/`.davd-tmp`, always outputs NFC path under `/dav` | Implemented |
| `FuzzReadPropfind` | `internal/dav/webdav` | XML decoding never panics or loops on hostile XML / namespaces | Implemented |
| `FuzzReadProppatch` | `internal/dav/webdav` | XML decoding never panics on mixed-content / malformed `propertyupdate` | Implemented |
| `FuzzReadLockInfo` | `internal/dav/webdav` | XML decoding never panics on malformed `lockinfo` / `owner` XML | Implemented |
| `FuzzParseIfHeader` | `internal/dav/webdav` | `If` header tokenizer/parser never panics on arbitrary syntax, brackets, ETags, or `Not` chains | Implemented |
| `FuzzParseLockHeaders` | `internal/dav/webdav` | `parseTimeout` and `parseDepth` never panic; accepted `Timeout` values are positive and bounded; `Depth` maps only to `0`, `1`, infinity, or invalid | Planned |
| `FuzzPathNormalization` | `internal/storage` | Every accepted `cleanRelPath` output is NFC, relative, NUL-free, and free of `..` and `.davd-tmp` | Implemented |
| `FuzzTrustedProxyHeaders` | `internal/server` | `resolveXFF`, `parseXFFToken`, and `isForwardedHTTPS` never panic; malformed `X-Forwarded-For` fails closed; untrusted IPs never leak through trusted hops | Planned |
| `FuzzParseConfig` | `internal/config` | `config.Parse` and `ParseByteSize` never panic on arbitrary YAML/byte-size inputs | Planned |

When a fuzz run discovers a failing input, commit the minimized regression seed under `testdata/fuzz/<FuzzName>/` (or add an explicit unit test case) together with the fix.

---

## 6. Per-Subsystem Required Test Matrix

This matrix lists the behaviors each package's tests MUST cover. A behavior that is specified in the linked spec but not yet tested is a gap to be tracked as an issue, not silently dropped from this table.

| Package | Core Behaviors Verified | Authoritative Spec |
| --- | --- | --- |
| `internal/auth` | OIDC discovery/PKCE/nonce/`auth_time` step-up, JWKS 1-min unknown-`kid` rate limit, OAuth broker (RFC 9728/8414, DCR, PKCE, code replay revocation, refresh rotation + grace + reuse revocation), App Password CRC32/HMAC/cache/`auth_epoch`, hourly revalidation & 24 h fail-closed staleness, portal CSRF/CSP/`__Host-` cookies, vault creation & double-sweep deletion, auth-failure rate limits (credential-less `401` excluded) | [AUTH.md](./AUTH.md) |
| `internal/authz` | Immutable `(issuer, sub)` user IDs, `required_group` gate, cross-user storage isolation, share group ACL precedence (`write` > `read`, `read_only` downgrade), `path_prefix` segment boundaries & filtered ancestor views, end-to-end WebDAV quota enforcement | [AUTH.md](./AUTH.md), [WEBDAV.md](./WEBDAV.md) |
| `internal/dav` + `webdav` | All RFC 4918 Class 1 & 2 methods, `POST` `405`, `PUT` staged commit/abort/`If-Match`/`If-None-Match`/early `507`, `PROPFIND` finite-depth `403` + gzip, `Destination` validation/rewrite, `Overwrite` defaults, 100k `COPY` cap + `RemoveCreatedTree`, cross-mount `MOVE` + `207`, per-root lock isolation/caps/principal ownership/cross-root `Confirm`, vault-root `403` guards, GET XSS headers | [WEBDAV.md](./WEBDAV.md) |
| `internal/storage` | `os.Root` confinement, `O_NOFOLLOW` symlink refusal & `DT_UNKNOWN` hiding, `.davd-tmp` isolation & orphan cleanup, NFC normalization, atomic `PUT` commit & abort safety, `user.davd.props` xattr round-trip & `3 KiB` `507`, `QuotaManager` reservations/mid-stream `Grow`/concurrent overwrite settlement/`1%` floor, reconciliation, 30-day retention purge, `davd.format`, `davd.lock` | [STORAGE.md](./STORAGE.md) |
| `internal/store` | SQLite WAL concurrency under `-race`, coalesced counter flush, `auth_epoch` triggers, OAuth atomic code redemption & refresh rotation, open modes (`Bootstrap`/`Strict`/`Inspect`/`Migrate`/`Raw`), migration idempotency, `VACUUM INTO` backup | [UPGRADES.md](./UPGRADES.md), [AUTH.md](./AUTH.md) |
| `internal/server` | `TrustedProxy` CIDR + IPv4-mapped IPv6 + Unix peer + right-to-left XFF + proxy auth-header stripping, `RequireHTTPS`, `BodyInactivityTimeout` + keep-alive clearing + `sendfile`, per-principal concurrency cap, local-only `/healthz`/`/readyz`, `/metrics` isolation & bounded cardinality, graceful `SIGTERM` drain, access log redaction | [DEPLOYMENT.md](./DEPLOYMENT.md), [OBSERVABILITY.md](./OBSERVABILITY.md) |
| `internal/config` | Strict YAML `KnownFields(true)`, single-document rule, required keys, `https://` URLs, `trusted_proxies` & `listen` rules, `metrics_listen != listen`, byte-size parsing/overflow, share validation, `OIDCConfig.LogValue` redaction | [DEPLOYMENT.md](./DEPLOYMENT.md) |
| `internal/ui` | HTML escaping of user-supplied vault/token/client names, zero-JS consent/vault/account rendering, static CSS serving, `FormatBytes` | [AUTH.md](./AUTH.md) |
| `internal/audit` | `audit=true` & `event` tagging, `INFO` vs `WARN` levels, automatic `request_id`/`client_ip` HTTP correlation | [OBSERVABILITY.md](./OBSERVABILITY.md) |
| `cmd/davd` | CLI flag/exit-code contracts (`0`/`1`/`2`/`3`), `davd version`, `davd healthcheck [--ready]` (TCP + Unix), `davd admin` subcommands & `davd.lock` enforcement, full upgrade matrix (`v ∈ [1, target-1]`) & backup/restore round-trip, production-wired HTTP authorization matrix (`no auth`, `disallowed auth`, `allowed auth`) with `chi.Walk` route exhaustiveness | [UPGRADES.md](./UPGRADES.md), [OBSERVABILITY.md](./OBSERVABILITY.md), [DEPLOYMENT.md](./DEPLOYMENT.md), [AUTH.md](./AUTH.md) |

---

## 7. End-to-End Integration & Pre-Release Verification

### 7.1 Automated Proxy & Client Integration (Target CI Job)

This is the highest-priority planned job: `litmus` exercises only the Caddy dev proxy, so the shipped [deploy/nginx.conf](../deploy/nginx.conf) currently has **no** automated coverage, and proxy buffering and forwarded-header handling are security-relevant. In addition to `litmus`, an automated integration job should validate production-equivalent flows behind **both** shipped reverse-proxy configs ([deploy/Caddyfile](../deploy/Caddyfile) and [deploy/nginx.conf](../deploy/nginx.conf)):

1. **`rclone` (`webdav` backend)**: Sync a multi-file/multi-directory tree (including spaces and Unicode NFC/NFD names) into a vault, verify round-trip checksums, rename, and delete.
2. **Streaming & `Expect: 100-continue` (`curl`)**: Verify early `507`/`401` rejection before body upload where the proxy supports it, and verify multi-hundred-MiB `PUT`/`GET` streams without proxy disk buffering.
3. **Surface isolation**: Confirm external `https://<public_url>/healthz` and `/readyz` return `404` while container `davd healthcheck --ready` exits `0`.
4. **Backup → migrate → restore drill**: Execute `davd admin backup`, apply a schema/config change, run `davd admin restore`, and verify integrity + credential validity.
5. **Header spoofing through the proxy**: Client-supplied `X-Forwarded-For`, `X-Forwarded-Proto`, `Forwarded`, and `X-Real-IP` are overwritten or stripped by each shipped proxy config, so `davd` logs and rate-limits on the real client IP.

### 7.2 Pre-Release Real-Client & IdP Matrix

Before cutting a minor or major release (`vX.Y.0`), verify against a real TLS-proxied deployment:

| Target | Scenarios Verified |
| --- | --- |
| **Pocket ID (primary OIDC IdP, [AUTH.md](./AUTH.md) §7.1)** | Interactive PKCE login, step-up `max_age=600` + `auth_time`, `groups` scope/claim & share access, OAuth vault consent flow, hourly refresh-token revalidation with rotation, immediate disable upon `invalid_grant` (user disabled/deleted) and `access_denied` (removed from Allowed User Groups), and signing-key rotation (`pocket-id key-rotate`) |
| **Secondary OIDC IdP (e.g. authentik)** | Interactive PKCE login, step-up + `auth_time`, `groups` claim mapping, refresh revalidation and disable on user deactivation—confirms `davd` relies only on standard OIDC behavior |
| **macOS Finder** | Mount vault URL with App Password, upload large file (chunked + `X-Expected-Entity-Length`), edit/overwrite (`PUT`+`LOCK`+`PUT`+`UNLOCK`), rename, delete, NFD filename normalization, `._*` AppleDouble preservation |
| **Windows Explorer / WebClient** | Mount vault URL, copy/move/edit files, `PROPPATCH` of `Win32*` timestamps persisted via xattrs |
| **Cyberduck / GNOME Files / KDE Dolphin** | Mount `/dav/` with vault-scoped token (verifying filtered ancestor navigation), browse large folder (`PROPFIND` + gzip), download active MIME file (verifying `Content-Disposition: attachment` in browser) |

---

## 8. Test Authoring Conventions & Local Commands

### 8.1 Authoring Rules

- Use `t.TempDir()`, `t.Context()`, `t.Setenv()`, and `t.Helper()` (enforced by `usetesting` and `thelper`).
- Prefer table-driven tests with descriptive subtest names for validation, error-mapping, and authorization matrices.
- Test **behavior and failure modes** (concurrency races, boundary conditions, security denials, crash/abort recovery); avoid tests that restate implementation internals or test trivial getters/constants.
- Guard expensive load/10k-entry tests with `if testing.Short() { t.Skip(...) }` so `go test -short ./...` stays fast during iterative development while full CI always runs them.
- Never swallow cleanup errors silently in tests where resource leaks (unclosed files, unclosed SQLite connections, leaked goroutines) would hide bugs. `errcheck` is disabled for `_test.go` (§2.1), so check `Close`/`Shutdown` errors in `t.Cleanup` explicitly where they matter.
- Packages that start background goroutines (revalidator, audit relay, quota/counter flushers, servers) use `goleak.VerifyTestMain` (currently `internal/auth`, `internal/authz`, `internal/dav`, `internal/server`, `internal/storage`, `internal/store`, and `cmd/davd`), with narrowly scoped `IgnoreTopFunction` entries for known third-party goroutines.
- Do not use `time.Sleep` to order goroutines (Invariant 1). Synchronize on channels or test hooks; poll only for externally observable conditions, always with a deadline.
- Timing and allocation assertions belong in the non-race `perf` job, never in `-race` runs (§4.2).

### 8.2 Local Developer Commands

```sh
# Fast targeted iteration
go test -race -count=1 ./internal/dav/...

# Full local test suite (matches CI)
go test -race -shuffle=on -count=1 ./...
go test -tags davdtest -race -shuffle=on -count=1 ./cmd/davd/...

# Linux syscall assertions (requires strace; Linux only)
DAVD_REQUIRE_STRACE=1 go test -race -count=1 ./internal/dav/...

# Full-stack HTTP authorization matrix (matches the CI authz-matrix job)
go test -race -shuffle=on -count=1 -v -run '^TestAuthorizationMatrix' ./cmd/davd/

# Non-race performance assertions (matches the CI perf job)
go test -count=1 -v -run '^(TestPropfind10kP99Latency|TestConcurrentLargeTransfersMemoryFlatness)$' ./internal/dav/

# Release-binary stub check
scripts/check-no-davdtest.sh /tmp/davd

# Syscall assertions from macOS (syscall_linux_test.go is not compiled on macOS)
docker run --rm --cap-add SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/src -w /src "golang:$(go env GOVERSION | sed 's/^go//')" \
  sh -c 'apt-get update -qq && apt-get install -y -qq strace && DAVD_REQUIRE_STRACE=1 go test -race -count=1 ./internal/dav/'

# Linting (default + davdtest)
golangci-lint run ./...
golangci-lint run --build-tags=davdtest ./cmd/davd/...

# RFC 4918 litmus conformance behind Caddy TLS proxy
docker compose -f deploy/docker-compose.dev.yml --profile litmus run --rm --build litmus

# Fuzz smoke run on a single target
go test -run '^$' -fuzz '^FuzzParseIfHeader$' -fuzztime 30s ./internal/dav/webdav

# Benchmarks: compare base vs change with benchstat
go install golang.org/x/perf/cmd/benchstat@latest
go test -run '^$' -bench . -benchmem -count=10 ./internal/dav ./internal/auth > /tmp/old.txt  # on main
go test -run '^$' -bench . -benchmem -count=10 ./internal/dav ./internal/auth > /tmp/new.txt  # on your branch
benchstat /tmp/old.txt /tmp/new.txt
```
