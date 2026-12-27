# libs/hostkit

Shared leaf module for the host-agent stack: small, dependency-free
contracts that more than one app (or subsystem) needs. Shared via
`go.work` + `replace`, one Go module, `go.sum` stays empty.

## Package map

| Package  | Owns |
|----------|------|
| `envx`   | Env-knob getters: the lenient family (`String`, `Bool`, `Int`, `Duration`, `List`, `ModeEnv`, plus pure `SplitCommaList`/`ParseCommaSet`) in `envx.go`, the strict family (`Getenv*`, `Gate`) in `strict.go`, and the `*Knob`/`Apply` table constructors in `knobs.go`. Owns the `Warnf` diagnostic sink and its atomic rebind (`SetWarnf`). |
| `envdoc` | The shared AST scanner behind each app's env-coverage test: `ScanTree` walks a module root collecting every env-var name its sources can read (`envdoc.go` tree walk, `range.go` range/scope/key resolution, `resolve.go` envx helpers & consts, `contract.go` contract checks, `coverage.go` coverage assertions, `knob.go` knob table extraction). |
| `concourseauth` | Dual-mode Concourse ATC auth (`TokenSource` with `/sky/issuer/token` + `/sky/token` fallback, cancel-aware `ledger.Singleflight` refresh, basic-auth latch) and `ParseLocalUsers` credential parser (`concourseauth.go`, `localusers.go`). |
| `releaseglob` | Shared test helper verifying each app's `release-<app>.yml` (`paths:` + `with.lib_paths`) and `ci.yml` (`cidetect`, `ko-detect`, `govulncheck`) stay in lockstep with `GOWORK=off go list -deps ./cmd/...` (`releaseglob.go`, `archlayers.go`, `archlayers_yaml.go`, `cidetect.go`). |
| `logx`   | Named slog loggers: `logx.For(component)` resolves and caches `slog.Default().With("logger", name)` per call. |
| `timex`  | The `Clock` seam (`nowFn func() time.Time` with nil-safe `Now()`), the settable `Cell`, `Sleep`/`SleepContext`, and the monotonic loop heartbeat registry `Liveness` (`liveness.go`), shared by every sweep/subsystem. |
| `nodecond` | The single source of truth for NodeCondition names written by the agent and consumed by the controller — 102 condition name constants plus 2 coordination annotation constants; `condCatalog` has 106 entries with 96 `heartbeatSwept: true` (95 latch-backed + `ReadonlyFilesystem`, plus 4 foreign storm-gate names pinned by `nodecond_test.go` and the host-agent's `latchdefs.CondDefs`/`conditionOrder`); untyped strings so no k8s import. Also owns the coordination-annotation helpers (`KuredLockAnno`, `ParseAnnoTime`, `EvaluateCoordAnnos` in `coord.go`) and the off-node `NodeHealthReport` wire contract (`health_report.go`). |
| `fsx`    | Atomic file writer (`WriteFile`/`Promote`): same-dir staging → fsync → chmod → rename → optional dir fsync, plus the `WriteFileAtomic*` convenience family with the EBUSY/EXDEV bind-mount fallback (`stat_unix.go`/`stat_other.go` split), streaming `CopyFileAtomic`/`CopyFileAtomicWith` + relative-symlink `InstallMultiCall` (`multicall.go`), `WalkBytesBounded` (`walk.go`), and the small read/stat helpers (`ReadTrimmed`, `ReadUintFile`, `TouchIfDue`, `HostSidePath`, `ShellQuote`, `FileStatKey`). |
| `ledger` | The time/count-keyed bookkeeping ledgers: `CooldownSet` (mutex-guarded last-action stamps, with `Len`/`Clear`), `FirstSeenLedger`, `StreakLedger`, `SeenSet` — ported verbatim from the controller's `platform/state`, which now aliases them. `GaugeLedger` stays app-side (typed on `*prometheus.GaugeVec`). Also owns bounds helpers (`bounds.go`), `Singleflight`/`SweepMemo`/`KeyedMemo` (`memo.go`), and concurrent/timed sets (`concurrent.go`). |
| `httpx`  | Bind-then-serve lifecycle for probe/metrics endpoints (`New` binds synchronously, idempotent `Serve`, `Shutdown` with a drain budget, `WebhookOpts` bounded listener preset, `Timeout` per-route wrapper, `PooledTransport` + `SameOrigin` + `NewSameOriginClient` / `SameOriginRedirectPolicy`, context-preserving `StripURLError`, boundary-safe `ContainsHTTPCodeToken`/`IsRateLimitMessage`, `DrainAndClose`/`ReadBounded` body helpers in `body.go`, forensic/URL/HMAC/SSRF helpers in `forensic.go` and `validate.go`, rate limiting in `ratelimit.go`, trusted-proxy `ClientIPResolver`/`ParseTrustedProxyCIDRs` in `clientip.go`, and probe helpers in `probe.go`). Handler — including any promhttp mux — is injected by the caller; `httpx/pprofx` is the opt-in pprof registration subpackage (kept separate so `net/http/pprof`'s `DefaultServeMux` side effect only lands where wanted). |
| `poolx`  | Generic bounded panic-safe worker pool (`ForEachBounded[T, R]`, `RunBounded`) with worker-count clamping, `ctx.Err()` slot filling, `debug.Stack()` panic recovery (`*PanicError`), and deterministic index-slotted `[]ItemResult[R]` output. |
| `k8sname` | DNS-1123 63-byte label (`SanitizeLabel`, `SanitizeLabelRaw`, `DNSLabelWithHash`, `TruncateLabel`, `TruncateLabelWithHash`, `TruncateLabelWithSuffix`) and 253-byte subdomain (`SanitizeSubdomain`, `TruncateSubdomain`, `EventName`) sanitizers with deterministic 8-hex SHA-256 collision-avoidance suffixes (`ShortHash8`) and `IsValidDNS1123*` validators. |
| `fenceprobe` | Compile-time **read-only** cloud/VPS/BMC fence-provider clients (`StatusLister`: `CheckAuth`, `ListInstances`, `GetPowerStatus` — zero power-mutation methods anywhere in the package) for `ContaboClient` (`contabo.go`, OAuth2 + single 401 refresh), `DatahubClient` (`datahub.go`, `tmcIsOff` fallback + IP-first resolution), `VirtualizorClient` (`virtualizor.go`, `listvs` validation, fail-closed status allowlist, TLS `--insecure` parser + warning), and `RedfishClient` (`redfish.go`, session login/cleanup + `ProbeReadiness`), plus bounded retry (`retry.go`), `HTTPError`/`HTTPStatus()`, non-retrying `DoJSON*NoRetry`, SSRF dialer helpers, and shared JSON/HTTP helpers (`common.go`). |

## The stdlib-only leaf invariant

This module is the bottom of the import graph: **Go stdlib only** — no
`apps/*`, no `libs/jinja`, no third-party modules. `go.mod` carries zero
requires and `go.sum` stays empty; the depguard rule
`hostkit-stdlib-only` in the repo-root `.golangci.yml` enforces the import
ban (nodecond stays string-typed for exactly this reason — it must not
import `k8s.io/api`).

Consequences:

- Anything that needs a third-party dep (prometheus client,
  controller-runtime, k8s.io) lives app-local; the app injects it into
  the hostkit seam instead (httpx handlers, timex Clock, envx Warnf).
- Anything that only one app consumes stays in that app's
  `internal/` until a second consumer appears — hostkit is the shared
  floor, not a dumping ground. Promote by porting the code verbatim
  (keep the WHY comments) and updating every callsite in the same
  change; consumer adoption inside an app may follow in a later wave
  only if the app-side shape is kept compiling (see the envx.Warnf
  note below).

## Concurrency contract

- **logx**: `For` is safe from any goroutine, including package-var
  initializers. Hot path is one `atomic.Pointer` load over an
  immutable copy-on-write snapshot; misses take a build mutex, copy
  the current snapshot and publish by pointer swap, so racing first
  builds of the same name still return the identical `*slog.Logger`.
  A `slog.SetDefault` swap invalidates the snapshot on the next call.
  Never mutate a captured logger to add attributes — take a new `For`.
- **envx**: `Warnf` is a plain func that dispatches through the
  `warnfHook` atomic pointer — one atomic load per call, race-free
  against concurrent getter traffic. `SetWarnf` is the ONLY rebind
  path (`SetWarnf(nil)` restores the slog default); there is no
  assignable var to write. `Gate`'s intent-like misspelling warning
  is once per key per process (a mutex-guarded table capped at 1024
  keys — overflow clears and warn-once restarts), safe under
  concurrent resolution.
