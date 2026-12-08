# netsniff — Design

`netsniff` is a standalone Go CLI that takes one target URL and answers, in a single
run: *what is this thing, what is it made of, and what is wrong with it?*

```
host/url ──► DNS + subdomains ──► liveness ──► page content
                                          └──► endpoints, tech, TLS, auth
                                                   │
                                     ┌─────────────┴─────────────┐
                                     ▼                           ▼
                                  ASSETS                      FINDINGS
                            (what exists)                (what is wrong)
```

Assets and findings are **separate output streams**. Assets are facts. Findings
are judgements, and every judgement carries severity *and* confidence.

---

## 1. The one rule: fetch once, fan out many

This is the whole performance story. A naive scanner issues one request per
check — liveness, then headers, then title, then tech, then body, then TLS.
Six round trips per endpoint, all fetching the same bytes.

`netsniff` issues **one** request and hands the in-memory result to every detector.

```go
type Response struct {
    Fetched   time.Time
    Status    int
    Headers   http.Header
    Body      []byte      // capped at --max-body
    Truncated bool
    TLS       *TLSInfo    // captured during the same handshake
    Chain     []string    // redirect chain
    Duration  time.Duration
}
```

Consequence: adding a detector costs **zero** network I/O.

Corollary — the hot path is not for other people's schedulers. `subfinder`,
`httpx` and `katana` each bring their own connection pool, rate limiter and
retry policy. Embedding them means two schedulers fighting over one target and
no shared connections between their work and ours.

| Layer | Implementation |
|---|---|
| DNS | `github.com/miekg/dns`, own resolver pool |
| HTTP | `net/http` + custom `Transport`, shared conn pool, HTTP/2 |
| TLS | `crypto/tls` on the same handshake — free |
| CDN/WAF | `projectdiscovery/cdncheck` (embedded, light) |
| JS mining | `BishopFox/jsluice` (embedded, tree-sitter) |
| Passive enum | own source adapters + optional subfinder |

Core binary target: **< 25 MB**, no headless browser, no `libpcap`, no root.

---

## 2. Package layout

Package-by-feature. Each package is a deep module: narrow public surface, no
leaking internals.

```
cmd/netsniff/            thin main: wiring only, zero logic
internal/
  asset/              domain: Host, Endpoint, Response, TLSInfo, Graph
  finding/            domain: Finding, Severity, Confidence, Evidence, fingerprint
  scope/              scope gate: target parsing, wildcard policy, in/out of scope
  dns/                resolver pool, bulk resolve, CNAME chains
  fetch/              single-fetch HTTP client, shared transport, per-host limits
  detect/             free detectors (pure functions over Response)
  probe/              paid probes (cost a request; gated by level)
  engine/             pipeline orchestration, bounded fan-out
  report/             JSONL / text writers, severity sorting
  cli/                flag parsing, validation, run wiring
```

Dependency direction is strictly inward:

```
cli ──► engine ──► {dns, fetch, detect, probe, report} ──► {asset, finding}
```

Rules enforced by this layout:

- `asset` and `finding` never do I/O. Pure data + invariants.
- Detectors never do I/O. If it needs a request, it is a `Probe`.
- No package deep-imports another package's internals (Go enforces this).
- `cmd/netsniff/main.go` is ~15 lines.

---

## 3. The detector / probe split

The single most important boundary in the codebase.

```go
// Detector is a pure function over an already-fetched response.
// Never performs I/O. Adding one costs no network traffic.
type Detector interface {
    ID() string
    Eval(*asset.Snapshot) []finding.Finding
}

// Probe costs a network request, gated by --level and the rate limiter.
type Probe interface {
    ID() string
    Level() Level
    Run(context.Context, *asset.Snapshot, *fetch.Client) ([]finding.Finding, error)
}
```

Free `Detector`s (the bulk of the value): missing/weak HSTS, CSP absence or
`unsafe-inline`, `X-Content-Type-Options`, `Referrer-Policy`, cookie flags,
CORS wildcard with credentials, `Server`/`X-Powered-By` version disclosure,
TLS version + expiry + self-signed, secrets in JS, HTML comment leakage,
SPF/DMARC absence, takeover fingerprints.

Paid `Probe`s (opt-in): `/.git/config`, `/.env`, `robots.txt`, `sitemap.xml`,
source maps, admin panels, content discovery.

Getting this split wrong is how tools end up making forty requests per host.

---

## 4. Concurrency model

**Bounded fan-out, never unbounded spawn.** 100k endpoints with `go func()` is an
OOM. Everything goes through one helper:

```go
func Fanout[T any](ctx context.Context, workers int,
    in <-chan T, fn func(context.Context, T) error) error {

    g, ctx := errgroup.WithContext(ctx)
    g.SetLimit(workers)
    for {
        select {
        case <-ctx.Done():
            return g.Wait()
        case item, ok := <-in:
            if !ok {
                return g.Wait()
            }
            g.Go(func() error { return fn(ctx, item) })
        }
    }
}
```

**Per-host budgets.** A single global semaphore lets one dead host stall the run.
Each host gets its own `rate.Limiter` and its own deadline; hosts fully
parallelise against each other.

**Single-owner state.** No mutex around a giant asset map. One collector
goroutine owns the graph and reads from a channel. No lock contention, no torn
reads, `-race` clean by construction.

**Adaptive throttle.** Sustained `429`/`503`/timeout traffic halves the host's
limiter; clean minutes recover it gradually. Static rate limits get you banned.

Worker counts (I/O-bound — `GOMAXPROCS` is irrelevant here):

| Stage | Workers | Why |
|---|---|---|
| DNS | 250 | pure network wait, biggest absolute win |
| Passive sources | 1 per source | independent APIs, just merge |
| HTTP fetch | 50/host | rate-limited by design |
| Detectors | `GOMAXPROCS` | pure CPU over in-memory bytes |

Every operation takes a `context.Context`. Ctrl-C tears down cleanly.

---

## 5. Findings model

Severity and confidence are **orthogonal axes**. Collapsing them into one number
is how scanners generate noise nobody trusts.

- Missing HSTS → high confidence, low severity.
- Possible takeover → high severity, medium confidence.

```go
type Severity uint8   // Info < Low < Medium < High < Critical
type Confidence uint8 // Tentative < Firm < Confirmed

type Finding struct {
    ID          string     // deterministic: sha256(detector + asset + evidence key)
    DetectorID  string
    Title       string
    Asset       AssetRef
    Severity    Severity
    Confidence  Confidence
    Evidence    Evidence   // typed, not map[string]any
    Remediation string
    Refs        []string
}
```

`Evidence` is a sealed interface with concrete payloads per detector family, so
illegal states stay unrepresentable and JSON output stays predictable.

Deterministic `ID` is what makes repeated runs usable: `--baseline` gives
`new` / `still-present` / `fixed` per finding. That turns a scanner into a
monitoring tool.

**Redaction is mandatory.** Secrets are emitted masked (`AKIA…7F2Q`); the raw
value is never written to disk without `--show-secrets`.

---

## 6. Pipeline

Cost classes gate everything. `--level` selects how loud the run is.

| # | Phase | Network cost | Concurrency |
|---|---|---|---|
| 0 | Scope gate — parse target, wildcard probe, authorize | none | — |
| 1 | Passive — CT logs, subfinder sources, wayback, urlscan | cheap | 1/source |
| 2 | DNS — A/AAAA/CNAME/MX/TXT/NS/SOA, chain, wildcard filter | cheap | 250 |
| 3 | Liveness — scheme discover, redirect chain, TLS, headers, capped body | **main budget** | 50/host |
| 4 | Mine — links, forms, JS, jsluice URLs+secrets, robots, sitemap | none | CPU |
| 5 | Detect — all free detectors over every endpoint | none | CPU |
| 6 | Probe — exposed files, content discovery (opt-in) | expensive | rate-limited |
| 7 | Report — dedupe, sort, JSONL + text | none | — |

Ordering is deliberate: gather as many assets as possible *before* spending
requests on any of them.

---

## 7. Scope gate

Recon tools are one typo away from scanning something they shouldn't. Phase 0 is
not optional:

- Reject targets that resolve to private/loopback/link-local space unless
  `--allow-private`.
- Detect wildcard DNS (`*.example.com` answering everything) and filter false
  subdomains — a classic source of garbage.
- `--authorize FILE` asserts written permission; the run records it.
- `--dry-run` prints the resolved plan and exits without touching the network.

---

## 8. CLI

```bash
netsniff scan example.com                    # full pipeline
netsniff scan https://app.example.com --level 2
netsniff scan example.com --json -o out.jsonl
netsniff scan example.com --passive           # passive + DNS only
```

Exit codes: `0` success, `1` runtime error, `2` usage error, `3` findings at or
above `--fail-on` severity.

---

## 9. Testing strategy

| Layer | Approach |
|---|---|
| `asset`, `finding` | pure table tests, no I/O |
| `detect` | golden fixtures: `Response` in, expected findings out — the highest-value tests in the repo |
| `probe` | `httptest.Server` |
| `dns`, `fetch` | `httptest` + injectable resolver |
| `engine` | fake detectors; assert ordering, cancellation, no goroutine leaks |

Detector fixtures live in `internal/detect/testdata/*.json` so a real-world
response can be captured once and replayed forever. Every detector needs at
least one positive and one negative fixture.

---

## 10. Non-goals

- Not an exploitation framework. No payloads, no shells, no auth bypass attempts.
- Not a port scanner. Connectivity check only.
- Not headless-first. JS rendering is an explicit opt-in, not a core dependency.
- No telemetry, no phoning home, no auto-update beacons.
