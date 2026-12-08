# netsniff

## fast recon of a site’s exposed surface from one URL

netsniff is a Go CLI that runs HTTP, DNS, and subdomain discovery in parallel. It shows results as each stage finishes, so you can see HTTP and DNS results while discovery is still running. Each scan saves an inventory of hosts, routes, and static files, plus evidence-backed security observations, in a JSON report you can compare across runs.

In [live tests](#live-verification), DNS results appeared in about half a second and the first HTTP result appeared within 1.2 seconds.

## quick start

```sh
go build -o ./bin/netsniff ./cmd/netsniff
./bin/netsniff https://example.com
```

Use a Go toolchain compatible with [go.mod](go.mod). The CLI shows the target's HTTP status, DNS results, and crawl totals as they become ready. The overview puts server details, API candidates, routes, and subdomains up front. Enter a section number to expand its table or press Enter to finish. Static files have a separate view under `[7] assets`.

```sh
./bin/netsniff -subfinder -save-raw https://example.com
./bin/netsniff -json -save=false https://example.com > current.json
```

| option | effect |
|---|---|
| `-subfinder` | Use an installed Subfinder and its configured sources if crt.sh fails. |
| `-save-raw` | Write captured response headers and bodies alongside the report. |
| `-out-dir <dir>` | Choose where scans are saved. The default is `./netsniff-runs`. |
| `-concurrency <n>` | Cap simultaneous follow-up requests. The default is 8. |
| `-max-pages <n>` | Cap fetched endpoints discovered from the target page. The default is 50. |
| `-interactive=false -assets -evidence` | Print expanded text without prompting for a section. |

## what a scan covers

- **HTTP and TLS.** The target and selected same-host links yield status codes, timings, redirects, certificate details, and response metadata. A bounded worker pool fetches follow-up URLs. Each response is shared by all applicable detectors.
- **DNS and subdomains.** Target DNS and public certificate-log discovery run alongside HTTP. Netsniff checks discovered names for DNS addresses. Hostname discovery and HTTP coverage are reported separately.
- **API candidates.** The CLI identifies likely API routes from observed paths and content types, with separate tables for API documentation, other routes, and static assets. A HAR export can add browser-observed routes for a separate offline review.
- **Security observations.** Checks cover HTTP headers, cookies, CORS, TLS, DNS policy, and other signals found in captured responses. Findings include severity, confidence, and the evidence that triggered them.

Discovery starts with crt.sh. If it fails, Cert Spotter and the optional Subfinder fallback run in parallel. Subfinder excludes those two certificate services and uses the other sources in your Subfinder configuration. A provider can return several pages of names before rate-limiting the next page. Netsniff keeps those names and marks discovery as partial. When providers return no results because of errors, the CLI shows discovery as unavailable. Use `-subdomains=false` to skip public certificate discovery.

## saved runs

```text
netsniff-runs/
  <hostname>/
    <timestamp>-<run-id>/
      report.json
      responses/    # with -save-raw
```

The report includes provider outcomes, stage timings, and an entry for each observed HTTP endpoint with its fetched, failed, or skipped status. For fetched responses it records the body size and SHA-256 of the captured bytes. With `-save-raw`, the `raw_file` field links to a metadata file under `responses/`. That file points to a sibling body file such as `.html`, `.js`, or `.png` and records whether the capture was truncated. Keep raw archives private if they contain credentials or other sensitive data.

Use `compare` with two JSON reports for the same target.

```sh
./bin/netsniff compare previous.json current.json
```

The diff shows changes in hosts, routes, findings, DNS, HTTP status, and TLS. A finding missing from a later scan is labeled *no longer observed*. Review coverage before deciding whether it was fixed.

## browser captures

Export a HAR from a browser session you control. Netsniff reads it offline and summarizes hosts, HTTP methods, status counts, content types, and slow routes.

```sh
./bin/netsniff har session.har > browser-inventory.json
./bin/netsniff har -details ./captures > sessions.json
```

A directory is scanned recursively for `.har` files, with results and parse failures recorded per file. Summary mode omits headers, cookies, bodies, URL credentials, and query strings. Detailed mode preserves the original session fields and may contain sensitive data.

## live verification

These were live terminal runs with Subfinder fallback and raw capture enabled, four HTTP workers, and a limit of eight follow-up endpoints. Times are from CLI launch to the moment each result appeared.

| target | DNS shown | target HTTP shown | crawl finished | discovery finished |
|---|---:|---:|---:|---:|
| `go.dev` | 0.53 s | 1.20 s | 5.13 s | 19.52 s |
| `kubernetes.io` | 0.53 s | 0.65 s | 0.88 s | 19.55 s |

Both crawls fetched nine responses with zero fetch failures. Kubernetes kept 41 names and resolved all 41 even though discovery was partial. On that go.dev run the discovery providers returned no usable names. The time difference shows why the CLI publishes ready results before the final report.

Earlier live runs also exposed two bugs now covered by regression tests. Kubernetes went from one endpoint to 66 discovered after the scanner learned to parse unquoted HTML links. The Python.org scan now displays the blocked redirect destination, `https://www.python.org/`. Saved response files were checked against their recorded hashes.

```sh
go test -race ./...
go vet ./...
```
