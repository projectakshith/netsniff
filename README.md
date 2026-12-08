# netsniff

netsniff inventories a web target, shows security observations with evidence, and lets you compare what changed between runs.

## Run a scan

```sh
go run ./cmd/netsniff https://example.com
go run ./cmd/netsniff -json https://example.com > current.json
```

The terminal shows the target HTTP result and each completed stage as soon as they are ready, while other stages continue. The overview leads with a server details box, API candidates, and a subdomain preview. It also shows coverage and up to three findings of medium severity or higher. API candidates come from observed paths and response content types. The overview separates these from other routes. Static resources are counted in the overview and listed under `[7] assets`. Press Enter to finish or choose a section to open its details. Use `-interactive=false -assets -evidence` for expanded text without prompts. The scan queries public certificate indexes by default and verifies discovered names with DNS. Use `-subdomains=false` to skip those indexes. Discovered subdomains are DNS inventory. HTTP observations cover the target and its selected endpoints.

Pass `-subfinder` to try an installed Subfinder when certificate discovery is incomplete. Once crt.sh fails, Cert Spotter and Subfinder run in parallel. Subfinder uses your existing provider configuration and excludes crt.sh and Cert Spotter. Findings from each successful source are merged and checked with DNS.

Each scan saves a private `report.json` under `./netsniff-runs/<host>/<run>/`. The CLI prints the path in text mode. Pass `-out-dir` to choose a different root or `-save=false` to skip saving. The report includes findings and evidence, DNS records, discovery provenance, stage timings, and an outcome for every selected or skipped HTTP endpoint. Fetched results include status, timing, TLS, redirects, and a SHA-256 digest of the captured body bytes. Add `-save-raw` to store captured response headers and body bytes in a `responses/` subfolder linked by `raw_file`, relative to the saved report. Each response metadata file points to a sibling body file with a content-type extension such as `.html`, `.js`, or `.png`. Unknown or encoded content uses `.bin`. Files contain the bytes retained by the scanner, and the metadata records whether the body was truncated. Raw archives may contain sensitive data. Inspect failed and skipped counts before treating a report as complete. The report can contain target URLs and site metadata, so review it before sharing.

## Compare two runs

```sh
go run ./cmd/netsniff compare previous.json current.json
```

Use reports for the same target. The comparison shows added and previously observed hosts, endpoints, and findings, plus changes in DNS, the target page's status, and TLS metadata. A missing observation is not proof of remediation.

## Inspect a browser capture

Export a HAR from a browser session you control, then run:

```sh
go run ./cmd/netsniff har session.har > browser-inventory.json
```

This runs offline and summarizes hosts, methods, status counts, content types, and slow routes. It leaves out URL credentials, query strings, fragments, cookies, headers, and bodies. Route paths and content types still appear and may contain sensitive data.


To read a directory recursively and include every field present in the exports:

```sh
go run ./cmd/netsniff har -details ./captures > sessions.json
```

Detailed mode includes the original session data, including headers, cookies, bodies, page timings, and browser-specific fields when present. Keep that output private. Omit `-details` to get summaries for each file. Directory results keep each capture separate and identify any files that failed to parse.
