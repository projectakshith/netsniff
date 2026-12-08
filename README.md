# netsniff

netsniff inventories a web target, shows security observations with evidence, and lets you compare what changed between runs.

## Run a scan

```sh
go run ./cmd/netsniff https://example.com
go run ./cmd/netsniff -json https://example.com > current.json
```

The terminal shows live progress for HTTP, TLS, DNS, and subdomain discovery. After the scan, enter a section number to view findings, hosts and DNS, endpoints, HTTP and TLS, or coverage. Use `-interactive=false` to print a one-shot report, or combine it with `-assets -evidence` to print expanded text directly. In the findings section, choose a finding number to open its evidence and remediation. The scan queries public certificate indexes by default and verifies discovered names with DNS. Use `-subdomains=false` to skip those indexes. Discovered subdomains are DNS inventory. HTTP observations cover the target and its selected endpoints.

Scans automatically save a private JSON report under the user configuration directory, in `netsniff/scans`. The CLI prints its path in text mode. Use `-save=false` to skip saving. The report includes findings and evidence, DNS records, discovery provenance, stage timings, and an outcome for every selected or skipped HTTP endpoint. Fetched results include status, timing, TLS, redirects, and a SHA-256 digest of the captured body bytes. Add `-save-raw` to store captured response headers and body bytes in separate private JSON files linked by `raw_file`, relative to the saved report. Bodies are base64 encoded and limited to the bytes retained by the scanner. Raw archives may contain sensitive data. Inspect failed and skipped counts before treating a report as complete. The report can contain target URLs and site metadata, so review it before sharing.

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
