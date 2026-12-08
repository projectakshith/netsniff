package detect

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
	"golang.org/x/net/html"
)

// ContentDetector mines the fetched body for two different things:
//
//  1. Endpoints (links, script sources, form actions, API paths). These are
//     assets, not vulnerabilities, and the caller routes them to the graph so
//     the engine can decide what to fetch next.
//  2. Secret-shaped strings. These are findings.
//
// Both come from the body already in memory. This is the fetch-once payoff:
// one request yields the entire crawl surface of that page.
type ContentDetector struct{}

func (ContentDetector) ID() string                 { return "content.mine" }
func (ContentDetector) Category() finding.Category { return finding.CategoryContent }

// Inspect reports secrets only. Endpoint extraction is a separate concern
// (see ExtractEndpoints) because its output is assets, not findings --
// mixing them into one return value would force every caller to filter.
func (ContentDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil || len(resp.Body) == 0 {
		return nil
	}

	// Cap the scan: a 4 MiB body of minified JS is not worth the regex cost,
	// and real secrets live near the top or in fetched scripts.
	body := resp.Body
	const scanLimit = 1 << 20
	truncatedScan := false
	if len(body) > scanLimit {
		body = body[:scanLimit]
		truncatedScan = true
	}

	d := ContentDetector{}
	text := string(body)
	var out []finding.Finding

	for _, s := range secretPatterns {
		matches := s.re.FindAllString(text, s.maxPerPage)
		for _, m := range matches {
			redacted := redact(m)
			out = append(out, newFinding(d, snap,
				fmt.Sprintf("Possible %s in response body", s.name),
				s.severity, s.confidence,
				finding.TextEvidence{Match: redacted, Location: "body"},
				fmt.Sprintf("A string matching the %s pattern appears in the response. Values are redacted in this report; %s", s.name, s.detail),
			))
		}
	}

	if truncatedScan && len(out) == 0 {
		// Absence of findings in a truncated scan is not absence of secrets.
		out = append(out, newFinding(d, snap,
			"Body truncated before secret scan completed",
			finding.SeverityInfo, finding.ConfidenceConfirmed,
			finding.TextEvidence{Match: "scan-limit", Location: "body"},
			fmt.Sprintf("Only the first %d bytes were scanned; no secrets were found in that prefix, which does not mean the full response is clean.", scanLimit),
		))
	}

	return out
}

type secretPattern struct {
	name       string
	re         *regexp.Regexp
	severity   finding.Severity
	confidence finding.Confidence
	detail     string
	maxPerPage int
}

// Patterns favour precision over recall. A scanner that flags every 40-char
// hex string as an API key trains operators to ignore its secret findings,
// which is worse than missing one.
var secretPatterns = []secretPattern{
	{
		name: "AWS access key ID",
		// AKIA/ASIA followed by 16 uppercase alphanumerics.
		re:         regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		severity:   finding.SeverityCritical,
		confidence: finding.ConfidenceConfirmed,
		detail:     "AWS access keys grant API access; this one may be active. Check CloudTrail for use before rotating.",
		maxPerPage: 5,
	},
	{
		name:       "Google API key",
		re:         regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		severity:   finding.SeverityHigh,
		confidence: finding.ConfidenceConfirmed,
		detail:     "Google API keys are commonly left in client-side config and often lack referrer restrictions.",
		maxPerPage: 5,
	},
	{
		name:       "GitHub token",
		re:         regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,255}\b`),
		severity:   finding.SeverityCritical,
		confidence: finding.ConfidenceConfirmed,
		detail:     "A GitHub token in a client-visible response allows repository access at whatever scope the token holds.",
		maxPerPage: 5,
	},
	{
		name:       "Slack token",
		re:         regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}`),
		severity:   finding.SeverityCritical,
		confidence: finding.ConfidenceFirm,
		detail:     "Slack tokens allow reading workspace messages.",
		maxPerPage: 5,
	},
	{
		name:       "Stripe secret key",
		re:         regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{24,}\b`),
		severity:   finding.SeverityCritical,
		confidence: finding.ConfidenceConfirmed,
		detail:     "A live Stripe secret key permits charges and customer data access.",
		maxPerPage: 5,
	},
	{
		name:       "private key block",
		re:         regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`),
		severity:   finding.SeverityCritical,
		confidence: finding.ConfidenceConfirmed,
		detail:     "An embedded private key compromises every handshake or signature it is used for.",
		maxPerPage: 3,
	},
	{
		name:       "JSON Web Token",
		re:         regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\b`),
		severity:   finding.SeverityHigh,
		confidence: finding.ConfidenceFirm,
		detail:     "A JWT in a page body is frequently a hardcoded or leaked session credential.",
		maxPerPage: 5,
	},
	{
		name: "Basic auth credential in URL",
		re:   regexp.MustCompile(`://[^/\s:@"<>]+:[^/\s@"<>]+@[^/\s"<>]+`),
		// Firm, not confirmed: this pattern also matches benign placeholder
		// documentation and example credentials.
		severity:   finding.SeverityMedium,
		confidence: finding.ConfidenceFirm,
		detail:     "Credentials embedded in a URL are logged by proxies and browser history.",
		maxPerPage: 5,
	},
	{
		name:       "internal/private hostname",
		re:         regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)+(?:internal|local|localdomain|intranet|corp)\b`),
		severity:   finding.SeverityLow,
		confidence: finding.ConfidenceTentative,
		detail:     "Internal hostnames in public responses leak network structure useful for lateral movement.",
		maxPerPage: 5,
	},
	{
		name:       "stack trace disclosure",
		re:         regexp.MustCompile(`(?i)(?:Traceback \(most recent call last\)|at [\w.$]+ \([\w./\\]+:\d+:\d+\)|Fatal error:.*on line \d+)`),
		severity:   finding.SeverityMedium,
		confidence: finding.ConfidenceFirm,
		detail:     "Stack traces expose file paths, library versions, and internal logic.",
		maxPerPage: 3,
	},
}

// redact shows enough of a secret to locate it but not enough to use it.
//
// Printing a live credential into a report turns the report into a second
// leak: it lands in terminal scrollback, CI logs, and shared screenshots.
func redact(s string) string {
	const keep = 4
	if len(s) <= keep*2 {
		return strings.Repeat("*", len(s))
	}
	return s[:keep] + strings.Repeat("*", 8) + s[len(s)-keep:]
}

// Quoted API paths can also occur in inline scripts or JSON.
var urlPattern = regexp.MustCompile(`(?i)["'](/(?:api|v\d|graphql|rest|internal|admin)[^"'\s<>]*)["']`)

// ExtractEndpoints returns endpoints discovered in the body, resolved against
// the snapshot's endpoint and filtered to the same host.
//
// Kept separate from Inspect because endpoints are assets, not findings. The
// caller feeds these into the graph so the engine can decide what to fetch
// next; reporting them as vulnerabilities would be a category error.
func ExtractEndpoints(snap *asset.Snapshot, max int) []asset.Endpoint {
	resp := snap.Response
	if resp == nil || len(resp.Body) == 0 {
		return nil
	}

	base := snap.Endpoint.URL
	if base == nil {
		return nil
	}

	seen := make(map[string]bool)
	var out []asset.Endpoint

	consider := func(raw string) {
		if max > 0 && len(out) >= max {
			return
		}
		raw = strings.TrimSpace(raw)
		// Skip non-navigational and templated values.
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "javascript:") ||
			strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "tel:") ||
			strings.HasPrefix(raw, "data:") || strings.Contains(raw, "{{") ||
			strings.Contains(raw, "${") {
			return
		}

		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)

		// Same-host only: following off-host links turns one target into a
		// crawl of the internet, and it is out of scope for a per-target scan.
		if !strings.EqualFold(abs.Host, base.Host) || abs.User != nil {
			return
		}
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		// Drop fragments: they are client-side only and create duplicate keys.
		abs.Fragment = ""

		ep, err := endpointFrom(abs)
		if err != nil {
			return
		}
		if seen[ep.Key()] {
			return
		}
		seen[ep.Key()] = true
		out = append(out, ep)
	}

	tokenizer := html.NewTokenizer(bytes.NewReader(resp.Body))
	for max <= 0 || len(out) < max {
		kind := tokenizer.Next()
		if kind == html.ErrorToken {
			break
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tag, more := tokenizer.TagName()
		if string(tag) == "base" {
			continue
		}
		for more {
			var key, value []byte
			key, value, more = tokenizer.TagAttr()
			switch string(key) {
			case "href", "src", "action", "data-url", "data-api":
				consider(string(value))
			}
		}
	}
	if max <= 0 || len(out) < max {
		for _, m := range urlPattern.FindAllStringSubmatch(string(resp.Body), -1) {
			consider(m[1])
			if max > 0 && len(out) == max {
				break
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// endpointFrom mirrors fetch.EndpointFromURL without importing fetch, so the
// detector package stays free of transport dependencies.
func endpointFrom(u *url.URL) (asset.Endpoint, error) {
	scheme := asset.Scheme(u.Scheme)
	if !scheme.Valid() {
		return asset.Endpoint{}, fmt.Errorf("bad scheme %q", u.Scheme)
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	return asset.Endpoint{
		Scheme: scheme,
		Host:   strings.ToLower(u.Host),
		Path:   path,
		URL:    u,
	}, nil
}
