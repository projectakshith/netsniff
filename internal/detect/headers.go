package detect

import (
	"fmt"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// HeaderDetector inspects response headers for hardening gaps and version
// disclosure.
//
// Missing-header findings are high confidence and generally low severity:
// their presence is unambiguous, and their absence is a hardening gap rather
// than an exploitable hole. Being honest about that distinction is what keeps
// the severity column meaningful.
type HeaderDetector struct{}

func (HeaderDetector) ID() string                 { return "headers.security" }
func (HeaderDetector) Category() finding.Category { return finding.CategoryHeaders }

func (HeaderDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	var out []finding.Finding
	d := HeaderDetector{}

	// HTTPS-only headers are meaningless on plaintext: reporting a missing
	// HSTS header on an http:// endpoint is noise, not a finding.
	if snap.Endpoint.Scheme == asset.HTTPS && !resp.HasHeader("Strict-Transport-Security") {
		out = append(out, newFinding(d, snap,
			"Missing Strict-Transport-Security header",
			finding.SeverityLow, finding.ConfidenceConfirmed,
			finding.HeaderEvidence{Name: "Strict-Transport-Security", Present: false},
			"Without HSTS a client's first request can be downgraded to plaintext and intercepted by an active network attacker.",
		))
	}

	if !resp.HasHeader("X-Content-Type-Options") {
		out = append(out, newFinding(d, snap,
			"Missing X-Content-Type-Options header",
			finding.SeverityLow, finding.ConfidenceConfirmed,
			finding.HeaderEvidence{Name: "X-Content-Type-Options", Present: false},
			"Without nosniff, browsers may MIME-sniff a response and execute content that was never intended to be executable.",
		))
	}

	if resp.IsHTML() {
		if strings.TrimSpace(resp.Header("Content-Security-Policy")) == "" {
			out = append(out, newFinding(d, snap,
				"Missing Content-Security-Policy header",
				finding.SeverityLow, finding.ConfidenceConfirmed,
				finding.HeaderEvidence{Name: "Content-Security-Policy", Present: false},
				"An enforcing Content-Security-Policy HTTP header adds defense in depth for this document.",
			))
		}
		if !hasFrameOptions(resp) && !hasFrameAncestors(resp) {
			out = append(out, newFinding(d, snap,
				"Missing clickjacking protection",
				finding.SeverityLow, finding.ConfidenceConfirmed,
				finding.HeaderEvidence{Name: "X-Frame-Options", Value: resp.Header("X-Frame-Options"), Present: resp.HasHeader("X-Frame-Options")},
				"This HTML response lacks a recognized framing restriction. Review whether the page should be embeddable.",
			))
		}
	}
	// Version disclosure shortcuts an attacker straight to a CVE list.
	if server := resp.Header("Server"); server != "" && looksVersioned(server) {
		out = append(out, newFinding(d, snap,
			"Server header discloses version",
			finding.SeverityLow, finding.ConfidenceFirm,
			finding.HeaderEvidence{Name: "Server", Value: server, Present: true},
			fmt.Sprintf("The Server header reveals %q. Exact version disclosure lets an attacker pick exploits for that build without any probing.", server),
		))
	}

	if powered := resp.Header("X-Powered-By"); powered != "" {
		out = append(out, newFinding(d, snap,
			"X-Powered-By header discloses technology",
			finding.SeverityInfo, finding.ConfidenceConfirmed,
			finding.HeaderEvidence{Name: "X-Powered-By", Value: powered, Present: true},
			fmt.Sprintf("X-Powered-By reveals %q and serves no functional purpose.", powered),
		))
	}

	return out
}

func hasFrameOptions(resp *asset.Response) bool {
	value := strings.ToUpper(strings.TrimSpace(resp.Header("X-Frame-Options")))
	return value == "DENY" || value == "SAMEORIGIN"
}

// A frame-ancestors directive with a wildcard still permits framing.
func hasFrameAncestors(resp *asset.Response) bool {
	for _, value := range resp.Headers.Values("Content-Security-Policy") {
		for _, policy := range strings.Split(value, ",") {
			for _, directive := range strings.Split(policy, ";") {
				parts := strings.Fields(directive)
				if len(parts) == 0 || !strings.EqualFold(parts[0], "frame-ancestors") {
					continue
				}
				restricts := len(parts) > 1
				for _, source := range parts[1:] {
					if source == "*" {
						restricts = false
					}
				}
				if restricts {
					return true
				}
				break
			}
		}
	}
	return false
}

// looksVersioned reports whether a header value contains a version-like token.
//
// "nginx" alone is a technology disclosure, but "nginx/1.18.0" pins the exact
// build and is meaningfully worse. Only the latter earns a finding here.
func looksVersioned(value string) bool {
	for _, field := range strings.Fields(value) {
		var digits int
		var hasDot bool
		for _, r := range field {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r == '.':
				hasDot = true
			}
		}
		if digits >= 2 && hasDot {
			return true
		}
	}
	return false
}
