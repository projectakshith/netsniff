package detect

import (
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// DNSSecurityDetector inspects mail-authentication posture from the TXT
// records already captured during the DNS phase.
//
// Scope is deliberately narrow and stated honestly: this detector judges what
// the apex TXT set can prove. DMARC is published at _dmarc.<domain>, and
// DNSSEC/CAA are separate record types that the DNS phase does not yet
// collect. Claiming "no DMARC" from apex TXT alone would be a false positive,
// so this detector does not.
type DNSSecurityDetector struct{}

func (DNSSecurityDetector) ID() string                 { return "dns.mail-auth" }
func (DNSSecurityDetector) Category() finding.Category { return finding.CategoryDNS }

func (DNSSecurityDetector) InspectHost(host asset.Host) []finding.Finding {
	// An unresolvable host has no TXT set to judge. Silence beats a finding
	// that says "missing SPF" when the real problem is resolution failure.
	if !host.Resolved() {
		return nil
	}
	if len(host.TXT) == 0 {
		return nil
	}

	d := DNSSecurityDetector{}
	var out []finding.Finding

	spf := findSPF(host.TXT)
	if spf == "" {
		out = append(out, newHostFinding(d, host,
			"No SPF record published",
			finding.SeverityMedium, finding.ConfidenceConfirmed,
			finding.DNSEvidence{Record: "TXT", Name: host.Name, Present: false},
			"Without SPF, receiving mail servers have no authorized-sender list, so forged mail from this domain is harder to reject.",
		))
		return out
	}

	sev := finding.DNSEvidence{Record: "TXT", Name: host.Name, Value: spf, Present: true}

	// +all authorizes any host on the internet to send as this domain. That is
	// worse than publishing nothing, so it outranks a missing record.
	if containsMechanism(spf, "+all") {
		out = append(out, newHostFinding(d, host,
			"SPF record authorizes all senders",
			finding.SeverityHigh, finding.ConfidenceConfirmed, sev,
			"The SPF record ends in +all, which permits every host on the internet to send mail as this domain and defeats the purpose of SPF entirely.",
		))
	} else if containsMechanism(spf, "?all") {
		out = append(out, newHostFinding(d, host,
			"SPF record uses neutral ?all",
			finding.SeverityLow, finding.ConfidenceConfirmed, sev,
			"?all asserts no policy. Receivers cannot distinguish legitimate mail from forged mail, so spoofing is neither blocked nor flagged.",
		))
	} else if containsMechanism(spf, "~all") {
		out = append(out, newHostFinding(d, host,
			"SPF record uses soft fail ~all",
			finding.SeverityInfo, finding.ConfidenceConfirmed, sev,
			"~all marks forged mail as suspicious but does not reject it. Consider -all once the sender list is verified.",
		))
	}

	// The spec limit is 10 DNS lookups; exceeding it yields permerror, which
	// silently disables the whole policy.
	if lookups := countLookupMechanisms(spf); lookups > 10 {
		out = append(out, newHostFinding(d, host,
			"SPF record exceeds DNS lookup limit",
			finding.SeverityMedium, finding.ConfidenceFirm, sev,
			"The record uses more than the 10 DNS lookups RFC 7208 permits. Receivers return permerror and ignore the policy entirely, which is worse than having no SPF at all.",
		))
	}

	return out
}

// findSPF returns the v=spf1 TXT record, if present.
func findSPF(txt []string) string {
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			return strings.TrimSpace(t)
		}
	}
	return ""
}

// containsMechanism reports whether an SPF record contains an exact mechanism.
func containsMechanism(spf, mech string) bool {
	for _, field := range strings.Fields(spf) {
		if strings.EqualFold(field, mech) {
			return true
		}
	}
	return false
}

// countLookupMechanisms counts the SPF terms that cost a DNS lookup.
//
// include, a, mx, ptr, exists, and redirect each cost one; ip4/ip6 and all
// are free.
func countLookupMechanisms(spf string) int {
	var n int
	for _, field := range strings.Fields(spf) {
		lower := strings.ToLower(strings.TrimLeft(field, "+-~?"))
		switch {
		case strings.HasPrefix(lower, "include:"),
			strings.HasPrefix(lower, "exists:"),
			strings.HasPrefix(lower, "redirect="),
			lower == "a",
			strings.HasPrefix(lower, "a:"),
			lower == "mx",
			strings.HasPrefix(lower, "mx:"),
			lower == "ptr",
			strings.HasPrefix(lower, "ptr:"):
			n++
		}
	}
	return n
}
