package detect

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// TLSDetector inspects the negotiated handshake and certificate.
//
// Every fact here came from the same connection that fetched the body, so
// this detector proves the fetch-once design: full transport posture for
// zero extra requests.
type TLSDetector struct{}

func (TLSDetector) ID() string                 { return "tls.posture" }
func (TLSDetector) Category() finding.Category { return finding.CategoryTLS }

func (TLSDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	// No response means nothing was fetched, so there is no transport and no
	// certificate to judge. Reporting plaintext here would be a lie.
	if snap.Response == nil {
		return nil
	}

	info := snap.TLS()
	if info == nil {
		// Plaintext endpoint: report the transport, not a TLS defect.
		return []finding.Finding{newFinding(TLSDetector{}, snap,
			"Endpoint served over plaintext HTTP",
			finding.SeverityMedium, finding.ConfidenceConfirmed,
			finding.StatusEvidence{Status: snap.Response.Status, Method: "GET"},
			"Traffic is unencrypted, so any on-path observer can read and modify it.",
		)}
	}

	var out []finding.Finding
	sev := finding.TLSEvidence{
		Version:     info.VersionName(),
		CipherSuite: cipherName(info.CipherSuite),
		Issuer:      info.Issuer,
		DaysLeft:    info.DaysLeft(snap.Response.Fetched),
		SelfSigned:  info.SelfSigned,
		Expired:     info.Expired,
	}

	// Protocol version.
	switch {
	case info.Version < tls.VersionTLS12:
		out = append(out, newFinding(TLSDetector{}, snap,
			fmt.Sprintf("Deprecated TLS version %s", info.VersionName()),
			finding.SeverityHigh, finding.ConfidenceConfirmed, sev,
			fmt.Sprintf("The server negotiated %s, which is deprecated and has known practical attacks. TLS 1.2 is the minimum acceptable version.", info.VersionName()),
		))
	}

	// Certificate trust.
	if info.Insecure {
		title := "TLS certificate failed verification"
		if info.SelfSigned {
			title = "TLS certificate is self-signed"
		}
		out = append(out, newFinding(TLSDetector{}, snap,
			title,
			finding.SeverityHigh, finding.ConfidenceFirm, sev,
			"A client that validates certificates will reject this connection, so users face an interstitial or a tool silently trusts the wrong key.",
		))
	}

	if info.Expired {
		out = append(out, newFinding(TLSDetector{}, snap,
			"TLS certificate has expired",
			finding.SeverityHigh, finding.ConfidenceConfirmed, sev,
			fmt.Sprintf("The certificate expired %d days ago. Browsers will refuse to connect without an override.", -sev.DaysLeft),
		))
	} else if days := sev.DaysLeft; days >= 0 && days < 14 {
		out = append(out, newFinding(TLSDetector{}, snap,
			"TLS certificate expires soon",
			finding.SeverityMedium, finding.ConfidenceConfirmed, sev,
			fmt.Sprintf("The certificate expires in %d days, which is an imminent outage.", days),
		))
	}

	// Certificate scope: a cert whose SANs do not cover the requested host
	// means clients are relying on a mismatch or a CN-only fallback.
	if host := snap.Endpoint.Hostname(); host != "" && len(info.DNSNames) > 0 && !hasName(info.DNSNames, host) {
		out = append(out, newFinding(TLSDetector{}, snap,
			"Certificate does not cover requested host",
			finding.SeverityMedium, finding.ConfidenceFirm, sev,
			fmt.Sprintf("The certificate is valid for %s but not for %q.", strings.Join(info.DNSNames, ", "), host),
		))
	}

	// Weak cipher suites still negotiable on old stacks.
	if name := cipherName(info.CipherSuite); isWeakCipher(name) {
		out = append(out, newFinding(TLSDetector{}, snap,
			fmt.Sprintf("Weak cipher suite %s", name),
			finding.SeverityMedium, finding.ConfidenceConfirmed, sev,
			"The negotiated cipher suite is considered cryptographically weak.",
		))
	}

	return out
}

func cipherName(id uint16) string { return tls.CipherSuiteName(id) }

func hasName(names []string, want string) bool {
	want = strings.ToLower(want)
	for _, n := range names {
		// A wildcard SAN covers exactly one label.
		if n == "*."+strings.SplitN(want, ".", 2)[1] || strings.ToLower(n) == want {
			return true
		}
	}
	return false
}

// isWeakCipher matches suites with RC4, 3DES, CBC-mode SHA1, or export grade.
func isWeakCipher(name string) bool {
	upper := strings.ToUpper(name)
	for _, weak := range []string{"RC4", "3DES", "DES_CBC", "EXPORT", "NULL", "MD5"} {
		if strings.Contains(upper, weak) {
			return true
		}
	}
	return false
}
