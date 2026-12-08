package detect

import (
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// CORSDetector inspects cross-origin policy.
//
// CORS is dangerous in combination, never in isolation: a permissive origin
// plus credentials turns any website into an authenticated client of this
// one. Each combination is graded by how much it actually enables rather than
// by how alarming the header looks.
type CORSDetector struct{}

func (CORSDetector) ID() string                 { return "cors.policy" }
func (CORSDetector) Category() finding.Category { return finding.CategoryCORS }

func (CORSDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	origin := resp.Header("Access-Control-Allow-Origin")
	if origin == "" {
		return nil
	}

	d := CORSDetector{}
	credentials := strings.EqualFold(resp.Header("Access-Control-Allow-Credentials"), "true")

	switch {
	case origin == "*" && credentials:
		// Browsers reject this pairing outright, so it is not directly
		// exploitable. It is still worth reporting: it signals that the
		// policy is authored carelessly, and a single browser change or a
		// proxy that rewrites the origin would make it live.
		return []finding.Finding{newFinding(d, snap,
			"Wildcard CORS origin combined with credentials",
			finding.SeverityHigh, finding.ConfidenceFirm,
			finding.HeaderEvidence{Name: "Access-Control-Allow-Origin", Value: origin, Present: true},
			"Access-Control-Allow-Origin: * is set together with Allow-Credentials: true. Browsers currently reject this combination, but it indicates broken CORS intent and becomes directly exploitable under any origin-rewriting proxy.",
		)}

	case origin == "*":
		return []finding.Finding{newFinding(d, snap,
			"Wildcard CORS origin",
			finding.SeverityLow, finding.ConfidenceConfirmed,
			finding.HeaderEvidence{Name: "Access-Control-Allow-Origin", Value: origin, Present: true},
			"Any origin may read this unauthenticated response. Confirm the content is genuinely public.",
		)}

	case isAbsoluteOrigin(origin):
		// A literal absolute origin cannot be proven to be an allowlist hit
		// from a single request, so confidence is honestly Tentative.
		sev := finding.SeverityInfo
		conf := finding.ConfidenceTentative
		detail := "The policy names a single absolute origin, which is correct if that origin is trusted."
		if credentials {
			sev = finding.SeverityMedium
			detail = "A specific origin is trusted together with credentials. Any script running on that origin can read authenticated responses, so its compromise extends to this site."
		}
		return []finding.Finding{newFinding(d, snap,
			"CORS policy trusts a specific origin with credentials",
			sev, conf,
			finding.HeaderEvidence{Name: "Access-Control-Allow-Origin", Value: origin, Present: true},
			detail,
		)}
	}

	return nil
}

func isAbsoluteOrigin(v string) bool {
	return strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")
}
