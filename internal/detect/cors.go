package detect

import (
	"net/url"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// CORSDetector records the policy visible on the captured response.
type CORSDetector struct{}

func (CORSDetector) ID() string                 { return "cors.policy" }
func (CORSDetector) Category() finding.Category { return finding.CategoryCORS }

func (d CORSDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	origin := strings.TrimSpace(resp.Header("Access-Control-Allow-Origin"))
	credentials := strings.TrimSpace(resp.Header("Access-Control-Allow-Credentials")) == "true"
	evidence := finding.HeaderEvidence{Name: "Access-Control-Allow-Origin", Value: origin, Present: true}

	switch {
	case origin == "*" && credentials:
		return []finding.Finding{newFinding(d, snap,
			"Wildcard CORS origin combined with credentials",
			finding.SeverityInfo, finding.ConfidenceConfirmed, evidence,
			"Browsers block credentialed cross-origin reads with this combination. Requests without credentials can still read the response.",
		)}
	case origin == "*":
		return []finding.Finding{newFinding(d, snap,
			"Wildcard CORS origin",
			finding.SeverityInfo, finding.ConfidenceConfirmed, evidence,
			"Browsers permit cross-origin reads of this response without credentials. This is expected for public resources.",
		)}
	case isAbsoluteOrigin(origin) && credentials:
		return []finding.Finding{newFinding(d, snap,
			"CORS policy trusts a specific origin with credentials",
			finding.SeverityInfo, finding.ConfidenceConfirmed, evidence,
			"This response allows credentialed reads from the named origin. The captured response establishes the advertised policy for that origin.",
		)}
	case isAbsoluteOrigin(origin):
		return []finding.Finding{newFinding(d, snap,
			"CORS policy names a specific origin",
			finding.SeverityInfo, finding.ConfidenceConfirmed, evidence,
			"This response advertises cross-origin reads without credentials for the named origin.",
		)}
	}
	return nil
}

func isAbsoluteOrigin(value string) bool {
	u, err := url.Parse(value)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && u.User == nil && u.Path == "" &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
