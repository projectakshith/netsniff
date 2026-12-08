package detect

import (
	"fmt"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// SensitivePathDetector reports a successful response on a path that should
// never be publicly served.
//
// It intentionally does not request anything. The engine decides which
// sensitive paths to probe; this detector only judges the result that came
// back. That separation keeps the detector pure and lets the engine control
// request volume and politeness.
type SensitivePathDetector struct{}

func (SensitivePathDetector) ID() string                 { return "exposed.path" }
func (SensitivePathDetector) Category() finding.Category { return finding.CategoryExposed }

// sensitivePath describes a path worth probing and the risk if it is served.
type sensitivePath struct {
	Path     string
	Marker   string // required body substring to confirm, when non-empty
	Severity finding.Severity
	Detail   string
}

// sensitivePaths is ordered by how often it pays off in practice.
var sensitivePaths = []sensitivePath{
	{
		Path:     "/.git/config",
		Marker:   "[core]",
		Severity: finding.SeverityHigh,
		Detail:   "An exposed .git directory allows full source reconstruction, including secrets committed in history.",
	},
	{
		Path:     "/.env",
		Marker:   "=",
		Severity: finding.SeverityCritical,
		Detail:   "An exposed .env file typically contains database credentials and API keys.",
	},
	{
		Path:     "/.svn/entries",
		Severity: finding.SeverityMedium,
		Detail:   "Exposed Subversion metadata can leak source.",
	},
	{
		Path:     "/server-status",
		Marker:   "Apache Server Status",
		Severity: finding.SeverityMedium,
		Detail:   "Apache mod_status leaks active requests, internal hostnames, and client IPs.",
	},
	{
		Path:     "/phpinfo.php",
		Marker:   "phpinfo()",
		Severity: finding.SeverityHigh,
		Detail:   "phpinfo exposes module versions, filesystem paths, and environment variables.",
	},
	{
		Path:     "/actuator/env",
		Marker:   "propertySources",
		Severity: finding.SeverityHigh,
		Detail:   "Spring Boot actuator env can expose configuration and datasource credentials.",
	},
	{
		Path:     "/.DS_Store",
		Marker:   "Bud1",
		Severity: finding.SeverityLow,
		Detail:   ".DS_Store leaks directory and filename listings.",
	},
	{
		Path:     "/backup.zip",
		Severity: finding.SeverityHigh,
		Detail:   "A downloadable backup may contain source and data.",
	},
}

// SensitivePaths returns the probe list. The engine consumes this instead of
// hardcoding paths, so adding a path is a one-line change here.
func SensitivePaths() []string {
	out := make([]string, 0, len(sensitivePaths))
	for _, p := range sensitivePaths {
		out = append(out, p.Path)
	}
	return out
}

func (SensitivePathDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	// Only judged for paths the engine actually asked for.
	var probe *sensitivePath
	for i := range sensitivePaths {
		if sensitivePaths[i].Path == snap.Endpoint.Path {
			probe = &sensitivePaths[i]
			break
		}
	}
	if probe == nil {
		return nil
	}

	// Redirects to a login page are the normal, safe outcome on most sites:
	// reporting them as exposure would be a false positive on a large share
	// of the internet. Only a 2xx with the expected marker counts.
	if resp.Status < 200 || resp.Status >= 300 {
		return nil
	}

	body := string(resp.Body)
	if probe.Marker != "" && !strings.Contains(body, probe.Marker) {
		return nil
	}

	// A 200 with an empty body is usually a catch-all route, not a real file.
	if len(resp.Body) == 0 {
		return nil
	}

	return []finding.Finding{newFinding(SensitivePathDetector{}, snap,
		fmt.Sprintf("Sensitive path exposed: %s", probe.Path),
		probe.Severity, finding.ConfidenceConfirmed,
		finding.StatusEvidence{Status: resp.Status, Method: "GET"},
		probe.Detail,
	)}
}
