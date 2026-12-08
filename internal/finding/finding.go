// Package finding defines the finding domain model: what was wrong with an
// asset, how bad it is, and how sure we are.
//
// It performs no I/O and depends only on the standard library.
package finding

import (
	"fmt"
	"sort"
	"strings"
)

// Severity is the impact axis.
type Severity uint8

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if int(s) < len(severityNames) {
		return severityNames[s]
	}
	return "unknown"
}

// ParseSeverity accepts a severity name, case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	for i, name := range severityNames {
		if name == norm {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", s)
}

// MarshalText renders severity as its lowercase name so JSON output is
// readable rather than a bare integer.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses the lowercase name back.
func (s *Severity) UnmarshalText(b []byte) error {
	parsed, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// Confidence is the certainty axis, deliberately independent of Severity.
//
// "Missing HSTS" is high-confidence/low-severity; "possible subdomain
// takeover" is medium-confidence/high-severity. Collapsing the two into a
// single score is how scanners produce output nobody trusts.
type Confidence uint8

const (
	ConfidenceTentative Confidence = iota
	ConfidenceFirm
	ConfidenceConfirmed
)

var confidenceNames = [...]string{"tentative", "firm", "confirmed"}

func (c Confidence) String() string {
	if int(c) < len(confidenceNames) {
		return confidenceNames[c]
	}
	return "unknown"
}

// MarshalText renders confidence as its lowercase name.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// Category groups findings for reporting and baseline filtering.
type Category string

const (
	CategoryHeaders Category = "headers"
	CategoryTLS     Category = "tls"
	CategoryDNS     Category = "dns"
	CategoryCookies Category = "cookies"
	CategoryCORS    Category = "cors"
	CategoryContent Category = "content"
	CategorySecrets Category = "secrets"
	CategoryExposed Category = "exposed"
)

// AssetRef identifies what a finding is about, without holding a pointer
// into mutable collection state.
type AssetRef struct {
	URL  string `json:"url"`
	Host string `json:"host"`
}

// Finding is one judgement about one asset.
type Finding struct {
	// ID is a deterministic fingerprint. Repeated runs over an unchanged
	// target produce identical IDs, which is what makes --baseline diffing
	// possible.
	ID         string     `json:"id"`
	DetectorID string     `json:"detector"`
	Title      string     `json:"title"`
	Asset      AssetRef   `json:"asset"`
	Category   Category   `json:"category"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Evidence   Evidence   `json:"evidence"`
	Detail     string     `json:"detail,omitempty"`
	// Remediation is what the operator should actually do.
	Remediation string   `json:"remediation,omitempty"`
	Refs        []string `json:"refs,omitempty"`
}

// Set is a deduplicated collection of findings.
type Set struct {
	items []Finding
	seen  map[string]struct{}
}

// NewSet returns an empty Set.
func NewSet() *Set {
	return &Set{seen: make(map[string]struct{})}
}

// Add inserts f unless a finding with the same ID is already present.
// It reports whether f was new.
func (s *Set) Add(f Finding) bool {
	if f.ID == "" {
		f.ID = Fingerprint(f)
	}
	if _, ok := s.seen[f.ID]; ok {
		return false
	}
	s.seen[f.ID] = struct{}{}
	s.items = append(s.items, f)
	return true
}

// AddAll inserts every finding, returning how many were new.
func (s *Set) AddAll(fs []Finding) int {
	n := 0
	for _, f := range fs {
		if s.Add(f) {
			n++
		}
	}
	return n
}

// Len returns the number of stored findings.
func (s *Set) Len() int { return len(s.items) }

// Sorted returns findings ordered by severity (highest first), then
// confidence (highest first), then title and asset for stability.
func (s *Set) Sorted() []Finding {
	out := make([]Finding, len(s.items))
	copy(out, s.items)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		if a.Asset.URL != b.Asset.URL {
			return a.Asset.URL < b.Asset.URL
		}
		return a.ID < b.ID
	})
	return out
}

// AtLeast returns findings whose severity is >= min.
func (s *Set) AtLeast(min Severity) []Finding {
	out := make([]Finding, 0, len(s.items))
	for _, f := range s.items {
		if f.Severity >= min {
			out = append(out, f)
		}
	}
	return out
}

// CountBySeverity returns a tally per severity level.
func (s *Set) CountBySeverity() map[Severity]int {
	out := make(map[Severity]int, len(severityNames))
	for _, f := range s.items {
		out[f.Severity]++
	}
	return out
}
