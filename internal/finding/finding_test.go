package finding_test

import (
	"encoding/json"
	"testing"

	"github.com/projectakshith/netsniff/internal/finding"
)

func baseFinding() finding.Finding {
	return finding.Finding{
		DetectorID: "headers.hsts",
		Title:      "Missing HSTS",
		Asset:      finding.AssetRef{URL: "https://example.com/", Host: "example.com"},
		Category:   finding.CategoryHeaders,
		Severity:   finding.SeverityLow,
		Confidence: finding.ConfidenceConfirmed,
		Evidence:   finding.HeaderEvidence{Name: "Strict-Transport-Security", Present: false},
	}
}

// The core guarantee: identical input yields an identical ID.
func TestFingerprintDeterministic(t *testing.T) {
	a := finding.Fingerprint(baseFinding())
	b := finding.Fingerprint(baseFinding())
	if a != b {
		t.Fatalf("fingerprint unstable across identical input: %q vs %q", a, b)
	}
	if len(a) != 24 {
		t.Errorf("fingerprint length = %d, want 24 hex chars", len(a))
	}
}

// Editorial edits must not change identity, or every severity tweak looks
// like a brand new finding to --baseline.
func TestFingerprintIgnoresSeverityAndProse(t *testing.T) {
	original := baseFinding()
	mutated := baseFinding()
	mutated.Severity = finding.SeverityCritical
	mutated.Confidence = finding.ConfidenceTentative
	mutated.Title = "HSTS header absent"
	mutated.Detail = "A completely different explanation."
	mutated.Remediation = "Do the thing."
	mutated.Refs = []string{"https://example.com/ref"}

	if got, want := finding.Fingerprint(mutated), finding.Fingerprint(original); got != want {
		t.Fatalf("editing severity/title/detail changed identity: %q vs %q", got, want)
	}
}

// Different assets and different detectors must not collide.
func TestFingerprintDistinguishes(t *testing.T) {
	base := finding.Fingerprint(baseFinding())

	otherAsset := baseFinding()
	otherAsset.Asset = finding.AssetRef{URL: "https://other.com/", Host: "other.com"}

	otherDetector := baseFinding()
	otherDetector.DetectorID = "headers.csp"

	otherEvidence := baseFinding()
	otherEvidence.Evidence = finding.HeaderEvidence{Name: "Content-Security-Policy"}

	for name, candidate := range map[string]string{
		"asset":    finding.Fingerprint(otherAsset),
		"detector": finding.Fingerprint(otherDetector),
		"evidence": finding.Fingerprint(otherEvidence),
	} {
		if candidate == base {
			t.Errorf("fingerprint collided across %s change", name)
		}
	}
}

// Evidence values churn between requests (nonces, dates); identity must not.
func TestFingerprintIgnoresEvidenceValues(t *testing.T) {
	a := baseFinding()
	a.Evidence = finding.HeaderEvidence{Name: "X-Nonce", Value: "abc", Present: true}

	b := baseFinding()
	b.Evidence = finding.HeaderEvidence{Name: "X-Nonce", Value: "xyz", Present: true}

	if finding.Fingerprint(a) != finding.Fingerprint(b) {
		t.Fatal("rotating header value changed the fingerprint")
	}
}

func TestFingerprintNoEvidence(t *testing.T) {
	f := baseFinding()
	f.Evidence = nil
	if got := finding.Fingerprint(f); got == "" {
		t.Fatal("fingerprint with nil evidence is empty")
	}
}

func TestSetAddDedupes(t *testing.T) {
	s := finding.NewSet()
	if !s.Add(baseFinding()) {
		t.Fatal("first Add() = false, want true")
	}
	if s.Add(baseFinding()) {
		t.Fatal("duplicate Add() = true, want false")
	}
	if s.Len() != 1 {
		t.Errorf("Len() = %d, want 1", s.Len())
	}
}

func TestSetAddAssignsFingerprint(t *testing.T) {
	s := finding.NewSet()
	f := baseFinding() // ID intentionally empty
	s.Add(f)

	got := s.Sorted()[0]
	if got.ID == "" {
		t.Fatal("Add() left ID empty")
	}
}

func TestSetSortedOrder(t *testing.T) {
	s := finding.NewSet()
	low := baseFinding()
	low.DetectorID = "d.low"
	low.Severity = finding.SeverityLow

	crit := baseFinding()
	crit.DetectorID = "d.crit"
	crit.Severity = finding.SeverityCritical

	highFirm := baseFinding()
	highFirm.DetectorID = "d.high"
	highFirm.Severity = finding.SeverityHigh
	highFirm.Confidence = finding.ConfidenceFirm

	s.Add(low)
	s.Add(highFirm)
	s.Add(crit)

	got := s.Sorted()
	want := []string{"d.crit", "d.high", "d.low"}
	for i, w := range want {
		if got[i].DetectorID != w {
			t.Errorf("Sorted()[%d] = %q, want %q", i, got[i].DetectorID, w)
		}
	}
}

func TestSetAtLeast(t *testing.T) {
	s := finding.NewSet()
	info := baseFinding()
	info.DetectorID = "d.info"
	info.Severity = finding.SeverityInfo

	high := baseFinding()
	high.DetectorID = "d.high"
	high.Severity = finding.SeverityHigh

	s.Add(info)
	s.Add(high)

	if got := len(s.AtLeast(finding.SeverityHigh)); got != 1 {
		t.Errorf("AtLeast(high) returned %d, want 1", got)
	}
	if got := len(s.AtLeast(finding.SeverityInfo)); got != 2 {
		t.Errorf("AtLeast(info) returned %d, want 2", got)
	}
}

func TestSetCountBySeverity(t *testing.T) {
	s := finding.NewSet()
	low := baseFinding()
	low.Severity = finding.SeverityLow
	crit := baseFinding()
	crit.DetectorID = "d.crit"
	crit.Severity = finding.SeverityCritical

	s.Add(low)
	s.Add(crit)

	counts := s.CountBySeverity()
	if counts[finding.SeverityLow] != 1 || counts[finding.SeverityCritical] != 1 {
		t.Errorf("CountBySeverity() = %v, want one low and one critical", counts)
	}
}

func TestSeverityStringAndParse(t *testing.T) {
	for _, want := range []string{"info", "low", "medium", "high", "critical"} {
		got, err := finding.ParseSeverity(want)
		if err != nil {
			t.Fatalf("ParseSeverity(%q) error: %v", want, err)
		}
		if got.String() != want {
			t.Errorf("round trip %q -> %q", want, got.String())
		}
	}
	if _, err := finding.ParseSeverity("bogus"); err == nil {
		t.Error("ParseSeverity(bogus) = nil error, want error")
	}
	// Case and whitespace should be tolerated at the CLI boundary.
	if _, err := finding.ParseSeverity("  HIGH "); err != nil {
		t.Errorf("ParseSeverity(  HIGH ) error: %v", err)
	}
}

// JSON must be human-readable: severity as "high", not 3.
func TestSeverityJSONIsName(t *testing.T) {
	b, err := json.Marshal(finding.SeverityHigh)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got, want := string(b), `"high"`; got != want {
		t.Errorf("marshalled = %s, want %s", got, want)
	}

	var back finding.Severity
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back != finding.SeverityHigh {
		t.Errorf("round trip = %v, want high", back)
	}
}

func TestConfidenceString(t *testing.T) {
	for want, c := range map[string]finding.Confidence{
		"tentative": finding.ConfidenceTentative,
		"firm":      finding.ConfidenceFirm,
		"confirmed": finding.ConfidenceConfirmed,
	} {
		if got := c.String(); got != want {
			t.Errorf("Confidence(%d).String() = %q, want %q", c, got, want)
		}
	}
}

func TestEvidenceKeys(t *testing.T) {
	tests := []struct {
		name string
		e    finding.Evidence
		kind string
	}{
		{"header", finding.HeaderEvidence{Name: "Server"}, "header"},
		{"cookie", finding.CookieEvidence{Name: "sid", Missing: "secure"}, "cookie"},
		{"tls", finding.TLSEvidence{Version: "TLS 1.0"}, "tls"},
		{"dns", finding.DNSEvidence{Record: "MX", Name: "example.com"}, "dns"},
		{"text", finding.TextEvidence{Match: "AKIA"}, "text"},
		{"status", finding.StatusEvidence{Status: 200}, "status"},
		{"tech", finding.TechEvidence{Name: "nginx"}, "tech"},
	}
	for _, tc := range tests {
		if got := tc.e.Kind(); got != tc.kind {
			t.Errorf("%s.Kind() = %q, want %q", tc.name, got, tc.kind)
		}
		if tc.e.Key() == "" {
			t.Errorf("%s.Key() is empty", tc.name)
		}
	}
}
