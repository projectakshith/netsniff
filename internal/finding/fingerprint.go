package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// Fingerprint derives the deterministic identity of a finding.
//
// The identity is (detector, asset, evidence key) and nothing else. It must
// stay stable across runs of an unchanged target, which is what lets
// --baseline classify findings as new / still-present / fixed instead of
// reporting a fresh set of strangers every time.
//
// Deliberately excluded:
//   - Severity and Confidence: editorial judgements. Correcting a severity in
//     a detector should not make every finding look "new".
//   - Detail, Remediation, Refs: prose and citations, both of which get edited.
//   - Evidence values and timestamps: nonces and issue dates change per request.
//
// The 12-byte truncation keeps IDs short enough to read in terminal output
// while leaving collision risk negligible at recon scale.
func Fingerprint(f Finding) string {
	h := sha256.New()

	// A length-prefixed, separator-joined feed prevents ambiguity between
	// inputs like ("a:b", "c") and ("a", "b:c").
	parts := []string{
		strings.TrimSpace(f.DetectorID),
		f.Asset.Host,
		strings.TrimSpace(f.Asset.URL),
	}
	if f.Evidence != nil {
		parts = append(parts, f.Evidence.Key())
	}

	for _, p := range parts {
		h.Write([]byte(strconv.Itoa(len(p))))
		h.Write([]byte{':'})
		h.Write([]byte(p))
	}

	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:12])
}
