package detect

import (
	"fmt"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// CookieDetector inspects Set-Cookie attributes.
//
// A session cookie without HttpOnly or Secure is a directly exploitable
// weakness: one XSS turns into account takeover, or one plaintext request
// leaks the session to a passive observer.
type CookieDetector struct{}

func (CookieDetector) ID() string                 { return "cookies.attributes" }
func (CookieDetector) Category() finding.Category { return finding.CategoryCookies }

func (CookieDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	var out []finding.Finding
	for _, raw := range resp.Headers.Values("Set-Cookie") {
		c, err := parseCookie(raw)
		if err != nil {
			continue
		}

		// Session-identifying cookies are the ones whose flags actually
		// matter. Flagging a tracking cookie as "high" is how a scanner
		// trains operators to ignore it.
		sess := looksSessionCookie(c.Name)

		if !c.HTTPOnly {
			sev := finding.SeverityLow
			detail := "Scripts can read this cookie, so any XSS becomes cookie theft."
			if sess {
				sev = finding.SeverityMedium
				detail = "This looks like a session cookie and is readable by script, so a single XSS escalates to full session hijacking."
			}
			out = append(out, newFinding(CookieDetector{}, snap,
				fmt.Sprintf("Cookie %q missing HttpOnly", c.Name),
				sev, finding.ConfidenceConfirmed,
				finding.CookieEvidence{Name: c.Name, Missing: "httponly", HTTPOnly: false, SameSite: c.SameSite},
				detail,
			))
		}

		if !c.Secure && snap.Endpoint.Scheme == asset.HTTPS {
			sev := finding.SeverityLow
			if sess {
				sev = finding.SeverityMedium
			}
			out = append(out, newFinding(CookieDetector{}, snap,
				fmt.Sprintf("Cookie %q missing Secure", c.Name),
				sev, finding.ConfidenceConfirmed,
				finding.CookieEvidence{Name: c.Name, Missing: "secure", Secure: false, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite},
				"A cookie set without Secure can be transmitted over plaintext, where a passive on-path attacker can capture it.",
			))
		}

		if c.SameSite == "" || strings.EqualFold(c.SameSite, "none") {
			sev := finding.SeverityInfo
			if sess {
				sev = finding.SeverityMedium
			}
			out = append(out, newFinding(CookieDetector{}, snap,
				fmt.Sprintf("Cookie %q missing SameSite protection", c.Name),
				sev, finding.ConfidenceConfirmed,
				finding.CookieEvidence{Name: c.Name, Missing: "samesite", SameSite: c.SameSite, Secure: c.Secure, HTTPOnly: c.HTTPOnly},
				"Without SameSite, the browser attaches this cookie to cross-site requests, enabling CSRF.",
			))
		}
	}

	return out
}

type cookie struct {
	Name     string
	Secure   bool
	HTTPOnly bool
	SameSite string
}

// parseCookie extracts a name and its security-relevant attributes.
//
// Written by hand rather than via http.ReadSetCookies because a malformed
// cookie must not abort inspection of the rest: operators routinely need
// findings about servers that emit slightly broken headers.
func parseCookie(raw string) (cookie, error) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return cookie{}, fmt.Errorf("empty cookie")
	}

	name, _, found := strings.Cut(strings.TrimSpace(parts[0]), "=")
	name = strings.TrimSpace(name)
	if !found || name == "" {
		return cookie{}, fmt.Errorf("cookie has no name")
	}

	c := cookie{Name: name}
	for _, attr := range parts[1:] {
		key, value, _ := strings.Cut(strings.TrimSpace(attr), "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "secure":
			c.Secure = true
		case "httponly":
			c.HTTPOnly = true
		case "samesite":
			c.SameSite = strings.TrimSpace(value)
		}
	}
	return c, nil
}

// looksSessionCookie reports whether a cookie name suggests session state.
func looksSessionCookie(name string) bool {
	lower := strings.ToLower(name)
	for _, hint := range []string{"sess", "sid", "auth", "token", "jwt", "login", "remember", "csrf"} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
