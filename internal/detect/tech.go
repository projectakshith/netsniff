package detect

import (
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// signature identifies a technology from an observable signal.
//
// Signals are deliberately explicit and printed with the finding, so an
// operator can check the claim instead of trusting it. A fingerprinting tool
// that says "WordPress" without saying why is not evidence.
type signature struct {
	Tech string
	// Header, when set, is matched by name and then by value substring.
	Header    string
	Value     string
	Body      string // substring searched in the body
	Cookie    string // cookie name prefix
	Generator string // meta generator content substring
	// Weight splits confidence: header signals are firm because the server
	// states them, body signals are tentative because URLs are often present
	// for unrelated reasons.
	HeaderOnly bool
}

var signatures = []signature{
	// Servers and CDNs.
	{Tech: "nginx", Header: "Server", Value: "nginx", HeaderOnly: true},
	{Tech: "Apache", Header: "Server", Value: "Apache", HeaderOnly: true},
	{Tech: "IIS", Header: "Server", Value: "Microsoft-IIS", HeaderOnly: true},
	{Tech: "LiteSpeed", Header: "Server", Value: "LiteSpeed", HeaderOnly: true},
	{Tech: "Caddy", Header: "Server", Value: "Caddy", HeaderOnly: true},
	{Tech: "Cloudflare", Header: "Server", Value: "cloudflare", HeaderOnly: true},
	{Tech: "Amazon S3", Header: "Server", Value: "AmazonS3", HeaderOnly: true},
	{Tech: "Varnish", Header: "Via", Value: "varnish", HeaderOnly: true},
	{Tech: "Envoy", Header: "Server", Value: "envoy", HeaderOnly: true},
	{Tech: "gunicorn", Header: "Server", Value: "gunicorn", HeaderOnly: true},
	{Tech: "Werkzeug", Header: "Server", Value: "Werkzeug", HeaderOnly: true},
	{Tech: "Kestrel", Header: "Server", Value: "Kestrel", HeaderOnly: true},
	{Tech: "Jetty", Header: "Server", Value: "Jetty", HeaderOnly: true},
	{Tech: "Tomcat", Header: "Server", Value: "Apache-Coyote", HeaderOnly: true},

	// Language and framework disclosure.
	{Tech: "PHP", Header: "X-Powered-By", Value: "PHP", HeaderOnly: true},
	{Tech: "ASP.NET", Header: "X-Powered-By", Value: "ASP.NET", HeaderOnly: true},
	{Tech: "Express", Header: "X-Powered-By", Value: "Express", HeaderOnly: true},
	{Tech: "Next.js", Header: "X-Powered-By", Value: "Next.js", HeaderOnly: true},

	// Frameworks by header.
	{Tech: "Drupal", Header: "X-Generator", Value: "Drupal", HeaderOnly: true},
	{Tech: "Next.js", Header: "X-Nextjs-Cache", Value: "", HeaderOnly: true},
	{Tech: "Vercel", Header: "X-Vercel-Id", Value: "", HeaderOnly: true},
	{Tech: "Netlify", Header: "X-Nf-Request-Id", Value: "", HeaderOnly: true},
	{Tech: "Shopify", Header: "X-ShopId", Value: "", HeaderOnly: true},
	{Tech: "Contentful", Header: "X-Contentful-Request-Id", Value: "", HeaderOnly: true},

	// Body signals. Lower confidence: a theme or comment can reference these
	// without the site actually running them.
	{Tech: "WordPress", Body: "/wp-content/"},
	{Tech: "WordPress", Body: "/wp-includes/"},
	{Tech: "Drupal", Body: "Drupal.settings"},
	{Tech: "Joomla", Body: "/components/com_"},
	{Tech: "React", Body: "data-reactroot"},
	{Tech: "React", Body: "__REACT_DEVTOOLS"},
	{Tech: "Vue.js", Body: "data-v-"},
	{Tech: "Angular", Body: "ng-version="},
	{Tech: "jQuery", Body: "jquery.min.js"},
	{Tech: "Bootstrap", Body: "bootstrap.min.css"},
	{Tech: "Google Analytics", Body: "googletagmanager.com/gtag"},
	{Tech: "Google Tag Manager", Body: "googletagmanager.com/gtm.js"},
	{Tech: "Cloudflare Turnstile", Body: "challenges.cloudflare.com"},
	{Tech: "reCAPTCHA", Body: "google.com/recaptcha"},
	{Tech: "Stripe", Body: "js.stripe.com"},
	{Tech: "Sentry", Body: "sentry.io"},
	{Tech: "HubSpot", Body: "js.hs-scripts.com"},
	{Tech: "Intercom", Body: "widget.intercom.io"},
	{Tech: "Segment", Body: "cdn.segment.com"},
}

// TechDetector reports technologies identified from a single response.
//
// Known limitation, stated plainly rather than hidden: a body match proves
// the string is reachable from this page, not that the technology runs. That
// is why body-derived hits are Tentative and header-derived hits are Firm.
type TechDetector struct{}

func (TechDetector) ID() string                 { return "tech.fingerprint" }
func (TechDetector) Category() finding.Category { return finding.CategoryContent }

func (TechDetector) Inspect(snap *asset.Snapshot) []finding.Finding {
	resp := snap.Response
	if resp == nil {
		return nil
	}

	d := TechDetector{}
	body := string(resp.Body)
	// Deduplicate: the same tech often matches several signals, and one
	// finding per tech with the first signal is far more readable.
	seen := make(map[string]bool)
	var out []finding.Finding

	add := func(tech, signal string, conf finding.Confidence) {
		if seen[tech] {
			return
		}
		seen[tech] = true
		out = append(out, newFinding(d, snap,
			"Detected "+tech,
			finding.SeverityInfo, conf,
			finding.TechEvidence{Name: tech, Signal: signal},
			"Technology identification supports targeting further checks to this stack.",
		))
	}

	for _, sig := range signatures {
		if seen[sig.Tech] {
			continue
		}

		if sig.Header != "" {
			value := resp.Header(sig.Header)
			if value == "" {
				continue
			}
			if sig.Value == "" || strings.Contains(strings.ToLower(value), strings.ToLower(sig.Value)) {
				signal := "header:" + sig.Header
				if sig.Value != "" {
					signal += "=" + value
				}
				add(sig.Tech, signal, finding.ConfidenceFirm)
				continue
			}
		}

		if sig.Body != "" && strings.Contains(body, sig.Body) {
			add(sig.Tech, "body:"+sig.Body, finding.ConfidenceTentative)
		}
	}

	return out
}
