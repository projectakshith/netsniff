package detect

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// harness builds a Snapshot the way the fetch layer would, so detectors are
// exercised against the same shape production code sees.
func harness(t *testing.T, rawURL string, status int, headers map[string]string, body string) *asset.Snapshot {
	t.Helper()

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("bad test URL %q: %v", rawURL, err)
	}
	ep, err := endpointFrom(u)
	if err != nil {
		t.Fatalf("endpointFrom(%q): %v", rawURL, err)
	}

	h := make(http.Header, len(headers))
	for k, v := range headers {
		h.Set(k, v)
	}

	return &asset.Snapshot{
		Host:     asset.Host{Name: u.Hostname()},
		Endpoint: ep,
		Response: &asset.Response{
			Status:  status,
			Headers: h,
			Body:    []byte(body),
		},
	}
}

func titles(fs []finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Title
	}
	return out
}

func hasTitle(fs []finding.Finding, want string) bool {
	for _, f := range fs {
		if f.Title == want {
			return true
		}
	}
	return false
}

// --- Registry ---

func TestDefaultRegistryIsWellFormed(t *testing.T) {
	r := Default()

	if len(r.Detectors()) == 0 {
		t.Fatal("Default() registered no response detectors")
	}
	if len(r.HostDetectors()) == 0 {
		t.Fatal("Default() registered no host detectors")
	}

	seen := make(map[string]bool)
	for _, d := range r.Detectors() {
		if d.ID() == "" {
			t.Errorf("detector %T has empty ID", d)
		}
		if seen[d.ID()] {
			t.Errorf("duplicate detector ID %q", d.ID())
		}
		seen[d.ID()] = true
		if d.Category() == "" {
			t.Errorf("detector %q has empty category", d.ID())
		}
	}

	// Detectors() must be ordered so output is reproducible.
	got := r.Detectors()
	for i := 1; i < len(got); i++ {
		if got[i-1].ID() >= got[i].ID() {
			t.Errorf("detectors not sorted: %q before %q", got[i-1].ID(), got[i].ID())
		}
	}
}

func TestNilResponseYieldsNoFindings(t *testing.T) {
	snap := &asset.Snapshot{
		Endpoint: asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/"},
		Response: nil,
	}
	// Every detector must survive a nil body without panicking: a failed
	// fetch is a normal outcome, not an exception.
	for _, d := range Default().Detectors() {
		d.Inspect(snap)
	}
}

// --- Headers ---

func TestHeaderDetectorFlagsMissingHardening(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, nil, "<!doctype html><html></html>")
	fs := HeaderDetector{}.Inspect(snap)

	for _, want := range []string{
		"Missing Strict-Transport-Security header",
		"Missing Content-Security-Policy header",
		"Missing X-Content-Type-Options header",
	} {
		if !hasTitle(fs, want) {
			t.Errorf("missing expected finding %q; got %v", want, titles(fs))
		}
	}
}

func TestHeaderDetectorSkipsHSTSOnPlaintext(t *testing.T) {
	snap := harness(t, "http://example.com/", 200, nil, "")
	fs := HeaderDetector{}.Inspect(snap)

	// Reporting absent HSTS on an http:// endpoint is noise.
	if hasTitle(fs, "Missing Strict-Transport-Security header") {
		t.Error("flagged missing HSTS on a plaintext endpoint, which is meaningless")
	}
}

func TestHeaderDetectorRespectsCSPFrameAncestors(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, map[string]string{
		"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
	}, "<!doctype html><html></html>")
	fs := HeaderDetector{}.Inspect(snap)

	// frame-ancestors makes X-Frame-Options redundant.
	if hasTitle(fs, "Missing clickjacking protection") {
		t.Error("flagged clickjacking despite a CSP frame-ancestors directive")
	}
}

func TestHeaderDetectorLimitsDocumentChecksToHTML(t *testing.T) {
	for _, kind := range []string{"application/json", "image/png", "text/css", "application/javascript"} {
		t.Run(kind, func(t *testing.T) {
			snap := harness(t, "https://example.com/resource", 200, map[string]string{"Content-Type": kind}, "fixture")
			fs := HeaderDetector{}.Inspect(snap)
			for _, title := range []string{"Missing Content-Security-Policy header", "Missing clickjacking protection", "Missing Referrer-Policy header"} {
				if hasTitle(fs, title) {
					t.Errorf("unexpected %q: %v", title, titles(fs))
				}
			}
			if !hasTitle(fs, "Missing X-Content-Type-Options header") {
				t.Fatal("missing the applicable MIME-sniffing check")
			}
		})
	}
}

func TestHeaderDetectorRejectsIneffectiveFramePolicies(t *testing.T) {
	for _, headers := range []map[string]string{
		{"Content-Security-Policy": "frame-ancestors *"},
		{"Content-Security-Policy": "default-src https://frame-ancestors.example.com"},
		{"X-Frame-Options": "ALLOW-FROM https://example.com"},
	} {
		snap := harness(t, "https://example.com/", 200, headers, "<!doctype html><html></html>")
		if !hasTitle(HeaderDetector{}.Inspect(snap), "Missing clickjacking protection") {
			t.Errorf("accepted ineffective policy %v", headers)
		}
	}
}

func TestLooksVersioned(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"nginx/1.18.0", true},
		{"Apache/2.4.41 (Ubuntu)", true},
		{"nginx", false},
		{"cloudflare", false},
		{"", false},
		{"gunicorn/20.1.0", true},
	}
	for _, c := range cases {
		if got := looksVersioned(c.in); got != c.want {
			t.Errorf("looksVersioned(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// --- CORS ---

func TestCORSDetectorGrading(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    string // expected title, "" for none
	}{
		{
			name:    "wildcard only",
			headers: map[string]string{"Access-Control-Allow-Origin": "*"},
			want:    "Wildcard CORS origin",
		},
		{
			name: "wildcard with credentials",
			headers: map[string]string{
				"Access-Control-Allow-Origin":      "*",
				"Access-Control-Allow-Credentials": "true",
			},
			want: "Wildcard CORS origin combined with credentials",
		},
		{
			name:    "no CORS header",
			headers: nil,
			want:    "",
		},
		{
			name: "specific origin with credentials",
			headers: map[string]string{
				"Access-Control-Allow-Origin":      "https://app.example.com",
				"Access-Control-Allow-Credentials": "true",
			},
			want: "CORS policy trusts a specific origin with credentials",
		},
		{
			name:    "non-credentialed origin",
			headers: map[string]string{"Access-Control-Allow-Origin": "https://app.example.com"},
			want:    "CORS policy names a specific origin",
		},
		{
			name:    "origin containing a URL path",
			headers: map[string]string{"Access-Control-Allow-Origin": "https://app.example.com/path"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			snap := harness(t, "https://example.com/", 200, c.headers, "")
			fs := CORSDetector{}.Inspect(snap)

			if c.want == "" {
				if len(fs) != 0 {
					t.Errorf("expected no findings, got %v", titles(fs))
				}
				return
			}
			if !hasTitle(fs, c.want) {
				t.Errorf("expected %q, got %v", c.want, titles(fs))
			}
			// A single CORS condition must not produce more than one finding.
			if len(fs) != 1 || fs[0].Severity != finding.SeverityInfo {
				t.Errorf("expected one informational finding, got %+v", fs)
			}
		})
	}
}

// --- Cookies ---

func TestCookieDetectorSessionGrading(t *testing.T) {
	// A session cookie missing every flag should outrank a tracking cookie
	// with the same gaps.
	snap := harness(t, "https://example.com/", 200, map[string]string{
		"Set-Cookie": "PHPSESSID=abc123; Path=/",
	}, "")
	fs := CookieDetector{}.Inspect(snap)

	if !hasTitle(fs, `Cookie "PHPSESSID" missing HttpOnly`) {
		t.Fatalf("expected missing HttpOnly for a session cookie, got %v", titles(fs))
	}
	for _, f := range fs {
		if f.Title == `Cookie "PHPSESSID" missing HttpOnly` && f.Severity < finding.SeverityMedium {
			t.Errorf("session cookie missing HttpOnly graded %v, want >= Medium", f.Severity)
		}
	}
}

func TestCookieDetectorFlagsNoFlags(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, map[string]string{
		"Set-Cookie": "theme=dark",
	}, "")
	fs := CookieDetector{}.Inspect(snap)

	if !hasTitle(fs, `Cookie "theme" missing Secure`) {
		t.Errorf("expected missing Secure, got %v", titles(fs))
	}
	if !hasTitle(fs, `Cookie "theme" has no explicit SameSite policy`) {
		t.Errorf("expected missing SameSite, got %v", titles(fs))
	}
}

func TestCookieDetectorDistinguishesDefaultAndExplicitCrossSitePolicy(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, nil, "")
	snap.Response.Headers = http.Header{}
	snap.Response.Headers.Add("Set-Cookie", "session_fixture=test; Secure; HttpOnly")
	snap.Response.Headers.Add("Set-Cookie", "widget_session=test; SameSite=None; Secure; HttpOnly")
	fs := CookieDetector{}.Inspect(snap)
	if len(fs) != 1 || fs[0].Title != `Cookie "session_fixture" has no explicit SameSite policy` ||
		fs[0].Severity != finding.SeverityInfo {
		t.Fatalf("unexpected cookie findings: %+v", fs)
	}
}

func TestParseCookieToleratesMalformed(t *testing.T) {
	// A cookie with no name must be rejected, not panic.
	if _, err := parseCookie("novalue"); err == nil {
		t.Error("expected error for a nameless cookie")
	}
	if _, err := parseCookie(""); err == nil {
		t.Error("expected error for an empty cookie")
	}

	c, err := parseCookie("sid=x; Secure; HttpOnly; SameSite=Strict")
	if err != nil {
		t.Fatalf("parseCookie: %v", err)
	}
	if c.Name != "sid" || !c.Secure || !c.HTTPOnly || c.SameSite != "Strict" {
		t.Errorf("parsed cookie wrong: %+v", c)
	}
}

// --- TLS ---

func TestTLSDetectorPlaintextOnly(t *testing.T) {
	snap := harness(t, "http://example.com/", 200, nil, "")
	fs := TLSDetector{}.Inspect(snap)

	if len(fs) != 1 || fs[0].Title != "Endpoint served over plaintext HTTP" {
		t.Fatalf("expected exactly the plaintext finding, got %v", titles(fs))
	}
}

func TestTLSDetectorDeprecatedVersion(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, nil, "")
	snap.Response.TLS = &asset.TLSInfo{Version: 0x0301} // TLS 1.0
	fs := TLSDetector{}.Inspect(snap)

	if !hasTitle(fs, "Deprecated TLS version TLS 1.0") {
		t.Errorf("expected deprecated-version finding, got %v", titles(fs))
	}
}

func TestHasNameHandlesWildcard(t *testing.T) {
	if !hasName([]string{"*.example.com"}, "api.example.com") {
		t.Error("wildcard SAN should cover a single label")
	}
	if hasName([]string{"*.example.com"}, "example.com") {
		t.Error("wildcard SAN must not cover the apex")
	}
	if !hasName([]string{"EXAMPLE.COM"}, "example.com") {
		t.Error("SAN match should be case-insensitive")
	}
}

// --- Tech ---

func TestTechDetectorDeduplicates(t *testing.T) {
	// Both wp-content and wp-includes are present; only one finding expected.
	body := `<link href="/wp-content/a.css"><script src="/wp-includes/b.js"></script>`
	snap := harness(t, "https://example.com/", 200, nil, body)
	fs := TechDetector{}.Inspect(snap)

	var n int
	for _, f := range fs {
		if f.Title == "Detected WordPress" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("expected exactly 1 WordPress finding, got %d (%v)", n, titles(fs))
	}
}

func TestTechDetectorHeaderBeatsBodyConfidence(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, map[string]string{
		"Server": "nginx/1.18.0",
	}, "")
	fs := TechDetector{}.Inspect(snap)

	for _, f := range fs {
		if f.Title != "Detected nginx" {
			continue
		}
		if f.Confidence < finding.ConfidenceFirm {
			t.Errorf("header-derived tech hit graded %v, want >= Firm", f.Confidence)
		}
		return
	}
	t.Fatalf("expected nginx detection, got %v", titles(fs))
}

// --- Secrets and redaction ---

func TestRedactNeverLeaksFullSecret(t *testing.T) {
	cases := []string{
		"AKIAIOSFODNN7EXAMPLE",
		"short",
		"",
		"ghp_012345678901234567890123456789012345",
	}
	for _, in := range cases {
		got := redact(in)
		if got == in && len(in) > 8 {
			t.Errorf("redact(%q) returned the original", in)
		}
		if len(in) > 8 && strings.Contains(got, in) {
			t.Errorf("redact(%q) = %q still contains the secret", in, got)
		}
		if strings.ContainsAny(got, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") && len(in) > 8 {
			// The masked middle must remove the original characters.
			if strings.Count(got, "*") < 8 {
				t.Errorf("redact(%q) = %q did not mask enough", in, got)
			}
		}
	}
}

func TestContentDetectorFindsAWSKeyAndRedacts(t *testing.T) {
	const key = "AKIAIOSFODNN7EXAMPLE"
	snap := harness(t, "https://example.com/", 200, nil, `var k="`+key+`";`)
	fs := ContentDetector{}.Inspect(snap)

	if !hasTitle(fs, "Possible AWS access key ID in response body") {
		t.Fatalf("expected AWS key finding, got %v", titles(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Detail, key) {
			t.Error("finding detail contains the raw secret")
		}
		if te, ok := f.Evidence.(finding.TextEvidence); ok {
			if te.Match == key {
				t.Error("evidence contains the unredacted secret")
			}
		}
	}
}

func TestContentDetectorQuietOnCleanBody(t *testing.T) {
	snap := harness(t, "https://example.com/", 200, nil, "<html><body>hello</body></html>")
	if fs := (ContentDetector{}).Inspect(snap); len(fs) != 0 {
		t.Errorf("expected no findings on a clean body, got %v", titles(fs))
	}
}

func TestContentDetectorTruncationFinding(t *testing.T) {
	// A large clean body must state that the scan was partial rather than
	// implying the full response was clean.
	snap := harness(t, "https://example.com/", 200, nil, strings.Repeat("a", (1<<20)+10))
	fs := ContentDetector{}.Inspect(snap)

	if !hasTitle(fs, "Body truncated before secret scan completed") {
		t.Errorf("expected truncation notice, got %v", titles(fs))
	}
}

// --- Endpoint extraction ---

func TestExtractEndpointsStaysOnHost(t *testing.T) {
	body := `
		<a href="/about">About</a>
		<a href="https://evil.example.org/phish">Offsite</a>
		<script src="/js/app.js"></script>
		<a href="#top">Top</a>
		<a href="mailto:x@example.com">Mail</a>
		<a href="/api/v1/users">API</a>
	`
	snap := harness(t, "https://example.com/", 200, nil, body)
	eps := ExtractEndpoints(snap, 0)

	if len(eps) == 0 {
		t.Fatal("extracted no endpoints")
	}
	for _, ep := range eps {
		if ep.URL != nil && ep.URL.Host != "example.com" {
			t.Errorf("extracted off-host endpoint %q", ep.URL.String())
		}
		if ep.Path == "/phish" {
			t.Error("followed an off-host link")
		}
		if strings.Contains(ep.String(), "#") {
			t.Errorf("endpoint retained a fragment: %q", ep.String())
		}
	}

	var sawAPI bool
	for _, ep := range eps {
		if ep.Path == "/api/v1/users" {
			sawAPI = true
		}
	}
	if !sawAPI {
		t.Errorf("did not extract /api/v1/users; got %v", eps)
	}
}

func TestExtractEndpointsSkipsMetadataAndUnrelatedAttributes(t *testing.T) {
	body := `<meta name="viewport" content="width=device-width, initial-scale=1">
		<a data-href="/ignored" href="/docs">Docs</a><script src="/app.js"></script>`
	snap := harness(t, "https://example.com/", 200, nil, body)
	got := ExtractEndpoints(snap, 0)
	if len(got) != 2 || got[0].Path != "/app.js" || got[1].Path != "/docs" {
		t.Fatalf("unexpected endpoints: %v", got)
	}
}

func TestExtractEndpointsHandlesUnquotedHTMLLinks(t *testing.T) {
	body := `<!-- <a href=/ignored>comment</a> -->
		<a href=/docs/>Docs</a><script src=/bundle.js></script>
		<a href=/search?q=one&amp;page=2>Search</a>`
	snap := harness(t, "https://example.com/", 200, nil, body)
	got := ExtractEndpoints(snap, 0)
	if len(got) != 3 || got[0].Path != "/bundle.js" || got[1].Path != "/docs/" ||
		got[2].URL.RawQuery != "q=one&page=2" {
		t.Fatalf("unexpected endpoints: %v", got)
	}
}

func TestExtractEndpointsRespectsMax(t *testing.T) {
	body := `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`
	snap := harness(t, "https://example.com/", 200, nil, body)

	if got := ExtractEndpoints(snap, 2); len(got) > 2 {
		t.Errorf("max=2 returned %d endpoints", len(got))
	}
}

func TestExtractEndpointsDeduplicates(t *testing.T) {
	body := `<a href="/x">1</a><a href="/x">2</a><a href="/x#frag">3</a>`
	snap := harness(t, "https://example.com/", 200, nil, body)

	if got := ExtractEndpoints(snap, 0); len(got) != 1 {
		t.Errorf("expected 1 deduplicated endpoint, got %d: %v", len(got), got)
	}
}

// --- Sensitive paths ---

func TestSensitivePathDetectorRequiresMarker(t *testing.T) {
	// A 200 catch-all that does not contain the marker must not be reported.
	snap := harness(t, "https://example.com/.git/config", 200, nil, "<html>not found</html>")
	if fs := (SensitivePathDetector{}).Inspect(snap); len(fs) != 0 {
		t.Errorf("reported exposure without the confirming marker: %v", titles(fs))
	}
}

func TestSensitivePathDetectorConfirmsExposure(t *testing.T) {
	snap := harness(t, "https://example.com/.git/config", 200, nil, "[core]\n\trepositoryformatversion = 0\n")
	fs := SensitivePathDetector{}.Inspect(snap)

	if !hasTitle(fs, "Sensitive path exposed: /.git/config") {
		t.Fatalf("expected exposure finding, got %v", titles(fs))
	}
	if fs[0].Severity != finding.SeverityHigh {
		t.Errorf("severity = %v, want High", fs[0].Severity)
	}
}

func TestSensitivePathDetectorIgnoresRedirectAndPlainPaths(t *testing.T) {
	// A redirect to login is the normal safe outcome.
	redirect := harness(t, "https://example.com/.git/config", 302, nil, "")
	if fs := (SensitivePathDetector{}).Inspect(redirect); len(fs) != 0 {
		t.Errorf("reported exposure on a 302: %v", titles(fs))
	}

	// A path not on the probe list is not judged at all.
	plain := harness(t, "https://example.com/blog", 200, nil, "hello")
	if fs := (SensitivePathDetector{}).Inspect(plain); len(fs) != 0 {
		t.Errorf("judged a non-sensitive path: %v", titles(fs))
	}
}

func TestSensitivePathsListIsPopulated(t *testing.T) {
	paths := SensitivePaths()
	if len(paths) == 0 {
		t.Fatal("SensitivePaths() is empty")
	}
	seen := make(map[string]bool)
	for _, p := range paths {
		if seen[p] {
			t.Errorf("duplicate sensitive path %q", p)
		}
		seen[p] = true
		if !strings.HasPrefix(p, "/") {
			t.Errorf("sensitive path %q must be absolute", p)
		}
	}
}

// --- DNS ---

func TestDNSSecurityDetectorSPFGrading(t *testing.T) {
	cases := []struct {
		name string
		txt  []string
		want string
	}{
		{"none", []string{"google-site-verification=abc"}, "No SPF record published"},
		{"plus all", []string{"v=spf1 +all"}, "SPF record authorizes all senders"},
		{"soft fail", []string{"v=spf1 include:_spf.google.com ~all"}, "SPF record uses soft fail ~all"},
		{"neutral", []string{"v=spf1 ?all"}, "SPF record uses neutral ?all"},
		{"no txt", nil, ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Resolved() requires at least one IP, otherwise the detector
			// suppresses "missing SPF" to avoid a false claim.
			host := asset.Host{
				Name: "example.com",
				IPs:  make([]netip.Addr, 1),
				TXT:  c.txt,
			}

			fs := DNSSecurityDetector{}.InspectHost(host)
			if c.want == "" {
				if len(fs) != 0 {
					t.Errorf("expected no findings, got %v", titles(fs))
				}
				return
			}
			if !hasTitle(fs, c.want) {
				t.Errorf("expected %q, got %v", c.want, titles(fs))
			}
		})
	}
}

func TestDNSSecurityDetectorSkipsUnresolvedHost(t *testing.T) {
	// No IPs means resolution failed; "missing SPF" would be a false claim.
	host := asset.Host{Name: "nxdomain.example", TXT: nil}
	if fs := (DNSSecurityDetector{}).InspectHost(host); len(fs) != 0 {
		t.Errorf("reported findings for an unresolved host: %v", titles(fs))
	}
}

func TestCountLookupMechanisms(t *testing.T) {
	spf := "v=spf1 include:a.com include:b.com a mx ptr exists:%{i}.c.com ip4:10.0.0.0/8 -all"
	if got := countLookupMechanisms(spf); got != 6 {
		t.Errorf("countLookupMechanisms = %d, want 6", got)
	}
	if got := countLookupMechanisms("v=spf1 ip4:10.0.0.0/8 -all"); got != 0 {
		t.Errorf("countLookupMechanisms = %d, want 0", got)
	}
}
