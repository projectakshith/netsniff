package finding

import "strconv"

// Evidence is a sealed interface: only types in this package can implement
// it. That keeps evidence payloads typed and predictable in JSON, instead of
// the map[string]any free-for-all that makes scanner output unusable.
type Evidence interface {
	// Key is a stable, low-cardinality identity for this evidence. It feeds
	// the finding fingerprint, so it must NOT include values that change
	// between runs of an unchanged target (timestamps, request IDs, nonces).
	Key() string

	// Kind names the payload shape for JSON consumers.
	Kind() string

	isEvidence()
}

// HeaderEvidence records a response header value, or its absence.
type HeaderEvidence struct {
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Present bool   `json:"present"`
}

func (HeaderEvidence) isEvidence() {}

func (h HeaderEvidence) Kind() string { return "header" }

// Key deliberately excludes Value: a nonce or timestamp in a header must not
// mint a new finding on every run.
func (h HeaderEvidence) Key() string { return "header:" + h.Name }

// CookieEvidence records a Set-Cookie attribute problem.
type CookieEvidence struct {
	Name     string `json:"name"`
	Missing  string `json:"missing"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
}

func (CookieEvidence) isEvidence() {}

func (c CookieEvidence) Kind() string { return "cookie" }

func (c CookieEvidence) Key() string { return "cookie:" + c.Name + ":" + c.Missing }

// TLSEvidence records a transport security observation.
type TLSEvidence struct {
	Version     string `json:"version"`
	CipherSuite string `json:"cipher_suite,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	DaysLeft    int    `json:"days_left,omitempty"`
	SelfSigned  bool   `json:"self_signed,omitempty"`
	Expired     bool   `json:"expired,omitempty"`
}

func (TLSEvidence) isEvidence() {}

func (t TLSEvidence) Kind() string { return "tls" }

func (t TLSEvidence) Key() string { return "tls:" + t.Version }

// DNSEvidence records a DNS record observation.
type DNSEvidence struct {
	Record  string `json:"record"` // A, AAAA, TXT, MX, CNAME, NS, SOA
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Present bool   `json:"present"`
}

func (DNSEvidence) isEvidence() {}

func (d DNSEvidence) Kind() string { return "dns" }

func (d DNSEvidence) Key() string { return "dns:" + d.Record + ":" + d.Name }

// TextEvidence records a matched string with its location, redacted at the
// boundary. Raw secret values are never stored.
type TextEvidence struct {
	Match    string `json:"match"` // redacted display form
	Snippet  string `json:"snippet,omitempty"`
	Location string `json:"location,omitempty"` // e.g. script URL, header name
}

func (TextEvidence) isEvidence() {}

func (t TextEvidence) Kind() string { return "text" }

func (t TextEvidence) Key() string { return "text:" + t.Location + ":" + t.Match }

// StatusEvidence records an HTTP status observation.
type StatusEvidence struct {
	Status int    `json:"status"`
	Method string `json:"method,omitempty"`
}

func (StatusEvidence) isEvidence() {}

func (s StatusEvidence) Kind() string { return "status" }

func (s StatusEvidence) Key() string { return "status:" + strconv.Itoa(s.Status) }

// TechEvidence records a detected technology and the signal that identified
// it, so operators can verify the claim rather than trust it.
type TechEvidence struct {
	Name   string `json:"name"`
	Signal string `json:"signal"` // e.g. "header:server=nginx", "body:wp-content"
}

func (TechEvidence) isEvidence() {}

func (t TechEvidence) Kind() string { return "tech" }

func (t TechEvidence) Key() string { return "tech:" + t.Name }
