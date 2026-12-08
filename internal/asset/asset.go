// Package asset defines the recon domain model: hosts, endpoints, and the
// single HTTP response captured for each.
//
// It performs no I/O and depends on nothing outside the standard library.
// Detectors read these values; only the fetch and dns packages create them.
package asset

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Scheme is a URL scheme netsniff will speak.
type Scheme string

const (
	HTTPS Scheme = "https"
	HTTP  Scheme = "http"
)

func (s Scheme) String() string { return string(s) }

// Valid reports whether s is a scheme netsniff can fetch.
func (s Scheme) Valid() bool { return s == HTTPS || s == HTTP }

// MailExchange is a single MX record.
type MailExchange struct {
	Host string
	Pref uint16
}

// Host is a DNS name and everything resolved about it.
type Host struct {
	Name  string
	IPs   []netip.Addr
	CNAME string
	NS    []string
	MX    []MailExchange
	TXT   []string
}

// Resolved reports whether the host has at least one address.
func (h Host) Resolved() bool { return len(h.IPs) > 0 }

// Endpoint is one URL on a host.
type Endpoint struct {
	Scheme Scheme
	Host   string // host, or host:port when non-default
	Path   string
	URL    *url.URL
}

// String returns the absolute URL.
func (e Endpoint) String() string {
	if e.URL != nil {
		return e.URL.String()
	}
	return string(e.Scheme) + "://" + e.Host + e.Path
}

// Key is the deduplication identity of an endpoint.
//
// The query string is deliberately excluded: ?a=1 and ?a=2 address the same
// resource for recon purposes, and including it would let a single page
// generate thousands of "distinct" endpoints from its own links.
func (e Endpoint) Key() string {
	return string(e.Scheme) + "://" + strings.ToLower(e.Host) + e.Path
}

// Hostname returns the host without any port.
func (e Endpoint) Hostname() string {
	if e.URL != nil {
		return e.URL.Hostname()
	}
	return (&url.URL{Host: e.Host}).Hostname()
}

// TLSInfo records what the TLS handshake revealed.
//
// Captured on the same connection that fetched the body, so it is free.
type TLSInfo struct {
	Version     uint16
	CipherSuite uint16
	Subject     string
	Issuer      string
	DNSNames    []string
	NotBefore   time.Time
	NotAfter    time.Time
	SelfSigned  bool
	Expired     bool
	Insecure    bool // chain failed verification
	ChainLength int
}

// VersionName renders the protocol version, e.g. "TLS 1.3".
func (t TLSInfo) VersionName() string {
	switch t.Version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

// Deprecated reports whether the negotiated version is below TLS 1.2.
func (t TLSInfo) Deprecated() bool {
	return t.Version == tls.VersionTLS10 || t.Version == tls.VersionTLS11
}

// DaysLeft returns whole days until expiry relative to now; negative once
// expired. It clamps at zero-days-remaining rather than panicking on a zero
// NotAfter, so callers never need a nil check.
func (t TLSInfo) DaysLeft(now time.Time) int {
	if t.NotAfter.IsZero() {
		return 0
	}
	return int(t.NotAfter.Sub(now).Hours() / 24)
}

// Response is the single HTTP response captured for an endpoint.
//
// Exactly one request is made per endpoint and every detector reads this
// value, so adding a detector costs no additional network traffic.
type Response struct {
	Endpoint            Endpoint
	Fetched             time.Time
	Status              int
	Headers             http.Header
	Body                []byte
	Truncated           bool
	RedirectBlocked     bool
	RedirectDestination string
	Duration            time.Duration
	Chain               []string
	TLS                 *TLSInfo
}

// Header returns the first value of key, or "" when absent.
// Lookup is case-insensitive.
func (r *Response) Header(key string) string {
	if r == nil || r.Headers == nil {
		return ""
	}
	return r.Headers.Get(key)
}

// HasHeader reports whether key is present, even if its value is empty.
func (r *Response) HasHeader(key string) bool {
	if r == nil || r.Headers == nil {
		return false
	}
	_, ok := r.Headers[http.CanonicalHeaderKey(key)]
	return ok
}

// ContentType returns the media type with any parameters stripped.
func (r *Response) ContentType() string {
	ct := r.Header("Content-Type")
	if mt, _, ok := strings.Cut(ct, ";"); ok {
		return strings.ToLower(strings.TrimSpace(mt))
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

// IsHTML reports whether the body looks like HTML, by content type or by a
// leading doctype/tag when the header is missing or wrong.
func (r *Response) IsHTML() bool {
	if r == nil {
		return false
	}
	if ct := r.ContentType(); ct != "" {
		return strings.Contains(ct, "html")
	}
	head := strings.ToLower(strings.TrimSpace(string(r.bodyPrefix(64))))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html")
}

func (r *Response) bodyPrefix(n int) []byte {
	if len(r.Body) < n {
		return r.Body
	}
	return r.Body[:n]
}

// Snapshot is the unit of evaluation: one endpoint, its host's DNS facts,
// and the response captured for it.
//
// Detectors receive a Snapshot; Responses are guaranteed non-nil by the
// engine, so detectors never need a nil check on Response.
type Snapshot struct {
	Host     Host
	Endpoint Endpoint
	Response *Response
}

// URL returns the endpoint's absolute URL.
func (s *Snapshot) URL() string { return s.Endpoint.String() }

// TLS returns the handshake info, or nil for plaintext endpoints.
func (s *Snapshot) TLS() *TLSInfo {
	if s.Response == nil {
		return nil
	}
	return s.Response.TLS
}

// TLSEvidence returns handshake info only when it exists, letting detectors
// write `if tls, ok := s.Snapshot.TLSOrNil(); ok` without nil juggling.
func (s *Snapshot) TLSOrNil() (*TLSInfo, bool) {
	t := s.TLS()
	return t, t != nil
}

// Graph is the collected set of discovered assets.
//
// It is not safe for concurrent use. Exactly one collector goroutine owns a
// Graph and writes to it; that ownership, rather than a mutex, is what makes
// concurrent collection race-free.
type Graph struct {
	hosts     map[string]*Host
	endpoints map[string]*Endpoint
}

// NewGraph returns an empty Graph.
func NewGraph() *Graph {
	return &Graph{
		hosts:     make(map[string]*Host),
		endpoints: make(map[string]*Endpoint),
	}
}

// AddHost records a host, merging into any existing entry rather than
// replacing it, so partial results from different phases accumulate.
func (g *Graph) AddHost(h Host) {
	if h.Name == "" {
		return
	}
	existing, ok := g.hosts[h.Name]
	if !ok {
		copied := h
		g.hosts[h.Name] = &copied
		return
	}
	existing.IPs = appendUniqueAddrs(existing.IPs, h.IPs...)
	existing.NS = appendUniqueStrings(existing.NS, h.NS...)
	existing.TXT = appendUniqueStrings(existing.TXT, h.TXT...)
	if existing.CNAME == "" {
		existing.CNAME = h.CNAME
	}
	for _, mx := range h.MX {
		if !hasMX(existing.MX, mx) {
			existing.MX = append(existing.MX, mx)
		}
	}
}

// AddEndpoint records an endpoint and reports whether it was new.
func (g *Graph) AddEndpoint(e Endpoint) bool {
	key := e.Key()
	if _, ok := g.endpoints[key]; ok {
		return false
	}
	copied := e
	g.endpoints[key] = &copied
	return true
}

// Hosts returns recorded hosts sorted by name.
func (g *Graph) Hosts() []Host {
	out := make([]Host, 0, len(g.hosts))
	for _, h := range g.hosts {
		out = append(out, *h)
	}
	sortHosts(out)
	return out
}

// Endpoints returns recorded endpoints sorted by key.
func (g *Graph) Endpoints() []Endpoint {
	out := make([]Endpoint, 0, len(g.endpoints))
	for _, e := range g.endpoints {
		out = append(out, *e)
	}
	sortEndpoints(out)
	return out
}

// HostCount returns the number of recorded hosts.
func (g *Graph) HostCount() int { return len(g.hosts) }

// EndpointCount returns the number of recorded endpoints.
func (g *Graph) EndpointCount() int { return len(g.endpoints) }

func appendUniqueStrings(dst []string, add ...string) []string {
	for _, s := range add {
		if s == "" {
			continue
		}
		seen := false
		for _, existing := range dst {
			if existing == s {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, s)
		}
	}
	return dst
}

func appendUniqueAddrs(dst []netip.Addr, add ...netip.Addr) []netip.Addr {
	for _, a := range add {
		if !a.IsValid() {
			continue
		}
		seen := false
		for _, existing := range dst {
			if existing == a {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, a)
		}
	}
	return dst
}

func hasMX(list []MailExchange, mx MailExchange) bool {
	for _, existing := range list {
		if existing == mx {
			return true
		}
	}
	return false
}
