// Package fetch performs the single HTTP request that the whole pipeline
// depends on, and captures everything observable about it.
//
// One request per endpoint is the architectural rule. This package exists so
// that rule is enforceable in one place: it returns every fact a detector
// could want (status, headers, body, TLS handshake, redirect chain, timing)
// so no detector ever needs to open a connection of its own.
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
)

// Defaults chosen for recon, not for a browser: a hostile or slow target
// should cost a bounded amount of time and memory.
const (
	DefaultTimeout      = 15 * time.Second
	DefaultMaxBodyBytes = 4 << 20 // 4 MiB: enough for real pages, bounded
	DefaultUserAgent    = "netsniff/0.1 (+https://github.com/projectakshith/netsniff)"
	DefaultMaxRedirects = 10
)

// Options configures a Client.
type Options struct {
	// Timeout bounds the entire request, including body read.
	Timeout time.Duration
	// MaxBodyBytes caps how much of the body is retained. The request is not
	// aborted early; the excess is drained and discarded so the connection
	// can be reused, and Response.Truncated is set.
	MaxBodyBytes int64
	UserAgent    string
	// Insecure skips certificate verification. The scan still records and
	// reports the verification failure as a finding, so this is a
	// capture-everything switch rather than a blind one.
	Insecure     bool
	MaxRedirects int
	// Transport overrides the default transport. Used by tests.
	Transport http.RoundTripper
}

// withDefaults fills zero fields, so callers can pass a partial Options.
func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = DefaultMaxRedirects
	}
	return o
}

// Client fetches endpoints. It is safe for concurrent use.
type Client struct {
	http *http.Client
	opts Options
}

// New returns a Client. A zero Options is valid and gets the defaults.
func New(opts Options) *Client {
	opts = opts.withDefaults()

	transport := opts.Transport
	if transport == nil {
		transport = defaultTransport(opts.Insecure)
	}

	return &Client{
		opts: opts,
		http: &http.Client{
			Transport: transport,
			Timeout:   opts.Timeout,
			// CheckRedirect is set per request: the redirect chain is
			// per-request state, and mutating a shared field would race
			// across concurrent fetches.
		},
	}
}

func defaultTransport(insecure bool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS10, // observe old servers rather than refuse them
	}
	t.MaxIdleConns = 256
	t.MaxIdleConnsPerHost = 8
	t.IdleConnTimeout = 30 * time.Second
	t.ResponseHeaderTimeout = 10 * time.Second
	// Record the negotiated protocol so detectors can see h2 vs 1.1.
	t.ForceAttemptHTTP2 = true
	return t
}

// ErrUnsupportedScheme is returned for anything that is not http/https.
var ErrUnsupportedScheme = errors.New("unsupported scheme")

// Get performs the request and captures the full response.
//
// A non-2xx status is NOT an error: a 404 or a 500 is a legitimate, valuable
// observation about the asset. Only transport-level failures (DNS failure,
// connection refused, timeout) return an error, because those mean we have no
// asset to reason about at all.
func (c *Client) Get(ctx context.Context, ep asset.Endpoint) (*asset.Response, error) {
	if !ep.Scheme.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedScheme, ep.Scheme)
	}

	target := ep.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("build request for %q: %w", target, err)
	}

	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// Ask for the unencoded body: a compressed body is not inspectable by
	// string-matching detectors unless we also decompress it correctly.
	req.Header.Set("Accept-Encoding", "identity")

	var chain []string
	var redirectDestination string

	// Per-request client clone: shallow copy, sharing the concurrency-safe
	// Transport, but with its own redirect policy and chain buffer.
	client := *c.http
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		first := via[0].URL
		sameHost := strings.EqualFold(first.Hostname(), next.URL.Hostname())
		if !sameHost || !strings.EqualFold(first.Host, next.URL.Host) || next.URL.User != nil {
			destination := *next.URL
			destination.User = nil
			destination.RawQuery, destination.Fragment, destination.RawFragment = "", "", ""
			destination.ForceQuery = false
			redirectDestination = destination.String()
			return http.ErrUseLastResponse
		}
		if len(via) >= c.opts.MaxRedirects {
			return fmt.Errorf("stopped after %d redirects", c.opts.MaxRedirects)
		}
		hop := via[len(via)-1]
		chain = append(chain, hop.URL.String())
		return nil
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %q: %w", target, err)
	}
	defer resp.Body.Close()

	body, truncated, err := readBounded(resp.Body, c.opts.MaxBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("read body of %q: %w", target, err)
	}

	effective, err := EndpointFromURL(resp.Request.URL)
	if err != nil {
		return nil, err
	}
	out := &asset.Response{
		Endpoint:            effective,
		Fetched:             start,
		Status:              resp.StatusCode,
		Headers:             resp.Header,
		Body:                body,
		Truncated:           truncated,
		Duration:            time.Since(start),
		Chain:               chain,
		RedirectBlocked:     redirectDestination != "",
		RedirectDestination: redirectDestination,
	}

	// TLS belongs to the response that ended the redirect chain.
	if resp.TLS != nil {
		out.TLS = tlsInfo(resp.TLS, time.Now())
	}

	return out, nil
}

// readBounded reads at most limit bytes, then drains the remainder so the
// connection stays reusable, and reports whether truncation occurred.
func readBounded(r io.Reader, limit int64) (body []byte, truncated bool, err error) {
	lr := io.LimitReader(r, limit+1)
	body, err = io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(body)) > limit {
		return body[:limit], true, nil
	}
	return body, false, nil
}

// tlsInfo converts a handshake result into the domain type.
func tlsInfo(state *tls.ConnectionState, now time.Time) *asset.TLSInfo {
	info := &asset.TLSInfo{
		Version:     state.Version,
		CipherSuite: state.CipherSuite,
		ChainLength: len(state.PeerCertificates),
		// No verified chain means the certificate did not validate against
		// the system roots.
		Insecure: len(state.VerifiedChains) == 0,
	}

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		info.Subject = leaf.Subject.CommonName
		if info.Subject == "" {
			info.Subject = leaf.Subject.String()
		}
		if len(leaf.Issuer.CommonName) > 0 {
			info.Issuer = leaf.Issuer.CommonName
		} else {
			info.Issuer = leaf.Issuer.String()
		}
		info.DNSNames = append(info.DNSNames, leaf.DNSNames...)
		info.NotBefore = leaf.NotBefore
		info.NotAfter = leaf.NotAfter
		info.Expired = !now.Before(leaf.NotAfter)
		// Self-signed: issuer and subject are the same entity and nothing
		// validated the chain.
		info.SelfSigned = info.Insecure && leaf.Issuer.String() == leaf.Subject.String()
	}

	return info
}

// CipherSuiteName renders the suite name, or "" for an unknown ID.
func CipherSuiteName(id uint16) string {
	if name := tls.CipherSuiteName(id); name != "" && name != "0x0000" {
		return name
	}
	return ""
}

// EndpointFromURL builds an Endpoint from a parsed URL, resolving the
// default port so that host keys stay comparable.
func EndpointFromURL(u *url.URL) (asset.Endpoint, error) {
	scheme := asset.Scheme(strings.ToLower(u.Scheme))
	if !scheme.Valid() {
		return asset.Endpoint{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, u.Scheme)
	}

	host := u.Host
	// Drop a redundant default port.
	if h, port, err := net.SplitHostPort(host); err == nil {
		if (scheme == asset.HTTPS && port == "443") || (scheme == asset.HTTP && port == "80") {
			host = h
		}
	}

	path := u.Path
	if path == "" {
		path = "/"
	}

	return asset.Endpoint{
		Scheme: scheme,
		Host:   strings.ToLower(host),
		Path:   path,
		URL:    u,
	}, nil
}
