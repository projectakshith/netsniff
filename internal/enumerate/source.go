package enumerate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Source supplies candidate subdomain names for an apex domain.
//
// An interface because the provider is an external service that will change:
// swapping CT providers must not ripple into the enumeration logic.
type Source interface {
	// Names returns candidate hostnames. Returning an error alongside names
	// is allowed and means the result is partial.
	Names(ctx context.Context, apex string) ([]string, error)
}

// CertificateTransparency queries certificate transparency logs via
// crt.sh, which aggregates publicly logged certificates.
//
// This is passive: it asks a third-party archive rather than the target, so
// it reveals nothing to the target that it does not already publish in CT.
type CertificateTransparency struct {
	// HTTPClient overrides the client. Used by tests.
	HTTPClient *http.Client
	// Endpoint overrides the base URL. Used by tests.
	Endpoint string
}

const (
	defaultCTEndpoint = "https://crt.sh/"
	// ctTimeout bounds the whole query, including the large JSON body.
	ctTimeout = 20 * time.Second
	// maxCTBody caps the response so a hostile or broken endpoint cannot
	// exhaust memory.
	maxCTBody = 8 << 20 // 8 MiB
)

// Names queries crt.sh for every name in a logged certificate for apex.
//
// A non-200 response is an error, not an empty result: silently returning no
// subdomains when the provider is down would misreport a large domain as
// having none.
func (c CertificateTransparency) Names(ctx context.Context, apex string) ([]string, error) {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = defaultCTEndpoint
	}

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: ctTimeout}
	}

	cctx, cancel := context.WithTimeout(ctx, ctTimeout)
	defer cancel()

	// %25 is an escaped literal percent, so crt.sh treats it as its SQL-ish
	// wildcard and matches every certificate under the apex.
	reqURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("enumerate: parse CT endpoint: %w", err)
	}
	query := reqURL.Query()
	query.Set("q", "%."+apex)
	query.Set("output", "json")
	reqURL.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("enumerate: build CT request: %w", err)
	}
	req.Header.Set("User-Agent", "netsniff/0.1 (+https://github.com/projectakshith/netsniff)")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enumerate: query CT for %s: %w", apex, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// Drain a little so the connection can be reused, then report.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("enumerate: CT returned HTTP %d for %s", resp.StatusCode, apex)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTBody+1))
	if err != nil {
		return nil, fmt.Errorf("enumerate: read CT response: %w", err)
	}

	if len(body) > maxCTBody {
		return nil, fmt.Errorf("enumerate: CT response exceeded %d bytes", maxCTBody)
	}

	// crt.sh returns JSON null for a domain with no logged certificates.
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}

	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("enumerate: decode CT response for %s: %w", apex, err)
	}

	// name_value holds newline-separated names, sometimes with wildcards.
	var out []string
	for _, row := range rows {
		for _, line := range strings.Split(row.NameValue, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			out = append(out, line)
		}
	}
	return out, nil
}

// StaticSource returns a fixed set of names. Used by tests.
type StaticSource struct {
	// Names is returned verbatim.
	Names_ []string
	// Err, when non-nil, is returned with Names_.
	Err error
}

// Names implements Source.
func (s StaticSource) Names(context.Context, string) ([]string, error) {
	return s.Names_, s.Err
}
