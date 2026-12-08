package enumerate

import (
	"context"
	"encoding/json"
	"errors"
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
	ctTimeout = 7 * time.Second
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
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := readCTJSON(cctx, c.HTTPClient, reqURL, &rows); err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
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

func readCTJSON(ctx context.Context, client *http.Client, endpoint *url.URL, out any) error {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "netsniff/0.1 (+https://github.com/projectakshith/netsniff)")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			return requestErr.Err
		}
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxCTBody {
		return fmt.Errorf("response exceeded %d bytes", maxCTBody)
	}
	return json.Unmarshal(body, out)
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
