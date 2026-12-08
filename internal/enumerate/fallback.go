package enumerate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

type fallbackSource struct {
	primary    Source
	secondary  Source
	onFallback func()
}

type fallbackNotice string

func (n fallbackNotice) Error() string { return string(n) }

func (s fallbackSource) Names(ctx context.Context, domain string) ([]string, error) {
	names, primaryErr := s.primary.Names(ctx, domain)
	if primaryErr == nil || ctx.Err() != nil {
		return names, primaryErr
	}
	if s.onFallback != nil {
		s.onFallback()
	}
	backup, err := s.secondary.Names(ctx, domain)
	names = append(names, backup...)
	if err != nil {
		return names, errors.Join(primaryErr, err)
	}
	return names, fallbackNotice(fmt.Sprintf("Cert Spotter fallback covers unexpired certificates only (%v)", primaryErr))
}

// CertSpotter lists DNS names from unexpired issuances indexed by SSLMate.
type CertSpotter struct {
	HTTPClient *http.Client
	Endpoint   string
}

func (s CertSpotter) Names(ctx context.Context, domain string) ([]string, error) {
	endpoint := s.Endpoint
	if endpoint == "" {
		endpoint = "https://api.certspotter.com/v1/issuances"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("Cert Spotter: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	query := u.Query()
	query.Set("domain", domain)
	query.Set("include_subdomains", "true")
	query.Set("expand", "dns_names")
	var names []string
	const maxPages = 5
	for range maxPages {
		var rows []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
		}
		u.RawQuery = query.Encode()
		if err := readCTJSON(ctx, s.HTTPClient, u, &rows); err != nil {
			return names, fmt.Errorf("Cert Spotter: %w", err)
		}
		if len(rows) == 0 {
			return names, nil
		}
		for _, row := range rows {
			names = append(names, row.DNSNames...)
		}
		next := rows[len(rows)-1].ID
		if next == "" || next == query.Get("after") {
			return names, errors.New("Cert Spotter: pagination did not advance")
		}
		query.Set("after", next)
	}
	return names, fmt.Errorf("Cert Spotter: partial results after %d pages", maxPages)
}
