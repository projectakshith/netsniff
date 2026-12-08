package enumerate

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

type ctTransport func(*http.Request) (*http.Response, error)

func (f ctTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCTFallbackAfterGatewayError(t *testing.T) {
	var cursors []string
	client := &http.Client{Transport: ctTransport(func(req *http.Request) (*http.Response, error) {
		query := req.URL.Query()
		status, body := http.StatusOK, "[]"
		switch req.URL.Host {
		case "crt.sh":
			if query.Get("q") != "%.example.com" {
				t.Fatalf("unexpected crt.sh query: %s", req.URL)
			}
			status = http.StatusBadGateway
		case "api.certspotter.com":
			if query.Get("domain") != "example.com" || query.Get("expand") != "dns_names" ||
				query.Get("include_subdomains") != "true" {
				t.Fatalf("unexpected Cert Spotter query: %s", req.URL)
			}
			cursor := query.Get("after")
			cursors = append(cursors, cursor)
			if cursor == "" {
				body = `[{"id":"42","dns_names":["www.example.com"]}]`
			}
		default:
			t.Fatalf("unexpected provider: %s", req.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	source := fallbackSource{
		primary:   CertificateTransparency{HTTPClient: client},
		secondary: CertSpotter{HTTPClient: client},
	}
	names, err := source.Names(context.Background(), "example.com")
	var notice fallbackNotice
	if !errors.As(err, &notice) || !strings.Contains(notice.Error(), "502") {
		t.Fatalf("missing fallback coverage note: %v", err)
	}
	if !slices.Equal(names, []string{"www.example.com"}) || !slices.Equal(cursors, []string{"", "42"}) {
		t.Fatalf("names %v, pagination %v", names, cursors)
	}
}

func TestCTFallbackRetainsPartialResultsAndBothFailures(t *testing.T) {
	primaryErr := errors.New("primary unavailable")
	backupErr := errors.New("backup rate-limited")
	source := fallbackSource{
		primary:   StaticSource{Err: primaryErr},
		secondary: StaticSource{Names_: []string{"www.example.com"}, Err: backupErr},
	}
	names, err := source.Names(context.Background(), "example.com")
	if !errors.Is(err, primaryErr) || !errors.Is(err, backupErr) || len(names) != 1 {
		t.Fatalf("got names %v and error %v", names, err)
	}
}
