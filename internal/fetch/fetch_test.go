package fetch_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/fetch"
)

func endpointFor(t *testing.T, raw string) asset.Endpoint {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	ep, err := fetch.EndpointFromURL(u)
	if err != nil {
		t.Fatalf("EndpointFromURL(%q): %v", raw, err)
	}
	return ep
}

func TestGetCapturesResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-server")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	defer srv.Close()

	c := fetch.New(fetch.Options{})
	resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/page"))
	if err != nil {
		t.Fatalf("Get(): %v", err)
	}

	if resp.Status != http.StatusOK {
		t.Errorf("Status = %d, want 200", resp.Status)
	}
	if got := resp.Header("Server"); got != "test-server" {
		t.Errorf("Server header = %q, want test-server", got)
	}
	if got := resp.ContentType(); got != "text/html" {
		t.Errorf("ContentType() = %q, want text/html", got)
	}
	if !strings.Contains(string(resp.Body), "hello") {
		t.Errorf("body = %q, want it to contain hello", resp.Body)
	}
	if !resp.IsHTML() {
		t.Error("IsHTML() = false, want true")
	}
	if resp.Truncated {
		t.Error("Truncated = true for a small body")
	}
	if resp.Duration <= 0 {
		t.Error("Duration = 0, want positive")
	}
}

// A 404 is an observation about the asset, not a failure of the fetch.
// Returning an error here would blind every detector on error pages, which is
// exactly where information disclosure tends to live.
func TestGetNon2xxIsNotError(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))

		c := fetch.New(fetch.Options{})
		resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/"))
		if err != nil {
			t.Errorf("status %d returned error: %v", status, err)
		}
		if resp != nil && resp.Status != status {
			t.Errorf("Status = %d, want %d", resp.Status, status)
		}
		srv.Close()
	}
}

// The body cap must bound memory without breaking the response.
func TestGetTruncatesLargeBody(t *testing.T) {
	const bodySize = 10_000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("A", bodySize)))
	}))
	defer srv.Close()

	c := fetch.New(fetch.Options{MaxBodyBytes: 100})
	resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/"))
	if err != nil {
		t.Fatalf("Get(): %v", err)
	}

	if !resp.Truncated {
		t.Error("Truncated = false, want true")
	}
	if got := len(resp.Body); got != 100 {
		t.Errorf("len(Body) = %d, want exactly 100", got)
	}
}

// Redirect chains are evidence: an open redirect or an http->https hop both
// matter, and the chain is only observable during the fetch.
func TestGetRecordsRedirectChain(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/middle", http.StatusFound)
	})
	mux.HandleFunc("/middle", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/end", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/end", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("done"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := fetch.New(fetch.Options{})
	resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/start"))
	if err != nil {
		t.Fatalf("Get(): %v", err)
	}

	if resp.Status != http.StatusOK {
		t.Errorf("final Status = %d, want 200", resp.Status)
	}
	if len(resp.Chain) != 2 {
		t.Fatalf("Chain = %v, want 2 hops", resp.Chain)
	}
	if !strings.HasSuffix(resp.Chain[0], "/start") {
		t.Errorf("Chain[0] = %q, want it to end with /start", resp.Chain[0])
	}
	if !strings.HasSuffix(resp.Chain[1], "/middle") {
		t.Errorf("Chain[1] = %q, want it to end with /middle", resp.Chain[1])
	}
}

func TestGetRecordsBlockedRedirectWithoutQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.org/path?state=private#section", http.StatusMovedPermanently)
	}))
	defer srv.Close()

	resp, err := fetch.New(fetch.Options{}).Get(context.Background(), endpointFor(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusMovedPermanently || !resp.RedirectBlocked ||
		resp.RedirectDestination != "https://other.example.org/path" {
		t.Fatalf("unexpected blocked redirect: %+v", resp)
	}
}

func TestGetStopsAtMaxRedirects(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
	}))
	defer srv.Close()

	c := fetch.New(fetch.Options{MaxRedirects: 3})
	_, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/loop"))
	if err == nil {
		t.Fatal("Get() = nil error for a redirect loop, want error")
	}
}

// TLS facts come from the same connection as the body. This is the core of
// the "fetch once" guarantee for transport findings.
func TestGetCapturesTLSInfo(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer srv.Close()

	// httptest certs are self-signed, so verification must be skipped to
	// observe them -- which is itself what a recon tool wants to report.
	c := fetch.New(fetch.Options{Insecure: true})
	resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/"))
	if err != nil {
		t.Fatalf("Get(): %v", err)
	}

	if resp.TLS == nil {
		t.Fatal("TLS info is nil for an https endpoint")
	}
	if resp.TLS.VersionName() == "unknown" {
		t.Errorf("TLS version unknown (0x%04x)", resp.TLS.Version)
	}
	if resp.TLS.NotAfter.IsZero() {
		t.Error("NotAfter is zero, want the certificate expiry")
	}
	if resp.TLS.SelfSigned == false {
		t.Error("SelfSigned = false for a self-signed httptest certificate")
	}
	if resp.TLS.Issuer == "" {
		t.Error("Issuer is empty")
	}
}

func TestGetPlaintextHasNoTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer srv.Close()

	c := fetch.New(fetch.Options{})
	resp, err := c.Get(context.Background(), endpointFor(t, srv.URL+"/"))
	if err != nil {
		t.Fatalf("Get(): %v", err)
	}
	if resp.TLS != nil {
		t.Error("TLS info is non-nil for an http endpoint")
	}
}

func TestGetRejectsBadScheme(t *testing.T) {
	c := fetch.New(fetch.Options{})
	_, err := c.Get(context.Background(), asset.Endpoint{Scheme: "ftp", Host: "example.com", Path: "/"})
	if !errors.Is(err, fetch.ErrUnsupportedScheme) {
		t.Errorf("err = %v, want ErrUnsupportedScheme", err)
	}
}

func TestGetTransportFailureIsError(t *testing.T) {
	c := fetch.New(fetch.Options{Timeout: 500 * time.Millisecond})
	// Port 1 on loopback refuses connections immediately.
	_, err := c.Get(context.Background(), asset.Endpoint{
		Scheme: asset.HTTP, Host: "127.0.0.1:1", Path: "/",
	})
	if err == nil {
		t.Fatal("Get() = nil error for a refused connection, want error")
	}
}

func TestGetRespectsContextCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled

	c := fetch.New(fetch.Options{})
	_, err := c.Get(ctx, endpointFor(t, srv.URL+"/"))
	if err == nil {
		t.Fatal("Get() = nil error for a cancelled context, want error")
	}
}

// Unlimited concurrency is the point of the engine, so the client must be
// race-free under parallel use.
func TestClientConcurrentUse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok " + r.URL.Path))
	}))
	defer srv.Close()

	c := fetch.New(fetch.Options{})
	ep := endpointFor(t, srv.URL+"/")

	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		go func() {
			_, err := c.Get(context.Background(), ep)
			errs <- err
		}()
	}
	for i := 0; i < 32; i++ {
		if err := <-errs; err != nil {
			t.Errorf("concurrent Get(): %v", err)
		}
	}
}

func TestEndpointFromURLDefaultsPort(t *testing.T) {
	tests := []struct {
		raw      string
		wantHost string
	}{
		{"https://example.com/path", "example.com"},
		{"https://example.com:443/path", "example.com"},
		{"http://example.com:80/path", "example.com"},
		{"http://example.com:8080/path", "example.com:8080"},
	}
	for _, tc := range tests {
		ep := endpointFor(t, tc.raw)
		if ep.Host != tc.wantHost {
			t.Errorf("EndpointFromURL(%q).Host = %q, want %q", tc.raw, ep.Host, tc.wantHost)
		}
	}
}

func TestEndpointFromURLParallelPortsAreDistinct(t *testing.T) {
	// A service on :8080 is a different asset from one on :80.
	a := endpointFor(t, "http://example.com:8080/")
	b := endpointFor(t, "http://example.com/")
	if a.Key() == b.Key() {
		t.Fatal("non-default port produced the same endpoint key as the default port")
	}
}

func TestEndpointFromURLDefaultsPath(t *testing.T) {
	ep := endpointFor(t, "https://example.com")
	if ep.Path != "/" {
		t.Errorf("Path = %q, want /", ep.Path)
	}
}
