package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/fetch"
	"github.com/projectakshith/netsniff/internal/finding"
)

// target builds an asset.Endpoint for a test server URL.
func target(t *testing.T, raw string) asset.Endpoint {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("bad test URL %q: %v", raw, err)
	}
	ep, err := fetch.EndpointFromURL(u)
	if err != nil {
		t.Fatalf("EndpointFromURL(%q): %v", raw, err)
	}
	return ep
}

func newEngine(opts Options) *Engine {
	opts.FetchOptions.Timeout = 5 * time.Second
	return New(opts)
}

func TestScanReturnsErrorWhenTargetUnreachable(t *testing.T) {
	// Port 1 on loopback refuses connections deterministically.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	ep := target(t, srv.URL)
	srv.Close() // now the target is a dead address

	if _, err := newEngine(Options{}).Scan(context.Background(), ep); err == nil {
		t.Fatal("expected an error when the target cannot be fetched")
	}
}

func TestScanFetchesTargetAndRunsDetectors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No hardening headers, so the header detector must fire.
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<html><body>hi</body></html>"))
	}))
	defer srv.Close()

	res, err := newEngine(Options{}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if res.Page == nil || res.Page.Response == nil {
		t.Fatal("Scan did not retain the target response")
	}
	if got := res.Page.Response.Status; got != 200 {
		t.Errorf("target status = %d, want 200", got)
	}
	if res.Findings.Len() == 0 {
		t.Error("expected findings for a bare response, got none")
	}
	if res.Fetched != 1 {
		t.Errorf("Fetched = %d, want 1 before discovery", res.Fetched)
	}
}

func TestScanFollowsDiscoveredEndpoints(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			atomic.AddInt32(&hits, 1)
			_, _ = w.Write([]byte(`<a href="/a">a</a><a href="/b">b</a>`))
		case "/a", "/b":
			atomic.AddInt32(&hits, 1)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	res, err := newEngine(Options{Concurrency: 4}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if res.Fetched < 3 {
		t.Errorf("Fetched = %d, want >= 3 (target plus /a and /b)", res.Fetched)
	}
	if got := atomic.LoadInt32(&hits); got < 3 {
		t.Errorf("server saw %d requests, want >= 3", got)
	}
}

// TestConcurrentMergeIsSafe is the regression test for the shared
// finding.Set. Many workers merge findings at once; without the lock this
// either races (caught by -race) or panics with concurrent map writes.
func TestConcurrentMergeIsSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			var b strings.Builder
			// 40 distinct links means many workers merging concurrently.
			for i := 0; i < 40; i++ {
				fmt.Fprintf(&b, `<a href="/p%d">x</a>`, i)
			}
			_, _ = w.Write([]byte(b.String()))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := newEngine(Options{Concurrency: 16}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.Fetched < 40 {
		t.Errorf("Fetched = %d, want >= 40", res.Fetched)
	}
}

func TestFindingsAreDeduplicatedAcrossWorkers(t *testing.T) {
	// Every page returns the same header-less response, so each endpoint
	// produces the same finding set. Distinct endpoints must still yield
	// distinct findings, but the same endpoint must never double up.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<a href="/a">a</a><a href="/b">b</a>`))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := newEngine(Options{Concurrency: 8}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	seen := make(map[string]bool)
	for _, f := range res.Findings.Sorted() {
		if seen[f.ID] {
			t.Errorf("duplicate finding ID %q after merge", f.ID)
		}
		seen[f.ID] = true
	}
}

func TestMaxEndpointsCapsDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			var b strings.Builder
			for i := 0; i < 30; i++ {
				fmt.Fprintf(&b, `<a href="/p%d">x</a>`, i)
			}
			_, _ = w.Write([]byte(b.String()))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := newEngine(Options{Concurrency: 4, MaxEndpoints: 5}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	// Target plus at most 5 discovered endpoints.
	if res.Fetched > 6 {
		t.Errorf("Fetched = %d, want <= 6 with MaxEndpoints=5", res.Fetched)
	}
}

func TestProbesAreOffByDefaultAndOnWhenRequested(t *testing.T) {
	var probeHits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.git") {
			atomic.AddInt32(&probeHits, 1)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	if _, err := newEngine(Options{}).Scan(context.Background(), target(t, srv.URL)); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if got := atomic.LoadInt32(&probeHits); got != 0 {
		t.Errorf("issued %d probes with Probes=false", got)
	}

	before := atomic.LoadInt32(&probeHits)
	if _, err := newEngine(Options{Probes: true}).Scan(context.Background(), target(t, srv.URL)); err != nil {
		t.Fatalf("Scan with probes: %v", err)
	}
	if atomic.LoadInt32(&probeHits) <= before {
		t.Error("Probes=true issued no probe requests")
	}
}

func TestFailedEndpointsAreCountedNotFatal(t *testing.T) {
	// The discovered link points at a path that closes the connection, so the
	// follow fetch fails while the scan continues.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<a href="/dead">d</a><a href="/ok">o</a>`))
			return
		}
		if r.URL.Path == "/dead" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				return
			}
			_ = conn.Close() // drop the connection mid-request
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res, err := newEngine(Options{Concurrency: 4}).Scan(context.Background(), target(t, srv.URL))
	if err != nil {
		t.Fatalf("one dead link must not abort the scan: %v", err)
	}
	if res.Failed == 0 {
		t.Error("expected the dead endpoint to be counted in Failed")
	}
	if len(res.Errors) == 0 {
		t.Error("expected the failure to be recorded in Errors")
	}
}

func TestCancelledContextStopsDispatch(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.URL.Path == "/" {
			var b strings.Builder
			for i := 0; i < 50; i++ {
				fmt.Fprintf(&b, `<a href="/p%d">x</a>`, i)
			}
			_, _ = w.Write([]byte(b.String()))
			return
		}
		time.Sleep(20 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel shortly after the scan starts, so discovery cannot finish.
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	res, err := newEngine(Options{Concurrency: 4}).Scan(ctx, target(t, srv.URL))
	if err != nil {
		// A cancelled target fetch is an acceptable error.
		return
	}
	if res.Fetched >= 50 {
		t.Errorf("Fetched = %d despite cancellation; dispatch did not stop", res.Fetched)
	}
}

func TestEndpointAtRebuildsPathOnSameHost(t *testing.T) {
	base := target(t, "https://example.com/deep/page?q=1#frag")
	ep, err := endpointAt(base, "/.env")
	if err != nil {
		t.Fatalf("endpointAt: %v", err)
	}

	if ep.Path != "/.env" {
		t.Errorf("Path = %q, want /.env", ep.Path)
	}
	if ep.Host != base.Host || ep.Scheme != base.Scheme {
		t.Errorf("probe escaped host: %+v", ep)
	}
	if ep.URL.RawQuery != "" || ep.URL.Fragment != "" {
		t.Errorf("probe retained query/fragment: %q", ep.URL.String())
	}
}

func TestScanHostRunsHostDetectors(t *testing.T) {
	e := newEngine(Options{})
	res := &Result{Findings: finding.NewSet()}

	// A resolved host with no SPF record should yield a mail-auth finding.
	host := asset.Host{
		Name: "example.com",
		IPs:  make([]netip.Addr, 1),
		TXT:  []string{"some-unrelated-txt"},
	}
	e.ScanHost(host, res)

	if res.Findings.Len() == 0 {
		t.Error("ScanHost produced no findings for a host without SPF")
	}
}

func TestOptionsDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.Concurrency != 8 {
		t.Errorf("Concurrency = %d, want 8", o.Concurrency)
	}
	if o.MaxEndpoints != 100 {
		t.Errorf("MaxEndpoints = %d, want 100", o.MaxEndpoints)
	}
	if o.MaxEndpointsPerPage != 200 {
		t.Errorf("MaxEndpointsPerPage = %d, want 200", o.MaxEndpointsPerPage)
	}

	// An explicit negative sentinel must survive defaulting.
	u := Options{MaxEndpoints: UnlimitedEndpoints}.withDefaults()
	if u.MaxEndpoints != UnlimitedEndpoints {
		t.Errorf("MaxEndpoints = %d, want %d", u.MaxEndpoints, UnlimitedEndpoints)
	}
}
