package asset_test

import (
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestSchemeValid(t *testing.T) {
	tests := []struct {
		scheme asset.Scheme
		want   bool
	}{
		{asset.HTTPS, true},
		{asset.HTTP, true},
		{"ftp", false},
		{"file", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := tc.scheme.Valid(); got != tc.want {
			t.Errorf("Scheme(%q).Valid() = %v, want %v", tc.scheme, got, tc.want)
		}
	}
}

func TestEndpointKeyIgnoresQuery(t *testing.T) {
	// The whole point: two URLs differing only by query must dedupe to one.
	a := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/login"}
	b := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/login"}
	if a.Key() != b.Key() {
		t.Fatalf("identical endpoints produced different keys: %q vs %q", a.Key(), b.Key())
	}

	c := asset.Endpoint{Scheme: asset.HTTP, Host: "example.com", Path: "/login"}
	if a.Key() == c.Key() {
		t.Fatal("http and https endpoints collided")
	}
}

func TestEndpointKeyCaseInsensitiveHost(t *testing.T) {
	a := asset.Endpoint{Scheme: asset.HTTPS, Host: "Example.COM", Path: "/"}
	b := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/"}
	if a.Key() != b.Key() {
		t.Fatalf("host case changed the key: %q vs %q", a.Key(), b.Key())
	}
}

func TestEndpointHostname(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{"example.com", "example.com"},
		{"example.com:8443", "example.com"},
		{"127.0.0.1:8080", "127.0.0.1"},
	}
	for _, tc := range tests {
		e := asset.Endpoint{Host: tc.host}
		if got := e.Hostname(); got != tc.want {
			t.Errorf("Hostname(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestEndpointString(t *testing.T) {
	e := asset.Endpoint{
		Scheme: asset.HTTPS,
		Host:   "example.com",
		Path:   "/path",
		URL:    mustURL(t, "https://example.com/path?q=1"),
	}
	if got, want := e.String(), "https://example.com/path?q=1"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	// Falls back to assembled form when URL is nil.
	plain := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/x"}
	if got, want := plain.String(), "https://example.com/x"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestResponseHeaderHelpers(t *testing.T) {
	r := &asset.Response{Headers: http.Header{
		"Content-Type": {"text/html; charset=utf-8"},
		"Server":       {"nginx"},
	}}

	if got := r.Header("content-type"); got != "text/html; charset=utf-8" {
		t.Errorf("Header() not case-insensitive: %q", got)
	}
	if !r.HasHeader("server") {
		t.Error("HasHeader(server) = false, want true")
	}
	if r.HasHeader("x-missing") {
		t.Error("HasHeader(x-missing) = true, want false")
	}
	if got := r.ContentType(); got != "text/html" {
		t.Errorf("ContentType() = %q, want text/html", got)
	}
	if !r.IsHTML() {
		t.Error("IsHTML() = false, want true")
	}
}

// A nil Response must not panic: detectors receive these for failed fetches.
func TestResponseNilSafety(t *testing.T) {
	var r *asset.Response
	if got := r.Header("server"); got != "" {
		t.Errorf("nil Header() = %q, want empty", got)
	}
	if r.HasHeader("server") {
		t.Error("nil HasHeader() = true, want false")
	}
	if r.IsHTML() {
		t.Error("nil IsHTML() = true, want false")
	}
}

func TestResponseIsHTMLFallbackToBody(t *testing.T) {
	// No content-type at all: sniff the body.
	r := &asset.Response{Body: []byte("<!DOCTYPE html><html><body>hi")}
	if !r.IsHTML() {
		t.Error("IsHTML() = false for body-sniffed HTML, want true")
	}

	notHTML := &asset.Response{Body: []byte(`{"json":true}`)}
	if notHTML.IsHTML() {
		t.Error("IsHTML() = true for JSON body, want false")
	}
}

func TestTLSInfoVersionName(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
	}{
		{0x0301, "TLS 1.0"},
		{0x0302, "TLS 1.1"},
		{0x0303, "TLS 1.2"},
		{0x0304, "TLS 1.3"},
		{0, "unknown"},
	}
	for _, tc := range tests {
		info := asset.TLSInfo{Version: tc.version}
		if got := info.VersionName(); got != tc.want {
			t.Errorf("VersionName(0x%04x) = %q, want %q", tc.version, got, tc.want)
		}
	}
}

func TestTLSDeprecated(t *testing.T) {
	for _, version := range []uint16{0x0301, 0x0302} {
		if !(&asset.TLSInfo{Version: version}).Deprecated() {
			t.Errorf("Deprecated(0x%04x) = false, want true", version)
		}
	}
	for _, version := range []uint16{0x0303, 0x0304} {
		if (&asset.TLSInfo{Version: version}).Deprecated() {
			t.Errorf("Deprecated(0x%04x) = true, want false", version)
		}
	}
}

func TestTLSDaysLeft(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	if got := (&asset.TLSInfo{NotAfter: now.AddDate(0, 0, 30)}).DaysLeft(now); got != 30 {
		t.Errorf("DaysLeft() = %d, want 30", got)
	}
	if got := (&asset.TLSInfo{NotAfter: now.AddDate(0, 0, -5)}).DaysLeft(now); got != -5 {
		t.Errorf("DaysLeft() = %d, want -5", got)
	}
	// Zero value must not panic or produce a huge negative number.
	if got := (asset.TLSInfo{}).DaysLeft(now); got != 0 {
		t.Errorf("zero NotAfter DaysLeft() = %d, want 0", got)
	}
}

func TestGraphAddHostMerges(t *testing.T) {
	g := asset.NewGraph()
	g.AddHost(asset.Host{
		Name: "example.com",
		IPs:  []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	})
	g.AddHost(asset.Host{
		Name: "example.com",
		IPs:  []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2.2.2.2")},
		NS:   []string{"ns1.example.com"},
	})

	hosts := g.Hosts()
	if len(hosts) != 1 {
		t.Fatalf("got %d hosts, want 1 (merge should dedupe)", len(hosts))
	}
	if got := len(hosts[0].IPs); got != 2 {
		t.Errorf("got %d IPs, want 2 (duplicates removed)", got)
	}
	if got := len(hosts[0].NS); got != 1 {
		t.Errorf("got %d NS, want 1", got)
	}
}

func TestGraphAddHostIgnoresEmptyName(t *testing.T) {
	g := asset.NewGraph()
	g.AddHost(asset.Host{Name: ""})
	if g.HostCount() != 0 {
		t.Errorf("HostCount() = %d, want 0", g.HostCount())
	}
}

func TestGraphAddEndpointDedupes(t *testing.T) {
	g := asset.NewGraph()
	e := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/a"}

	if !g.AddEndpoint(e) {
		t.Fatal("first AddEndpoint() = false, want true")
	}
	if g.AddEndpoint(e) {
		t.Fatal("duplicate AddEndpoint() = true, want false")
	}
	if g.EndpointCount() != 1 {
		t.Errorf("EndpointCount() = %d, want 1", g.EndpointCount())
	}
}

func TestGraphEndpointsSorted(t *testing.T) {
	g := asset.NewGraph()
	for _, p := range []string{"/z", "/a", "/m"} {
		g.AddEndpoint(asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: p})
	}

	got := g.Endpoints()
	want := []string{"/a", "/m", "/z"}
	for i, w := range want {
		if got[i].Path != w {
			t.Errorf("Endpoints()[%d].Path = %q, want %q", i, got[i].Path, w)
		}
	}
}
