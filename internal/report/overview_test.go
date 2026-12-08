package report

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/finding"
)

func TestOverviewPrioritizesServerAPIsAndSubdomains(t *testing.T) {
	host := asset.Host{Name: "example.com", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	target := asset.Endpoint{Scheme: asset.HTTPS, Host: host.Name, Path: "/", URL: &url.URL{Scheme: "https", Host: host.Name, Path: "/"}}
	res := &engine.Result{Target: target, Host: host, Graph: asset.NewGraph(), Findings: finding.NewSet(),
		Subdomains: &engine.SubdomainInventory{Domain: host.Name, Discovered: 2, Resolved: 1},
		Page:       &asset.Snapshot{Response: &asset.Response{Status: 200, Headers: http.Header{"Server": {"fixture"}}}},
		Observations: []engine.Observation{
			{RequestedURL: "https://example.com/api/items", Status: 200, ElapsedMS: 17, ContentType: "application/json"},
			{RequestedURL: "https://example.com/docs/reference/api", Status: 200, ContentType: "text/html"},
			{RequestedURL: "https://example.com/manifest.json", Status: 200, ContentType: "application/json"},
			{RequestedURL: "https://example.com/style.css", Status: 200, ContentType: "text/css"},
			{RequestedURL: "https://example.com/api/logo.png", Status: 200, ContentType: "image/png"},
		},
	}
	for _, endpoint := range []string{"/", "/help", "/contact"} {
		res.Findings.Add(finding.Finding{
			DetectorID: "test.csp", Severity: finding.SeverityMedium, Title: "Missing CSP",
			Asset: finding.AssetRef{URL: "https://example.com" + endpoint},
		})
	}
	res.Graph.AddHost(host)
	res.Graph.AddHost(asset.Host{Name: "app.example.com", IPs: host.IPs})
	var output bytes.Buffer
	if err := NewWriter(&output, Options{}).Overview(res); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	for _, expected := range []string{"╭", "server", "via   fixture", "candidates 1 · docs 1", "route", "type", "status", "time", "17 ms", "/api/items", "/docs/reference/api", "static assets 2", "manifest.json", "dns address", "Missing CSP (3 observations)", "subdomains  1 resolved / 2 discovered", "app.example.com"} {
		if !strings.Contains(got, expected) {
			t.Errorf("missing %q in %s", expected, got)
		}
	}
	if strings.Index(got, "/api/items") > strings.Index(got, "/docs/reference/api") ||
		strings.Index(got, "/docs/reference/api") > strings.Index(got, "manifest.json") ||
		strings.Contains(got, "style.css") || strings.Contains(got, "logo.png") ||
		strings.Count(got, "Missing CSP") != 1 {
		t.Fatal(got)
	}
	output.Reset()
	if err := JSON(&output, res); err != nil {
		t.Fatal(err)
	}
	var saved struct {
		APICandidates []string `json:"api_candidates"`
		APIDocs       []string `json:"api_docs"`
		StaticAssets  []string `json:"static_assets"`
	}
	if err := json.Unmarshal(output.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.APICandidates) != 1 || saved.APICandidates[0] != res.Observations[0].RequestedURL ||
		len(saved.APIDocs) != 1 || saved.APIDocs[0] != res.Observations[1].RequestedURL || len(saved.StaticAssets) != 2 {
		t.Fatal(output.String())
	}
}

func TestOverviewDistinguishesDiscoveryFailureFromEmptyResults(t *testing.T) {
	const reason = "crt.sh: HTTP 502\nCert Spotter: HTTP 429"
	res := &engine.Result{
		Graph: asset.NewGraph(), Findings: finding.NewSet(),
		Subdomains: &engine.SubdomainInventory{Domain: "example.com", DiscoveryError: reason},
		Errors:     []string{"subdomains: " + reason},
	}
	var output bytes.Buffer
	writer := NewWriter(&output, Options{})
	if err := writer.Overview(res); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, want := range []string{"discovery unavailable", "crt.sh: HTTP 502", "Cert Spotter: HTTP 429"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %s", want, text)
		}
	}
	if strings.Contains(text, "0 resolved / 0 discovered") || strings.Contains(text, "some checks failed") {
		t.Fatal(text)
	}
	res.Subdomains.DiscoveryError = ""
	res.Errors = nil
	output.Reset()
	if err := writer.Overview(res); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "0 resolved / 0 discovered") {
		t.Fatal(output.String())
	}
}
