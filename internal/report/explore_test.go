package report

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/finding"
)

func TestExplorerOpensSectionsOnDemand(t *testing.T) {
	res := &engine.Result{Graph: asset.NewGraph(), Findings: finding.NewSet()}
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	res.Graph.AddHost(asset.Host{Name: "a.example.com", IPs: addrs})
	res.Graph.AddHost(asset.Host{Name: "b.example.com", IPs: addrs})
	res.Graph.AddEndpoint(asset.Endpoint{Scheme: asset.HTTPS, Host: "a.example.com", Path: "/docs"})
	res.Graph.AddEndpoint(asset.Endpoint{Scheme: asset.HTTPS, Host: "a.example.com", Path: "/style.css"})
	var out bytes.Buffer
	writer := NewWriter(&out, Options{})
	if err := writer.Explore(strings.NewReader("q\n"), res); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "192.0.2.1") || strings.Contains(out.String(), "/style.css") {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := writer.Explore(strings.NewReader("2\n3\n7\nq\n"), res); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Count(got, "192.0.2.1") != 1 || !strings.Contains(got, "b.example.com") ||
		!strings.Contains(got, "https://a.example.com/docs") ||
		strings.Count(got, "https://a.example.com/style.css") != 1 {
		t.Fatal(got)
	}
}
