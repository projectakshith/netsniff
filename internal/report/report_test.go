package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/finding"
)

func TestJSONIncludesInventoryAndFindingsWithoutRawResponse(t *testing.T) {
	endpoint := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/"}
	res := &engine.Result{
		Target: endpoint, Graph: asset.NewGraph(), Findings: finding.NewSet(),
		Page: &asset.Snapshot{Endpoint: endpoint, Response: &asset.Response{
			Status: 200, Body: []byte("unredacted body"),
			Headers: http.Header{"Set-Cookie": {"session=private"}},
		}},
		Subdomains: &engine.SubdomainInventory{Domain: "example.com", Discovered: 3, Resolved: 1, Unchecked: []string{"a.example.com", "b.example.com"}},
	}
	res.Graph.AddHost(asset.Host{Name: "www.example.com"})
	res.Graph.AddEndpoint(endpoint)
	res.Findings.Add(finding.Finding{DetectorID: "test", Title: "Example finding"})

	var buf bytes.Buffer
	if err := JSON(&buf, res); err != nil {
		t.Fatal(err)
	}
	var out struct {
		SchemaVersion int `json:"schema_version"`
		Findings      []json.RawMessage
		Hosts         []asset.Host
		Endpoints     []string
		Page          *responseSummary
		Subdomains    *engine.SubdomainInventory
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SchemaVersion != 1 || len(out.Findings) != 1 || len(out.Endpoints) != 1 ||
		len(out.Hosts) != 1 || out.Page == nil || out.Page.Status != 200 ||
		out.Subdomains == nil || len(out.Subdomains.Unchecked) != 2 {
		t.Fatalf("incomplete JSON report: %s", &buf)
	}
	if bytes.Contains(buf.Bytes(), []byte("session=private")) ||
		bytes.Contains(buf.Bytes(), []byte("dW5yZWRhY3RlZCBib2R5")) {
		t.Fatal("report contains raw response data")
	}
}

type closedWriter struct{}

func (closedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestTextReportsWriteFailure(t *testing.T) {
	w := NewWriter(closedWriter{}, Options{})
	if err := w.Write(&engine.Result{Findings: finding.NewSet()}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("got %v, want closed pipe", err)
	}
}
