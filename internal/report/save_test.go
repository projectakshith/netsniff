package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectakshith/netsniff/internal/engine"
)

func TestSaveCreatesPrivateCompleteReport(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scans")
	res := &engine.Result{Observations: []engine.Observation{
		{RequestedURL: "https://example.com/b", Outcome: "skipped", Reason: "endpoint limit"},
		{RequestedURL: "https://example.com/a", Outcome: "fetched", Status: 200},
	}}
	path, err := save(root, res)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded jsonReport
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || len(entries) != 1 || filepath.Ext(path) != ".json" ||
		len(decoded.Observations) != 2 || decoded.Observations[0].Status != 200 {
		t.Fatalf("unexpected saved report %s: %s", path, body)
	}
}
