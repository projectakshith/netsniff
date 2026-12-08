package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareFilesShowsChangesAndQualifiesPartialCoverage(t *testing.T) {
	dir := t.TempDir()
	before := filepath.Join(dir, "before.json")
	after := filepath.Join(dir, "after.json")
	for path, data := range map[string]string{
		before: `{"schema_version":1,"target":"https://example.com","hosts":[{"Name":"example.com","IPs":["192.0.2.1"]}],
			"endpoints":["https://example.com/help"],"findings":[{"id":"f1","title":"Weak policy","confidence":"confirmed","asset":{"url":"https://example.com"}}]}`,
		after: `{"schema_version":1,"target":"https://example.com","hosts":[{"Name":"example.com","IPs":["192.0.2.2"]}],
			"endpoints":["https://example.com/docs"],"findings":[],"skipped":2}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := CompareFiles(&out, before, after); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"coverage was limited", "+ endpoint", "finding no longer observed", "192.0.2.1 → 192.0.2.2"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}
