package har

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectoryDetailsPreservesSessionsAndReportsBadFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	const session = `{"log":{"creator":{"name":"fixture","version":"1"},"pages":[{"id":"page-1"}],"entries":[],"_extra":"vendor field"}}`
	for file, data := range map[string]string{
		"nested/valid.HAR": session, "invalid.har": "{}",
		"second.har": session, "ignore.txt": "ignore",
	} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := AnalyzePath(&out, root, true)
	if err == nil || !strings.Contains(err.Error(), "1 of 3") {
		t.Fatalf("unexpected error: %v", err)
	}
	var captures []captureReport
	if err := json.Unmarshal(out.Bytes(), &captures); err != nil {
		t.Fatal(err)
	}
	if len(captures) != 3 || captures[0].Error == "" || captures[1].File != "nested/valid.HAR" ||
		!bytes.Equal(captures[1].Session, []byte(session)) || !bytes.Equal(captures[2].Session, []byte(session)) {
		t.Fatal(out.String())
	}
}
