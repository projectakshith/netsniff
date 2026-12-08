package report

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/projectakshith/netsniff/internal/asset"
)

func TestRawArchivePreservesCapturedBytes(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "raw-test")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	archive := &RawArchive{dir: dir}
	ep := asset.Endpoint{Scheme: asset.HTTPS, Host: "example.com", Path: "/"}
	resp := &asset.Response{
		Endpoint: ep, Body: []byte{0xff, 0, 0x7f}, Truncated: true,
		Headers: http.Header{"Content-Type": {"application/octet-stream"}},
	}
	relative, err := archive.Capture(ep, resp)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, relative)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var actual struct {
		Headers   http.Header `json:"headers"`
		Body      []byte      `json:"body_base64"`
		Truncated bool        `json:"body_truncated"`
	}
	if err := json.Unmarshal(data, &actual); err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || !actual.Truncated ||
		!reflect.DeepEqual(actual.Body, resp.Body) || !reflect.DeepEqual(actual.Headers, resp.Headers) {
		t.Fatalf("unexpected capture: %s", data)
	}
}
