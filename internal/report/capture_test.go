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
		BodyFile  string      `json:"body_file"`
		BodyBytes int         `json:"body_bytes"`
		Truncated bool        `json:"body_truncated"`
	}
	if err := json.Unmarshal(data, &actual); err != nil {
		t.Fatal(err)
	}
	bodyPath := filepath.Join(filepath.Dir(path), actual.BodyFile)
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		t.Fatal(err)
	}
	bodyInfo, err := os.Stat(bodyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || bodyInfo.Mode().Perm() != 0600 ||
		!actual.Truncated || actual.BodyBytes != len(resp.Body) || filepath.Ext(bodyPath) != ".bin" ||
		!reflect.DeepEqual(body, resp.Body) || !reflect.DeepEqual(actual.Headers, resp.Headers) {
		t.Fatalf("unexpected capture: %s", data)
	}
}

func TestBodyExtensionUsesContentType(t *testing.T) {
	for _, tc := range []struct{ kind, encoding, extension string }{
		{"text/html; charset=utf-8", "", ".html"},
		{"application/problem+json", "", ".json"},
		{"image/png", "", ".png"},
		{"text/html", "gzip", ".bin"},
	} {
		resp := &asset.Response{Headers: http.Header{
			"Content-Type": {tc.kind}, "Content-Encoding": {tc.encoding},
		}}
		if got := bodyExtension(resp); got != tc.extension {
			t.Errorf("content type %q, encoding %q: got %q, want %q", tc.kind, tc.encoding, got, tc.extension)
		}
	}
}
