package report

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/projectakshith/netsniff/internal/asset"
)

// RawArchive writes the bytes retained by the fetcher to separate private
// files, so parallel scans do not need to keep all response bodies in memory.
type RawArchive struct {
	dir string
}

func NewRawArchive() (*RawArchive, error) {
	dir, err := scanDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	archive, err := os.MkdirTemp(dir, "raw-*")
	if err != nil {
		return nil, err
	}
	return &RawArchive{dir: archive}, nil
}

// Capture writes one response and returns its path relative to the report.
func (a *RawArchive) Capture(ep asset.Endpoint, resp *asset.Response) (string, error) {
	file, err := os.CreateTemp(a.dir, "response-*.tmp")
	if err != nil {
		return "", err
	}
	name := file.Name()
	defer os.Remove(name)
	raw := struct {
		RequestedURL string      `json:"requested_url"`
		URL          string      `json:"url"`
		Headers      http.Header `json:"headers"`
		Body         []byte      `json:"body_base64"`
		Truncated    bool        `json:"body_truncated"`
	}{ep.String(), resp.Endpoint.String(), resp.Headers, resp.Body, resp.Truncated}
	if err := json.NewEncoder(file).Encode(raw); err != nil {
		file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	final := name[:len(name)-len(".tmp")] + ".json"
	if err := os.Rename(name, final); err != nil {
		return "", fmt.Errorf("publish raw response: %w", err)
	}
	return filepath.Join(filepath.Base(a.dir), filepath.Base(final)), nil
}
