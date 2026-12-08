package report

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/projectakshith/netsniff/internal/asset"
)

// RawArchive writes the bytes retained by the fetcher to separate private
// files, so parallel scans do not need to keep all response bodies in memory.
type RawArchive struct {
	dir string
}

func (r *Run) NewRawArchive() (*RawArchive, error) {
	dir := filepath.Join(r.dir, "responses")
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	return &RawArchive{dir: dir}, nil
}

// Capture writes a body file and its metadata, then returns the metadata path
// relative to the scan report.
func (a *RawArchive) Capture(ep asset.Endpoint, resp *asset.Response) (string, error) {
	file, err := os.CreateTemp(a.dir, "response-*.tmp")
	if err != nil {
		return "", err
	}
	name := file.Name()
	defer os.Remove(name)

	stem := strings.TrimSuffix(name, ".tmp")
	bodyPath := stem + ".body" + bodyExtension(resp)
	if err := os.WriteFile(bodyPath, resp.Body, 0600); err != nil {
		file.Close()
		os.Remove(bodyPath)
		return "", fmt.Errorf("save response body: %w", err)
	}
	published := false
	defer func() {
		if !published {
			os.Remove(bodyPath)
		}
	}()
	metadata := struct {
		RequestedURL string      `json:"requested_url"`
		URL          string      `json:"url"`
		Headers      http.Header `json:"headers"`
		BodyFile     string      `json:"body_file"`
		BodyBytes    int         `json:"body_bytes"`
		Truncated    bool        `json:"body_truncated"`
	}{
		RequestedURL: ep.String(), URL: resp.Endpoint.String(), Headers: resp.Headers,
		BodyFile: filepath.Base(bodyPath), BodyBytes: len(resp.Body), Truncated: resp.Truncated,
	}
	if err := json.NewEncoder(file).Encode(metadata); err != nil {
		file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	final := stem + ".json"
	if err := os.Rename(name, final); err != nil {
		return "", fmt.Errorf("publish response metadata: %w", err)
	}
	published = true
	return filepath.Join(filepath.Base(a.dir), filepath.Base(final)), nil
}

func bodyExtension(resp *asset.Response) string {
	if encoding := resp.Header("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return ".bin"
	}
	kind, _, _ := mime.ParseMediaType(resp.Header("Content-Type"))
	switch kind {
	case "text/html":
		return ".html"
	case "text/css":
		return ".css"
	case "text/javascript", "application/javascript":
		return ".js"
	case "application/json":
		return ".json"
	case "application/xml", "text/xml":
		return ".xml"
	case "text/plain":
		return ".txt"
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "image/svg+xml":
		return ".svg"
	case "application/pdf":
		return ".pdf"
	}
	if strings.HasSuffix(kind, "+json") {
		return ".json"
	}
	if strings.HasSuffix(kind, "+xml") {
		return ".xml"
	}
	return ".bin"
}
