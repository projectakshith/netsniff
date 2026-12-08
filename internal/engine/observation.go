package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
)

// Observation is the stored outcome for one endpoint. Bodies and raw headers
// remain in memory while the detectors evaluate the response.
type Observation struct {
	RequestedURL        string         `json:"requested_url"`
	URL                 string         `json:"url,omitempty"`
	RawFile             string         `json:"raw_file,omitempty"`
	CaptureError        string         `json:"capture_error,omitempty"`
	Outcome             string         `json:"outcome"`
	Error               string         `json:"error,omitempty"`
	Reason              string         `json:"reason,omitempty"`
	Status              int            `json:"status,omitempty"`
	FetchedAt           *time.Time     `json:"fetched_at,omitempty"`
	ElapsedMS           int64          `json:"elapsed_ms"`
	ContentType         string         `json:"content_type,omitempty"`
	BodyBytes           *int           `json:"body_bytes,omitempty"`
	BodySHA256          string         `json:"body_sha256,omitempty"`
	Truncated           bool           `json:"body_truncated,omitempty"`
	Redirects           []string       `json:"redirects,omitempty"`
	RedirectDestination string         `json:"redirect_destination,omitempty"`
	RedirectBlocked     bool           `json:"redirect_blocked,omitempty"`
	TLS                 *asset.TLSInfo `json:"tls,omitempty"`
}

func (e *Engine) observe(ep asset.Endpoint, response *asset.Response) Observation {
	digest := sha256.Sum256(response.Body)
	size := len(response.Body)
	fetchedAt := response.Fetched
	out := Observation{
		RequestedURL: ep.String(), URL: response.Endpoint.String(), Outcome: "fetched",
		Status: response.Status, FetchedAt: &fetchedAt, ElapsedMS: response.Duration.Milliseconds(),
		ContentType: response.Header("Content-Type"), BodyBytes: &size, BodySHA256: hex.EncodeToString(digest[:]),
		Truncated: response.Truncated, Redirects: response.Chain,
		RedirectBlocked: response.RedirectBlocked, RedirectDestination: response.RedirectDestination, TLS: response.TLS,
	}
	if e.opts.Capture != nil {
		path, err := e.opts.Capture(ep, response)
		out.RawFile = path
		if err != nil {
			out.CaptureError = err.Error()
		}
	}
	return out
}

// FailedObservation records a fetch that did not yield an HTTP response.
func FailedObservation(ep asset.Endpoint, err error) Observation {
	return Observation{RequestedURL: ep.String(), Outcome: "failed", Error: err.Error()}
}
