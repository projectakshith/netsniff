// Package detect holds the detector contract and the built-in detector set.
//
// The architecture rule this package enforces: a detector is a pure function
// from an already-captured Snapshot to findings. It must never perform I/O.
// Everything a detector needs was captured by the single fetch, so adding a
// detector costs zero additional network traffic.
//
// A detector that wants to know something the fetch did not capture has two
// legitimate options: capture it in fetch, or discover a new endpoint to
// fetch. It must not open its own connection.
package detect

import (
	"sort"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/finding"
)

// Detector inspects one fetched endpoint.
//
// Inspect must be pure and must not mutate the Snapshot. It is called
// concurrently for different snapshots, so implementations may not hold
// mutable state without their own synchronisation.
type Detector interface {
	// ID is a stable, dotted identifier such as "headers.hsts". It is part of
	// the finding fingerprint, so renaming it makes findings look new. Treat
	// these as a public API.
	ID() string
	Category() finding.Category
	Inspect(snap *asset.Snapshot) []finding.Finding
}

// HostDetector inspects DNS facts for a host, with no HTTP response involved.
//
// Kept as a separate interface rather than a nil-Response special case, so
// response detectors never need a nil check on Snapshot.Response.
type HostDetector interface {
	ID() string
	Category() finding.Category
	InspectHost(host asset.Host) []finding.Finding
}

// Registry is an ordered collection of detectors.
//
// Not safe for concurrent use during registration. Registration happens once
// at startup, then Detectors() is read-only and safe to call from workers.
type Registry struct {
	detectors     map[string]Detector
	hostDetectors map[string]HostDetector
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		detectors:     make(map[string]Detector),
		hostDetectors: make(map[string]HostDetector),
	}
}

// Register adds a response detector. A later registration with the same ID
// replaces the earlier one.
func (r *Registry) Register(d Detector) {
	r.detectors[d.ID()] = d
}

// RegisterHost adds a host detector.
func (r *Registry) RegisterHost(d HostDetector) {
	r.hostDetectors[d.ID()] = d
}

// Detectors returns response detectors ordered by ID.
//
// Ordering is fixed so that detector output is reproducible run to run, and
// so tests do not depend on map iteration.
func (r *Registry) Detectors() []Detector {
	out := make([]Detector, 0, len(r.detectors))
	for _, d := range r.detectors {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// HostDetectors returns host detectors ordered by ID.
func (r *Registry) HostDetectors() []HostDetector {
	out := make([]HostDetector, 0, len(r.hostDetectors))
	for _, d := range r.hostDetectors {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// Default returns a Registry with every built-in detector registered.
func Default() *Registry {
	r := NewRegistry()

	r.Register(HeaderDetector{})
	r.Register(TLSDetector{})
	r.Register(CookieDetector{})
	r.Register(CORSDetector{})
	r.Register(TechDetector{})
	r.Register(ContentDetector{})
	r.Register(SensitivePathDetector{})

	r.RegisterHost(DNSSecurityDetector{})

	return r
}

// newFinding assembles a Finding with the detector's identity filled in.
//
// Centralising this is what keeps detector code short and prevents the
// per-detector drift where one forgets to set Category or Asset.
func newFinding(
	d Detector,
	snap *asset.Snapshot,
	title string,
	sev finding.Severity,
	conf finding.Confidence,
	ev finding.Evidence,
	detail string,
) finding.Finding {
	f := finding.Finding{
		DetectorID: d.ID(),
		Title:      title,
		Asset:      assetRef(snap),
		Category:   d.Category(),
		Severity:   sev,
		Confidence: conf,
		Evidence:   ev,
		Detail:     detail,
	}
	f.ID = finding.Fingerprint(f)
	return f
}

// newHostFinding assembles a Finding about a host rather than an endpoint.
func newHostFinding(
	d HostDetector,
	host asset.Host,
	title string,
	sev finding.Severity,
	conf finding.Confidence,
	ev finding.Evidence,
	detail string,
) finding.Finding {
	f := finding.Finding{
		DetectorID: d.ID(),
		Title:      title,
		Asset:      finding.AssetRef{Host: host.Name},
		Category:   d.Category(),
		Severity:   sev,
		Confidence: conf,
		Evidence:   ev,
		Detail:     detail,
	}
	f.ID = finding.Fingerprint(f)
	return f
}

// assetRef identifies the snapshot's endpoint, falling back to the URL's host
// when DNS resolution did not populate Host.Name.
func assetRef(snap *asset.Snapshot) finding.AssetRef {
	host := snap.Host.Name
	if host == "" {
		host = snap.Endpoint.Hostname()
	}
	return finding.AssetRef{URL: snap.URL(), Host: host}
}
