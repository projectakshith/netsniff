// Package engine orchestrates the scan: it decides what to fetch, runs
// detectors over what came back, and collects everything into one result.
//
// The concurrency model has two distinct stages on purpose:
//
//	Stage 1 (target):   fetch the one requested URL.
//	Stage 2 (discovery): fetch same-host endpoints mined from stage 1.
//	Stage 3 (probes):    fetch sensitive paths, in parallel.
//
// Stage 1 must be sequential because every later decision depends on it. The
// page content decides the crawl surface, so nothing can be parallelised until
// the first response is in memory. Stages 2 and 3 are pure fan-out and are
// where the concurrency budget is spent.
package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/detect"
	"github.com/projectakshith/netsniff/internal/fetch"
	"github.com/projectakshith/netsniff/internal/finding"
)

// Options configures a Scan.
type Options struct {
	// TargetFetched optionally publishes the target response before crawling links.
	TargetFetched func(*asset.Response)
	// Capture optionally archives each retained response and must be safe
	// for concurrent calls.
	Capture func(asset.Endpoint, *asset.Response) (string, error)
	// BatchProgress optionally observes completed follow-up requests. It is
	// called serially and must return promptly.
	BatchProgress func(completed, total int)
	// Concurrency caps simultaneous in-flight requests. Values below 1 are
	// treated as 1.
	Concurrency int
	// MaxEndpoints caps how many discovered endpoints are fetched. Zero means
	// UnlimitedEndpoints; use it deliberately, since a large site will
	// otherwise pull thousands of pages.
	MaxEndpoints int
	// MaxEndpointsPerPage caps endpoints mined from a single body.
	MaxEndpointsPerPage int
	// Probes enables sensitive-path probing. Off by default: probes are
	// noticeably louder than following links, so opt-in is the honest default
	// for a tool that may be pointed at systems without authorization.
	Probes bool
	// FetchOptions are passed to the fetch client.
	FetchOptions fetch.Options
}

// UnlimitedEndpoints disables the endpoint cap when set explicitly.
const UnlimitedEndpoints = -1

// withDefaults fills zero fields.
func (o Options) withDefaults() Options {
	if o.Concurrency < 1 {
		o.Concurrency = 8
	}
	if o.MaxEndpoints < 1 && o.MaxEndpoints != UnlimitedEndpoints {
		o.MaxEndpoints = 100
	}
	if o.MaxEndpointsPerPage <= 0 {
		o.MaxEndpointsPerPage = 200
	}
	return o
}

// SubdomainInventory summarizes certificate discovery and DNS verification.
type SubdomainInventory struct {
	DiscoveryError string   `json:"discovery_error,omitempty"`
	Sources        []string `json:"sources,omitempty"`
	CoverageNote   string   `json:"coverage_note,omitempty"`
	Domain         string   `json:"domain"`
	Discovered     int      `json:"discovered"`
	Resolved       int      `json:"resolved"`
	Unresolved     []string `json:"unresolved,omitempty"`
	Unknown        []string `json:"unknown,omitempty"`
	Unchecked      []string `json:"unchecked,omitempty"`
}

// Result is the complete output of one scan.
//
// Findings and Assets are reported separately and never mixed: a discovered
// endpoint is not a vulnerability, and collapsing the two is the single most
// common confusion in recon tooling.
type Result struct {
	Observations   []Observation
	StageElapsedMS map[string]int64
	Subdomains     *SubdomainInventory
	Skipped        int
	Target         asset.Endpoint
	Host           asset.Host
	Page           *asset.Snapshot // the initially requested page
	Graph          *asset.Graph
	Findings       *finding.Set

	// Fetched counts responses successfully retrieved.
	Fetched int
	// Failed counts endpoints that errored. Reported rather than hidden: a
	// scan that silently dropped 40%% of its targets is not a clean scan.
	Failed int
	// Errors are the per-endpoint failures, bounded for readability.
	Errors []string
}

// Engine runs scans. Safe for concurrent use.
type Engine struct {
	registry *detect.Registry
	client   *fetch.Client
	opts     Options
}

// New returns an Engine.
func New(opts Options) *Engine {
	opts = opts.withDefaults()
	return &Engine{
		registry: detect.Default(),
		client:   fetch.New(opts.FetchOptions),
		opts:     opts,
	}
}

// maxRecordedErrors bounds the error slice so a comprehensively broken
// target cannot produce a million-line report.
const maxRecordedErrors = 20

// Scan runs the full pipeline against one target URL.
//
// A failure to fetch the target is returned as an error because there is
// nothing meaningful to report. Failures on discovered endpoints are recorded
// in Result.Failed instead: one dead link must not abort a scan.
func (e *Engine) Scan(ctx context.Context, target asset.Endpoint) (*Result, error) {
	if target.URL == nil {
		return nil, errors.New("engine: target has no parsed URL")
	}

	resp, err := e.client.Get(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("engine: fetch target %s: %w", target, err)
	}

	if e.opts.TargetFetched != nil {
		e.opts.TargetFetched(resp)
	}

	snap := &asset.Snapshot{
		Host:     asset.Host{Name: target.Hostname()},
		Endpoint: resp.Endpoint,
		Response: resp,
	}

	res := &Result{
		Target:       target,
		Host:         snap.Host,
		Page:         snap,
		Graph:        asset.NewGraph(),
		Findings:     finding.NewSet(),
		Fetched:      1,
		Observations: []Observation{e.observe(target, resp)},
	}

	res.Graph.AddHost(snap.Host)
	res.Graph.AddEndpoint(target)
	res.Graph.AddEndpoint(resp.Endpoint)

	// Target detectors run inline: the result is needed immediately to decide
	// what to fetch next.
	e.runDetectors(snap, res)

	discovered := detect.ExtractEndpoints(snap, e.opts.MaxEndpointsPerPage)
	fresh := discovered[:0]
	for _, ep := range discovered {
		if res.Graph.AddEndpoint(ep) {
			fresh = append(fresh, ep)
		}
	}
	discovered = fresh

	follow := e.selectEndpoints(discovered)
	probePaths := e.probeEndpoints(target)

	// Stages 2 and 3 share one worker pool. Merging them keeps the in-flight
	// request count under a single budget; splitting them into separate pools
	// would double the real concurrency and hammer the target.
	tasks := make([]asset.Endpoint, 0, len(follow)+len(probePaths))
	tasks = append(tasks, follow...)
	scheduled := make(map[string]bool, len(follow)+2)
	scheduled[target.Key()] = true
	scheduled[resp.Endpoint.Key()] = true
	for _, ep := range follow {
		scheduled[ep.Key()] = true
	}
	for _, ep := range probePaths {
		if !scheduled[ep.Key()] {
			tasks = append(tasks, ep)
			scheduled[ep.Key()] = true
		}
	}

	for _, ep := range discovered[len(follow):] {
		if !scheduled[ep.Key()] {
			res.Observations = append(res.Observations, Observation{
				RequestedURL: ep.String(), Outcome: "skipped", Reason: "endpoint limit",
			})
			res.Skipped++
		}
	}
	e.runBatch(ctx, tasks, res)

	return res, nil
}

// selectEndpoints applies the global cap to the follow set.
func (e *Engine) selectEndpoints(discovered []asset.Endpoint) []asset.Endpoint {
	if e.opts.MaxEndpoints == UnlimitedEndpoints {
		return discovered
	}
	if len(discovered) <= e.opts.MaxEndpoints {
		return discovered
	}
	return discovered[:e.opts.MaxEndpoints]
}

// probeEndpoints builds probe endpoints from the detector's probe list.
func (e *Engine) probeEndpoints(target asset.Endpoint) []asset.Endpoint {
	if !e.opts.Probes {
		return nil
	}
	paths := detect.SensitivePaths()
	out := make([]asset.Endpoint, 0, len(paths))
	for _, p := range paths {
		ep, err := endpointAt(target, p)
		if err != nil {
			continue
		}
		out = append(out, ep)
	}
	return out
}

// endpointAt returns a copy of base pointing at path, preserving scheme+host.
func endpointAt(base asset.Endpoint, path string) (asset.Endpoint, error) {
	if base.URL == nil {
		return asset.Endpoint{}, errors.New("engine: base endpoint has no URL")
	}
	u := *base.URL
	u.Path = path
	u.RawQuery = ""
	u.Fragment = ""

	return asset.Endpoint{
		Scheme: base.Scheme,
		Host:   base.Host,
		Path:   path,
		URL:    &u,
	}, nil
}

// runBatch fetches tasks concurrently and runs detectors over each response.
//
// Findings are merged through finding.Set, which deduplicates by fingerprint,
// so two workers inspecting the same URL cannot produce duplicate findings.
func (e *Engine) runBatch(ctx context.Context, tasks []asset.Endpoint, res *Result) {
	if len(tasks) == 0 {
		return
	}

	if e.opts.BatchProgress != nil {
		e.opts.BatchProgress(0, len(tasks))
	}

	workers := e.opts.Concurrency
	if workers > len(tasks) {
		workers = len(tasks)
	}

	work := make(chan int)
	outcomes := make([]Observation, len(tasks))
	for i, ep := range tasks {
		outcomes[i] = Observation{RequestedURL: ep.String(), Outcome: "skipped", Reason: "scan interrupted"}
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		fetched int
		failed  int
		errs    []string
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range work {
				ep := tasks[index]
				// Stop spending budget on a cancelled scan, but drain the
				// channel so senders do not block.
				if ctx.Err() != nil {
					continue
				}

				resp, err := e.client.Get(ctx, ep)

				mu.Lock()
				if err != nil {
					outcomes[index] = FailedObservation(ep, err)
					failed++
					if e.opts.BatchProgress != nil {
						e.opts.BatchProgress(fetched+failed, len(tasks))
					}
					if len(errs) < maxRecordedErrors {
						errs = append(errs, fmt.Sprintf("%s: %v", ep, err))
					}
					mu.Unlock()
					continue
				}
				fetched++
				if e.opts.BatchProgress != nil {
					e.opts.BatchProgress(fetched+failed, len(tasks))
				}
				mu.Unlock()
				outcomes[index] = e.observe(ep, resp)

				// Collect outside the lock: detectors do real work and must
				// not serialise the whole pool. Merge under the lock because
				// finding.Set uses a plain map and concurrent writes would
				// crash the process.
				found := e.collect(&asset.Snapshot{
					Host:     res.Host,
					Endpoint: resp.Endpoint,
					Response: resp,
				})

				mu.Lock()
				res.Findings.AddAll(found)
				mu.Unlock()
			}
		}()
	}

	for index := range tasks {
		select {
		case work <- index:
		case <-ctx.Done():
			// Cancelled: stop dispatching.
		}
	}
	close(work)
	wg.Wait()

	res.Observations = append(res.Observations, outcomes...)
	res.Fetched += fetched
	res.Failed += failed
	res.Skipped += len(tasks) - fetched - failed
	res.Errors = append(res.Errors, errs...)
}

// collect runs every detector over one snapshot and returns their findings.
//
// Detectors are pure, so this touches no shared state and is safe to call
// from any worker goroutine.
func (e *Engine) collect(snap *asset.Snapshot) []finding.Finding {
	var out []finding.Finding
	for _, d := range e.registry.Detectors() {
		out = append(out, d.Inspect(snap)...)
	}
	return out
}

// runDetectors runs every detector over one snapshot and merges the result.
// Only for single-goroutine use: finding.Set is not goroutine-safe.
func (e *Engine) runDetectors(snap *asset.Snapshot, res *Result) {
	res.Findings.AddAll(e.collect(snap))
}

// ScanHost runs host-level detectors only, for the DNS phase.
//
// Separated from Scan because it needs no HTTP response: DNS facts come from
// the resolver, so this can run before (or without) any request.
func (e *Engine) ScanHost(host asset.Host, res *Result) {
	for _, d := range e.registry.HostDetectors() {
		res.Findings.AddAll(d.InspectHost(host))
	}
}
