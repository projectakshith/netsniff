// Package enumerate discovers subdomains of an apex domain.
//
// Discovery is passive-first: certificate transparency logs are queried
// before any brute force, because CT gives real names that actually have
// certificates rather than a wordlist guess. Brute force is an optional
// second pass for names CT has not seen.
//
// Every candidate is then verified by DNS lookup, so the result contains only
// names that genuinely resolve. A name in CT whose DNS was later removed is
// reported as historical, not as a live host.
package enumerate

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/resolve"
)

// DefaultConcurrency caps simultaneous DNS lookups.
const DefaultConcurrency = 20

// Options configures enumeration.
type Options struct {
	// AdditionalFallback supplies names when certificate discovery is incomplete.
	AdditionalFallback Source
	// Concurrency caps simultaneous DNS lookups. Values below 1 use the
	// default.
	Concurrency int
	// Words is the brute-force wordlist. Empty disables brute force, which is
	// the default: CT alone is quiet and needs no guessing.
	Words []string
	// MaxCandidates caps how many names are verified, protecting against a
	// CT log returning tens of thousands of names for a large domain.
	MaxCandidates int
}

// UnlimitedCandidates disables the cap when set explicitly.
const UnlimitedCandidates = -1

// DefaultMaxCandidates bounds a CT sweep.
const DefaultMaxCandidates = 500

func (o Options) withDefaults() Options {
	if o.Concurrency < 1 {
		o.Concurrency = DefaultConcurrency
	}
	if o.MaxCandidates < 1 && o.MaxCandidates != UnlimitedCandidates {
		o.MaxCandidates = DefaultMaxCandidates
	}
	return o
}

// Finder discovers subdomains.
type Finder struct {
	resolver *resolve.Resolver
	source   Source
	opts     Options
}

// New returns a Finder. A nil source uses CertificateTransparency.
func New(resolver *resolve.Resolver, source Source, opts Options) *Finder {
	if resolver == nil {
		resolver = resolve.New()
	}
	if source == nil {
		source = fallbackSource{primary: CertificateTransparency{}, secondary: CertSpotter{}}
	}
	return &Finder{
		resolver: resolver,
		source:   source,
		opts:     opts.withDefaults(),
	}
}

// Result is the output of enumeration.
type Result struct {
	// Apex is the domain that was enumerated.
	Apex         string
	CoverageNote string
	Sources      []string
	// Hosts are verified, resolving subdomains, sorted by name.
	Hosts []asset.Host
	// Unresolved are names that were discovered but do not currently resolve.
	// Kept because a stale name is still useful intelligence: it may be
	// claimable, which is a real takeover risk.
	Unresolved []string
	// Discovered counts unique candidate names, including unchecked names.
	Discovered int
	Unknown    []string
	Unchecked  []string
}

// Find enumerates subdomains of apex.
//
// A failure in the passive source is returned with whatever was found so far
// omitted; DNS verification failures are not errors, since a non-resolving
// name is the normal outcome for most candidates.
func (f *Finder) Find(ctx context.Context, apex string) (*Result, error) {
	apex = normalize(apex)
	res := &Result{Apex: apex}
	if apex == "" {
		return res, nil
	}

	source := f.source
	type sourceResult struct {
		names []string
		err   error
	}
	var additional chan sourceResult
	startAdditional := func() {
		additional = make(chan sourceResult, 1)
		go func(ch chan<- sourceResult) {
			names, err := f.opts.AdditionalFallback.Names(ctx, apex)
			ch <- sourceResult{names, err}
		}(additional)
	}
	if fallback, ok := source.(fallbackSource); ok && f.opts.AdditionalFallback != nil {
		fallback.onFallback = startAdditional
		source = fallback
	}
	names, err := source.Names(ctx, apex)
	if err != nil && f.opts.AdditionalFallback != nil && additional == nil && ctx.Err() == nil {
		startAdditional()
	}
	if err == nil || len(names) > 0 {
		switch f.source.(type) {
		case fallbackSource, CertificateTransparency:
			res.Sources = []string{"crt.sh"}
		case CertSpotter:
			res.Sources = []string{"Cert Spotter"}
		}
	}
	var notice fallbackNotice
	if errors.As(err, &notice) {
		res.CoverageNote = notice.Error()
		res.Sources = []string{"Cert Spotter"}
		err = nil
	} else if _, fallback := f.source.(fallbackSource); fallback && err != nil && len(names) > 0 {
		res.Sources = []string{"Cert Spotter"}
	}
	if additional != nil {
		result := <-additional
		extra, extraErr := buildCandidates(apex, result.names, nil), result.err
		if len(extra) > 0 {
			names = append(names, extra...)
			res.Sources = append(res.Sources, "subfinder")
		} else if extraErr == nil {
			extraErr = errors.New("subfinder: no additional names returned")
		}
		err = errors.Join(err, extraErr)
	}
	if err != nil && len(names) == 0 {
		return res, err
	}

	candidates := buildCandidates(apex, names, f.opts.Words)
	res.Discovered = len(candidates)
	batch := candidates
	if f.opts.MaxCandidates != UnlimitedCandidates && len(batch) > f.opts.MaxCandidates {
		batch = batch[:f.opts.MaxCandidates]
	}
	res.Hosts, res.Unresolved, res.Unknown = f.verify(ctx, batch)
	checked := make(map[string]bool, len(batch))
	for _, host := range res.Hosts {
		checked[host.Name] = true
	}
	for _, name := range res.Unresolved {
		checked[name] = true
	}
	for _, name := range res.Unknown {
		checked[name] = true
	}
	for _, name := range candidates {
		if !checked[name] {
			res.Unchecked = append(res.Unchecked, name)
		}
	}
	return res, errors.Join(err, ctx.Err())
}

// verify resolves every candidate concurrently.
//
// Worker count caps in-flight DNS queries; an unbounded fan-out over a large
// CT result would swamp the resolver and get the scan rate-limited.
func (f *Finder) verify(ctx context.Context, names []string) (hosts []asset.Host, unresolved, unknown []string) {
	if len(names) == 0 {
		return nil, nil, nil
	}

	workers := f.opts.Concurrency
	if workers > len(names) {
		workers = len(names)
	}

	type outcome struct {
		host asset.Host
		err  error
	}

	work := make(chan string)
	results := make(chan outcome)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range work {
				if ctx.Err() != nil {
					continue
				}
				addrs, err := f.resolver.Addresses(ctx, name)
				results <- outcome{host: asset.Host{Name: name, IPs: addrs}, err: err}
			}
		}()
	}

	// Close results once every worker is done, so the collector terminates.
	go func() {
		wg.Wait()
		close(results)
	}()

	go func() {
		defer close(work)
		for _, n := range names {
			select {
			case work <- n:
			case <-ctx.Done():
				return
			}
		}
	}()

	for r := range results {
		var dnsErr *net.DNSError
		switch {
		case r.host.Resolved():
			hosts = append(hosts, r.host)
		case r.err == nil || (errors.As(r.err, &dnsErr) && dnsErr.IsNotFound):
			unresolved = append(unresolved, r.host.Name)
		default:
			unknown = append(unknown, r.host.Name)
		}
	}

	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	sort.Strings(unresolved)
	sort.Strings(unknown)
	return hosts, unresolved, unknown
}

// buildCandidates merges discovered names with the brute-force wordlist.
func buildCandidates(apex string, names, words []string) []string {
	seen := make(map[string]struct{}, len(names)+len(words))
	out := make([]string, 0, len(names)+len(words))

	add := func(name string) {
		name = normalize(name)
		if name == "" || name == apex || !strings.HasSuffix(name, "."+apex) {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	for _, n := range names {
		add(n)
	}
	for _, w := range words {
		w = normalize(w)
		if w == "" {
			continue
		}
		add(w + "." + apex)
	}

	sort.Strings(out)
	return out
}

// normalize lowercases and strips a trailing dot or wildcard prefix.
func normalize(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	name = strings.TrimPrefix(name, "*.")
	name = strings.TrimSuffix(name, ".")
	return name
}
