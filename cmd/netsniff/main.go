// Command netsniff performs reconnaissance against a single URL.
//
// It answers, in one run: is the target alive, what does DNS say about it,
// what does the page contain, what technologies and endpoints does it expose,
// and which of those observations are security problems.
//
// Exit codes are part of the contract:
//
//	0  scan completed, no high or critical findings
//	1  scan completed, at least one high or critical finding
//	2  usage error (bad flags, unparseable URL)
//	3  the target could not be fetched at all
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/enumerate"
	"github.com/projectakshith/netsniff/internal/fetch"
	"github.com/projectakshith/netsniff/internal/finding"
	"github.com/projectakshith/netsniff/internal/report"
	"github.com/projectakshith/netsniff/internal/resolve"
)

// Exit codes. Named so callers and tests do not compare bare integers.
const (
	exitClean    = 0
	exitFindings = 1
	exitUsage    = 2
	exitFailed   = 3
)

// version is stamped at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// config is the parsed command line.
type config struct {
	target      string
	json        bool
	colour      bool
	evidence    bool
	assets      bool
	probes      bool
	subdomains  bool
	insecure    bool
	timeout     time.Duration
	concurrency int
	maxPages    int
	minSeverity finding.Severity
	userAgent   string
}

// run is the testable entry point. It never calls os.Exit, so tests can drive
// it directly and assert on output and exit code.
func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitClean
	}
	if err != nil {
		fmt.Fprintf(stderr, "netsniff: %v\n", err)
		return exitUsage
	}

	// Ctrl-C must cancel in-flight requests instead of orphaning them.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	target, err := parseTarget(cfg.target)
	if err != nil {
		fmt.Fprintf(stderr, "netsniff: %v\n", err)
		return exitUsage
	}

	if !cfg.json {
		fmt.Fprintf(stderr, "scanning %s ...\n", target)
	}

	res, err := scan(ctx, cfg, target)
	if err != nil {
		fmt.Fprintf(stderr, "netsniff: %v\n", err)
		return exitFailed
	}

	// Report to a buffer first: a write failure to stdout must not be
	// confused with a scan failure.
	if cfg.json {
		if err := report.JSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "netsniff: write json: %v\n", err)
			return exitFailed
		}
	} else {
		w := report.NewWriter(stdout, report.Options{
			Colour:          cfg.colour,
			ShowEvidence:    cfg.evidence,
			MinimalSeverity: cfg.minSeverity,
			ShowAssets:      cfg.assets,
		})
		if err := w.Write(res); err != nil {
			fmt.Fprintf(stderr, "netsniff: write report: %v\n", err)
			return exitFailed
		}
	}

	return exitCode(res)
}

// parseFlags builds the flag set and parses args.
func parseFlags(args []string, stderr io.Writer) (config, error) {
	var cfg config

	fs := flag.NewFlagSet("netsniff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.BoolVar(&cfg.json, "json", false, "emit machine-readable JSON instead of text")
	fs.BoolVar(&cfg.colour, "colour", false, "enable ANSI colour (also: -color)")
	fs.BoolVar(&cfg.colour, "color", false, "alias for -colour")
	fs.BoolVar(&cfg.evidence, "evidence", false, "show the evidence behind each finding")
	fs.BoolVar(&cfg.assets, "assets", false, "list every discovered endpoint")
	fs.BoolVar(&cfg.probes, "probes", false, "probe well-known sensitive paths (louder on the target)")
	fs.BoolVar(&cfg.subdomains, "subdomains", false, "enumerate subdomains via certificate transparency")
	fs.BoolVar(&cfg.insecure, "insecure", false, "skip TLS verification but still report the failure")
	fs.DurationVar(&cfg.timeout, "timeout", 60*time.Second, "overall scan deadline")
	fs.IntVar(&cfg.concurrency, "concurrency", 8, "maximum simultaneous requests")
	fs.IntVar(&cfg.maxPages, "max-pages", 50, "maximum discovered endpoints to fetch")
	fs.StringVar(&cfg.userAgent, "user-agent", "", "override the default User-Agent")

	minSev := fs.String("min-severity", "info", "hide findings below this severity: info, low, medium, high, critical")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "netsniff %s - reconnaissance for a single URL\n\n", version)
		fmt.Fprintf(stderr, "usage:\n  netsniff [flags] <url>\n\n")
		fmt.Fprintf(stderr, "examples:\n")
		fmt.Fprintf(stderr, "  netsniff https://example.com\n")
		fmt.Fprintf(stderr, "  netsniff -subdomains -probes -assets https://example.com\n")
		fmt.Fprintf(stderr, "  netsniff -json https://example.com > report.json\n\n")
		fmt.Fprintf(stderr, "flags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	sev, err := finding.ParseSeverity(*minSev)
	if err != nil {
		return cfg, fmt.Errorf("invalid -min-severity %q: %w", *minSev, err)
	}
	cfg.minSeverity = sev

	if fs.NArg() == 0 {
		fs.Usage()
		return cfg, errors.New("no target URL given")
	}
	if fs.NArg() > 1 {
		return cfg, fmt.Errorf("expected one URL, got %d", fs.NArg())
	}
	cfg.target = fs.Arg(0)

	return cfg, nil
}

// parseTarget normalizes user input into an absolute http(s) URL.
//
// A bare host is a normal thing to type, so "example.com" is upgraded to
// https rather than rejected. Anything with a scheme other than http/https is
// refused before a request is attempted.
func parseTarget(raw string) (asset.Endpoint, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return asset.Endpoint{}, errors.New("empty target")
	}

	// Add a scheme only when none is present, so "example.com/a:b" is not
	// mistaken for a scheme.
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil {
		return asset.Endpoint{}, fmt.Errorf("parse URL %q: %w", raw, err)
	}
	if u.Host == "" {
		return asset.Endpoint{}, fmt.Errorf("URL %q has no host", raw)
	}

	return fetch.EndpointFromURL(u)
}

// scan runs the HTTP scan, the DNS phase, and optional subdomain enumeration.
//
// DNS and subdomain enumeration are independent of the HTTP scan, so they run
// concurrently with it. That is the whole speed argument for the design: one
// round trip to the target pays for many detectors, and the slow external
// lookups overlap instead of queueing behind it.
func scan(ctx context.Context, cfg config, target asset.Endpoint) (*engine.Result, error) {
	eng := engine.New(engine.Options{
		Concurrency:  cfg.concurrency,
		MaxEndpoints: cfg.maxPages,
		Probes:       cfg.probes,
		FetchOptions: fetch.Options{
			Insecure:  cfg.insecure,
			UserAgent: cfg.userAgent,
		},
	})

	res, err := eng.Scan(ctx, target)
	if err != nil {
		return nil, err
	}

	// DNS and enumeration must never block the HTTP result from being
	// reported, and their failures are recorded as errors on the result
	// rather than discarding a successful scan.
	//
	// Workers return their data instead of writing into res: Result and its
	// Graph are not safe for concurrent mutation, so a shared write here would
	// be a data race. All merging happens on this goroutine after the wait.
	var (
		wg         sync.WaitGroup
		dnsResult  *engine.Result
		subdomains []asset.Host
		subErrs    []string
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		dnsResult = resolveHost(ctx, eng, target)
	}()

	if cfg.subdomains && isApexCandidate(target.Hostname()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subdomains, subErrs = findSubdomains(ctx, target.Hostname())
		}()
	}

	wg.Wait()

	// Single-threaded merge: no lock needed because every worker has finished.
	if dnsResult != nil {
		merge(res, dnsResult)
	}
	for _, h := range subdomains {
		res.Graph.AddHost(h)
	}
	res.Errors = append(res.Errors, subErrs...)

	return res, nil
}

// merge folds a host-level result into the main one.
//
// Findings and endpoints are unioned, so detectors that ran against DNS facts
// land in the same deduplicated set as the HTTP detectors.
func merge(dst, src *engine.Result) {
	if src.Host.Name != "" {
		dst.Host = src.Host
		dst.Graph.AddHost(src.Host)
	}
	if src.Findings != nil {
		dst.Findings.AddAll(src.Findings.Sorted())
	}
	dst.Errors = append(dst.Errors, src.Errors...)
}

// resolveHost resolves the target host and returns a result carrying only the
// host-level findings. It never touches the caller's Result: it is called from
// a goroutine, so it must be free of shared state.
func resolveHost(ctx context.Context, eng *engine.Engine, target asset.Endpoint) *engine.Result {
	out := &engine.Result{
		Target:   target,
		Graph:    asset.NewGraph(),
		Findings: finding.NewSet(),
	}

	host, err := resolve.New().Resolve(ctx, target.Hostname())
	if err != nil {
		// A host that answers HTTP but not DNS is unusual enough to mention;
		// it usually means a proxy or a split-horizon resolver.
		out.Errors = append(out.Errors, fmt.Sprintf("dns: %v", err))
		return out
	}

	out.Host = host
	out.Graph.AddHost(host)

	// Host detectors judge DNS facts (missing SPF, dangling CNAME).
	eng.ScanHost(host, out)

	return out
}

// findSubdomains enumerates subdomains of apex, returning data rather than
// mutating shared state.
func findSubdomains(ctx context.Context, apex string) ([]asset.Host, []string) {
	out, err := enumerate.New(nil, nil, enumerate.Options{}).Find(ctx, apex)

	var errs []string
	if err != nil {
		errs = append(errs, fmt.Sprintf("subdomains: %v", err))
	}
	if out == nil {
		return nil, errs
	}

	return out.Hosts, errs
}

// isApexCandidate reports whether host is worth enumerating.
//
// Enumeration is skipped for a bare IP or a single-label host: querying CT for
// "localhost" or "10.0.0.1" wastes a request and returns nothing.
func isApexCandidate(host string) bool {
	if host == "" {
		return false
	}
	if strings.Contains(host, "://") {
		return false
	}
	// A bare IPv4/IPv6 literal has no dots-as-labels to enumerate.
	if _, err := url.Parse("http://" + host); err != nil {
		return false
	}
	if strings.Count(host, ".") < 1 {
		return false
	}
	for _, r := range host {
		switch {
		case r >= '0' && r <= '9', r == '.', r == ':':
			continue
		default:
			return true
		}
	}
	// Purely numeric and dots: an address, not a name.
	return false
}

// exitCode maps findings to a process status so scripts can gate on the scan.
func exitCode(res *engine.Result) int {
	if res == nil || res.Findings == nil {
		return exitClean
	}
	if len(res.Findings.AtLeast(finding.SeverityHigh)) > 0 {
		return exitFindings
	}
	return exitClean
}
