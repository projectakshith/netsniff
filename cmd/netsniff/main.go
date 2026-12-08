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
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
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
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// config is the parsed command line.
type config struct {
	target      string
	json        bool
	quiet       bool
	interactive bool
	save        bool
	saveRaw     bool
	outDir      string
	colour      bool
	evidence    bool
	assets      bool
	probes      bool
	subdomains  bool
	subfinder   bool
	insecure    bool
	timeout     time.Duration
	concurrency int
	maxPages    int
	minSeverity finding.Severity
	userAgent   string
}

// run is the testable entry point. It never calls os.Exit, so tests can drive
// it directly and assert on output and exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "compare":
			return runCompare(args[1:], stdout, stderr)
		case "har":
			return runHAR(args[1:], stdout, stderr)
		}
	}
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

	var output *report.Run
	var archive *report.RawArchive
	if cfg.save {
		output, err = report.NewRun(cfg.outDir, target.Hostname())
		if err != nil {
			fmt.Fprintf(stderr, "netsniff: create run directory: %v\n", err)
			return exitFailed
		}
		if cfg.saveRaw {
			archive, err = output.NewRawArchive()
			if err != nil {
				fmt.Fprintf(stderr, "netsniff: create raw archive: %v\n", err)
				return exitFailed
			}
		}
	}
	var progress *scanProgress
	if !cfg.json && !cfg.quiet {
		progress = newScanProgress(stderr, target.Hostname(), isTerminal(stderr))
	}

	res, err := scan(ctx, cfg, target, progress, archive)
	progress.close()
	if err != nil {
		fmt.Fprintf(stderr, "netsniff: %v\n", err)
	}

	var saveErr error
	captureFailures := 0
	for _, observation := range res.Observations {
		if observation.CaptureError != "" {
			captureFailures++
		}
	}
	if captureFailures > 0 {
		fmt.Fprintf(stderr, "netsniff: could not archive %d responses; see capture_error in the report\n", captureFailures)
	}
	if cfg.save {
		var path string
		path, saveErr = output.Save(res)
		if saveErr != nil {
			fmt.Fprintf(stderr, "netsniff: save report: %v\n", saveErr)
		} else if !cfg.quiet && !cfg.json {
			if cwd, cwdErr := os.Getwd(); cwdErr == nil {
				if relative, relErr := filepath.Rel(cwd, path); relErr == nil && len(relative) < len(path) {
					path = relative
				}
			}
			fmt.Fprintf(stderr, "  saved  %s\n", path)
		}
	}

	// Render partial results even when the initial HTTP fetch failed.
	if cfg.json {
		if err := report.JSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "netsniff: write json: %v\n", err)
			return exitFailed
		}
	} else {
		w := report.NewWriter(stdout, report.Options{
			Colour:          cfg.colour || (isTerminal(stdout) && os.Getenv("NO_COLOR") == ""),
			ShowEvidence:    cfg.evidence,
			MinimalSeverity: cfg.minSeverity,
			ShowAssets:      cfg.assets,
		})
		write := w.Write
		inFile, _ := stdin.(*os.File)
		if cfg.interactive &&
			inFile != nil && isTerminal(inFile) && isTerminal(stdout) {
			// Let Ctrl-C exit the explorer after the scan has completed.
			stop()
			write = func(result *engine.Result) error { return w.Explore(stdin, result) }
		} else if cfg.interactive && !cfg.assets && !cfg.evidence {
			write = w.Overview
		}
		if err := write(res); err != nil {
			fmt.Fprintf(stderr, "netsniff: write report: %v\n", err)
			return exitFailed
		}
	}

	if err != nil || saveErr != nil || captureFailures > 0 {
		return exitFailed
	}
	return exitCode(res)
}

// parseFlags builds the flag set and parses args.
func parseFlags(args []string, stderr io.Writer) (config, error) {
	var cfg config

	fs := flag.NewFlagSet("netsniff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&cfg.outDir, "out-dir", "netsniff-runs", "directory for saved scan runs")
	fs.BoolVar(&cfg.saveRaw, "save-raw", false, "archive response headers and bodies in local files")
	fs.BoolVar(&cfg.save, "save", true, "save the json report locally")
	fs.BoolVar(&cfg.interactive, "interactive", true, "browse report sections when using a terminal")
	fs.BoolVar(&cfg.quiet, "quiet", false, "suppress scan progress")
	fs.BoolVar(&cfg.json, "json", false, "emit the full machine-readable JSON report")
	fs.BoolVar(&cfg.colour, "colour", false, "force ansi colour (also: -color)")
	fs.BoolVar(&cfg.colour, "color", false, "alias for -colour")
	fs.BoolVar(&cfg.evidence, "evidence", false, "show the evidence behind each finding")
	fs.BoolVar(&cfg.assets, "assets", false, "list every discovered endpoint")
	fs.BoolVar(&cfg.probes, "probes", false, "probe well-known sensitive paths (louder on the target)")
	fs.BoolVar(&cfg.subfinder, "subfinder", false, "try installed subfinder when certificate discovery is incomplete")
	fs.BoolVar(&cfg.subdomains, "subdomains", true, "discover subdomains via certificate logs and verify their dns")
	fs.BoolVar(&cfg.insecure, "insecure", false, "skip tls verification but still report the failure")
	fs.DurationVar(&cfg.timeout, "timeout", 60*time.Second, "overall scan deadline")
	fs.IntVar(&cfg.concurrency, "concurrency", 8, "maximum simultaneous requests")
	fs.IntVar(&cfg.maxPages, "max-pages", 50, "maximum discovered endpoints to fetch")
	fs.StringVar(&cfg.userAgent, "user-agent", "", "override the default User-Agent")

	minSev := fs.String("min-severity", "info", "filter text findings below this severity: info, low, medium, high, critical")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "netsniff %s - reconnaissance for a single url\n\n", version)
		fmt.Fprintf(stderr, "usage:\n  netsniff [flags] <url>\n  netsniff compare <before.json> <after.json>\n  netsniff har [-details] <capture.har|directory>\n\n")
		fmt.Fprintf(stderr, "examples:\n")
		fmt.Fprintf(stderr, "  netsniff https://example.com\n")
		fmt.Fprintf(stderr, "  netsniff -assets https://example.com\n")
		fmt.Fprintf(stderr, "  netsniff -json https://example.com > report.json\n\n")
		fmt.Fprintf(stderr, "flags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	if cfg.subfinder && !cfg.subdomains {
		return cfg, errors.New("-subfinder requires subdomain discovery")
	}
	if cfg.saveRaw && !cfg.save {
		return cfg, errors.New("-save-raw requires -save")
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
		return cfg, fmt.Errorf("expected one url, got %d", fs.NArg())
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
		return asset.Endpoint{}, fmt.Errorf("parse url %q: %w", raw, err)
	}
	if u.Host == "" {
		return asset.Endpoint{}, fmt.Errorf("url %q has no host", raw)
	}

	return fetch.EndpointFromURL(u)
}

// scan runs the HTTP scan, the DNS phase, and optional subdomain enumeration.
//
// DNS and subdomain enumeration are independent of the HTTP scan, so they run
// concurrently with it. That is the whole speed argument for the design: one
// round trip to the target pays for many detectors, and the slow external
// lookups overlap instead of queueing behind it.
func scan(ctx context.Context, cfg config, target asset.Endpoint, progress *scanProgress, archive *report.RawArchive) (*engine.Result, error) {
	opts := engine.Options{
		Concurrency:  cfg.concurrency,
		MaxEndpoints: cfg.maxPages,
		Probes:       cfg.probes,
		FetchOptions: fetch.Options{
			Insecure:  cfg.insecure,
			UserAgent: cfg.userAgent,
		},
	}
	if progress != nil {
		opts.BatchProgress = progress.endpoints
		opts.TargetFetched = func(response *asset.Response) {
			progress.ready("target", fmt.Sprintf("http %d · %d ms", response.Status, response.Duration.Milliseconds()))
		}
	}
	if archive != nil {
		opts.Capture = archive.Capture
	}
	eng := engine.New(opts)

	// Workers return their data instead of writing into res: Result and its
	// Graph are not safe for concurrent mutation, so a shared write here would
	// be a data race. All merging happens on this goroutine after the wait.
	var (
		wg         sync.WaitGroup
		dnsResult  *engine.Result
		subdomains *enumerate.Result
		subErr     error
		dnsElapsed time.Duration
		ctElapsed  time.Duration
	)

	progress.start(httpStage)
	progress.start(dnsStage)
	wg.Add(1)
	go func() {
		defer wg.Done()
		started := time.Now()
		dnsResult = resolveHost(ctx, eng, target)
		dnsElapsed = time.Since(started)
		status := "ok"
		if len(dnsResult.Errors) > 0 {
			status = "warn"
		}
		detail := fmt.Sprintf("%d ips · %d ns · %d mx · %d txt",
			len(dnsResult.Host.IPs), len(dnsResult.Host.NS), len(dnsResult.Host.MX), len(dnsResult.Host.TXT))
		if len(dnsResult.Host.IPs) > 0 {
			detail = dnsResult.Host.IPs[0].String() + " · " + detail
		}
		progress.finish(dnsStage, status, detail)
	}()

	if cfg.subdomains && isApexCandidate(target.Hostname()) {
		progress.start(subdomainStage)
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			opts := enumerate.Options{}
			if cfg.subfinder {
				opts.AdditionalFallback = enumerate.Subfinder{}
			}
			subdomains, subErr = enumerate.New(nil, nil, opts).Find(ctx, target.Hostname())
			ctElapsed = time.Since(started)
			status := "ok"
			if subErr != nil || subdomains.CoverageNote != "" || len(subdomains.Unknown)+len(subdomains.Unchecked) > 0 {
				status = "warn"
			}
			detail := fmt.Sprintf("%d discovered · %d resolved · %d unchecked",
				subdomains.Discovered, len(subdomains.Hosts), len(subdomains.Unchecked))
			if subErr != nil && subdomains.Discovered == 0 {
				detail = "discovery unavailable"
			}
			progress.finish(subdomainStage, status, detail)
		}()
	}

	httpStarted := time.Now()
	res, err := eng.Scan(ctx, target)
	httpElapsed := time.Since(httpStarted)
	if err != nil {
		progress.finish(httpStage, "fail", "target could not be fetched")
	} else {
		status := "ok"
		if res.Failed+res.Skipped > 0 || res.Page.Response.RedirectBlocked {
			status = "warn"
		}
		progress.finish(httpStage, status, fmt.Sprintf("%d fetched · %d failed · %d skipped · %d findings",
			res.Fetched, res.Failed, res.Skipped, res.Findings.Len()))
	}
	wg.Wait()
	if err != nil {
		res = &engine.Result{Target: target, Graph: asset.NewGraph(), Findings: finding.NewSet(), Failed: 1, Errors: []string{err.Error()}}
		res.Graph.AddEndpoint(target)
		res.Observations = []engine.Observation{engine.FailedObservation(target, err)}
	}

	res.StageElapsedMS = map[string]int64{"http": httpElapsed.Milliseconds(), "dns": dnsElapsed.Milliseconds()}

	// Single-threaded merge: no lock needed because every worker has finished.
	if dnsResult != nil {
		merge(res, dnsResult)
	}
	if subdomains != nil {
		res.StageElapsedMS["subdomains"] = ctElapsed.Milliseconds()
		for _, host := range subdomains.Hosts {
			res.Graph.AddHost(host)
		}
		res.Subdomains = &engine.SubdomainInventory{
			Sources: subdomains.Sources, CoverageNote: subdomains.CoverageNote, Domain: subdomains.Apex, Discovered: subdomains.Discovered, Resolved: len(subdomains.Hosts),
			Unresolved: subdomains.Unresolved, Unknown: subdomains.Unknown,
			Unchecked: subdomains.Unchecked,
		}
	}
	if subErr != nil {
		res.Subdomains.DiscoveryError = subErr.Error()
		res.Errors = append(res.Errors, fmt.Sprintf("subdomains: %v", subErr))
	}
	return res, err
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
	out.Host = host
	if err != nil {
		// A host that answers HTTP but not DNS is unusual enough to mention;
		// it usually means a proxy or a split-horizon resolver.
		out.Errors = append(out.Errors, fmt.Sprintf("dns: %v", err))
	}

	// Host detectors judge DNS facts (missing SPF, dangling CNAME).
	eng.ScanHost(host, out)

	return out
}

// isApexCandidate skips IP literals and local single-label names.
func isApexCandidate(host string) bool {
	_, err := netip.ParseAddr(host)
	return err != nil && strings.Contains(strings.TrimSuffix(host, "."), ".")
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
