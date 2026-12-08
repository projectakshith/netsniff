// Package report renders scan results for humans and machines.
//
// Two renderers exist because they answer different questions. Human output
// is ordered by severity so the loudest problems are read first. JSON output
// is a stable schema for diffing runs and feeding other tools.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/finding"
)

// ANSI colour codes. Disabled when colour is off so output stays clean in
// files and pipes.
const (
	ansiReset  = "\x1b[0m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiBold   = "\x1b[1m"
)

// severityColour maps a severity to its colour code.
func severityColour(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return ansiRed
	case finding.SeverityMedium:
		return ansiYellow
	case finding.SeverityLow, finding.SeverityInfo:
		return ansiCyan
	default:
		return ""
	}
}

// Options controls human rendering.
type Options struct {
	// Colour enables ANSI escapes. Only safe on a TTY.
	Colour bool
	// ShowEvidence prints the evidence line under each finding.
	ShowEvidence bool
	// MinimalSeverity hides findings below this severity.
	MinimalSeverity finding.Severity
	// ShowAssets lists every discovered endpoint, not just a count.
	ShowAssets bool
}

// Writer renders a scan result.
type Writer struct {
	w   io.Writer
	opt Options
}

// NewWriter returns a Writer. A zero Options renders plain, unfiltered text.
func NewWriter(w io.Writer, opt Options) *Writer {
	return &Writer{w: w, opt: opt}
}

// colour wraps s in code when colour is enabled.
func (r *Writer) colour(code, s string) string {
	if !r.opt.Colour || code == "" {
		return s
	}
	return code + s + ansiReset
}

// Write renders the result as human-readable text.
//
// Findings come first and assets last: a reader wants to know what is wrong
// before reading what was found. Assets are never presented as problems.
func (r *Writer) Write(res *engine.Result) error {
	if res == nil {
		return fmt.Errorf("report: nil result")
	}

	buffer := bufio.NewWriter(r.w)
	output := *r
	output.w = buffer
	output.header(res)
	output.target(res)
	output.findings(res)
	output.assets(res)
	output.summary(res)
	return buffer.Flush()
}

func (r *Writer) header(res *engine.Result) {
	fmt.Fprintf(r.w, "\n%s\n", r.colour(ansiBold, "netsniff report"))
	fmt.Fprintf(r.w, "%s\n\n", strings.Repeat("─", 60))
}

func (r *Writer) target(res *engine.Result) {
	status := "unreachable"
	if res.Page != nil && res.Page.Response != nil {
		status = fmt.Sprintf("http %d", res.Page.Response.Status)
	}

	fmt.Fprintf(r.w, "target  %s\n", res.Target.String())
	fmt.Fprintf(r.w, "status  %s\n", status)

	if res.Page != nil && res.Page.Response != nil {
		rt := res.Page.Response.Duration
		fmt.Fprintf(r.w, "fetched %s in %s\n", res.Page.Response.Fetched.Format("2006-01-02 15:04:05"), rt.Round(time.Millisecond))
		if res.Page.Response.RedirectBlocked {
			fmt.Fprintf(r.w, "note    blocked redirect to %s\n", displayLine(res.Page.Response.RedirectDestination, 78))
		}
		if res.Page.Response.Truncated {
			fmt.Fprintf(r.w, "%s\n", r.colour(ansiYellow, "note    body was truncated at the size limit"))
		}
	}

	if len(res.Host.IPs) > 0 {
		fmt.Fprintf(r.w, "ip      %s\n", joinAddrs(res.Host))
	}
	if res.Page != nil && res.Page.Response != nil && res.Page.Response.TLS != nil {
		t := res.Page.Response.TLS
		fmt.Fprintf(r.w, "tls     %s (%s)\n", strings.ToLower(t.VersionName()), t.Issuer)
	}
	fmt.Fprintln(r.w)
}

func (r *Writer) findings(res *engine.Result) {
	if res.Findings == nil || res.Findings.Len() == 0 {
		fmt.Fprintf(r.w, "%s\n\n", r.colour(ansiDim, "no findings."))
		return
	}

	items := res.Findings.Sorted()
	shown := 0
	for _, f := range items {
		if f.Severity < r.opt.MinimalSeverity {
			continue
		}
		shown++
		r.finding(f, shown)
	}

	hidden := len(items) - shown
	if hidden > 0 {
		fmt.Fprintf(r.w, "%s\n\n", r.colour(ansiDim,
			fmt.Sprintf("(%d finding(s) hidden below severity %s)", hidden, r.opt.MinimalSeverity)))
	} else {
		fmt.Fprintln(r.w)
	}
}

func (r *Writer) finding(f finding.Finding, n int) {
	sev := f.Severity.String()
	badge := r.colour(severityColour(f.Severity), fmt.Sprintf("[%-8s]", sev))

	fmt.Fprintf(r.w, "%s %s\n", badge, r.colour(ansiBold, f.Title))

	// The asset line is dimmed: the finding title is the headline.
	fmt.Fprintf(r.w, "           %s %s\n", r.colour(ansiDim, "at"), f.Asset.URL)

	if f.Detail != "" {
		fmt.Fprintf(r.w, "           %s\n", f.Detail)
	}
	if r.opt.ShowEvidence {
		if ev := renderEvidence(f.Evidence); ev != "" {
			fmt.Fprintf(r.w, "           %s %s\n",
				r.colour(ansiDim, "evidence:"), truncate(ev, 120))
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(r.w, "           %s %s\n",
			r.colour(ansiDim, "fix:"), f.Remediation)
	}
	fmt.Fprintf(r.w, "           %s\n\n",
		r.colour(ansiDim, fmt.Sprintf("%s · confidence %s", f.DetectorID, f.Confidence)))
}

func (r *Writer) assets(res *engine.Result) {
	if res.Graph == nil {
		return
	}

	eps := res.Graph.Endpoints()
	hosts := res.Graph.Hosts()

	fmt.Fprintf(r.w, "%s\n", r.colour(ansiBold, "assets"))
	fmt.Fprintf(r.w, "%s\n", strings.Repeat("─", 60))
	fmt.Fprintf(r.w, "hosts     %d\n", len(hosts))
	fmt.Fprintf(r.w, "endpoints %d\n", len(eps))
	r.discovery(res)

	if r.opt.ShowAssets {
		fmt.Fprintln(r.w, "\nhosts & dns")
		r.hosts(res)
		inventory := classifyEndpoints(res)
		for _, group := range []struct {
			label string
			rows  []engine.Observation
		}{{"api candidates", inventory.api}, {"api docs", inventory.docs}, {"other routes", inventory.routes}, {"static assets", inventory.assets}} {
			fmt.Fprintf(r.w, "\n%s\n", group.label)
			r.endpointRows(group.rows)
		}
	} else if len(eps) > 0 {
		fmt.Fprintf(r.w, "\n%s\n", r.colour(ansiDim, "  (use --assets to list every endpoint)"))
	}
	fmt.Fprintln(r.w)
}

func (r *Writer) discovery(res *engine.Result) {
	if subdomains := res.Subdomains; subdomains != nil {
		if subdomains.DiscoveryError != "" && subdomains.Discovered == 0 {
			fmt.Fprintln(r.w, "subdomains  discovery unavailable")
		} else {
			fmt.Fprintf(r.w, "subdomains %d discovered, %d resolved, %d unresolved, %d lookup errors, %d unchecked\n",
				subdomains.Discovered, subdomains.Resolved, len(subdomains.Unresolved), len(subdomains.Unknown), len(subdomains.Unchecked))
		}
		if len(subdomains.Sources) > 0 {
			fmt.Fprintf(r.w, "  sources %s\n", strings.Join(subdomains.Sources, ", "))
		}
		if subdomains.CoverageNote != "" {
			fmt.Fprintf(r.w, "  %s\n", subdomains.CoverageNote)
		}
	}

}

func (r *Writer) summary(res *engine.Result) {
	fmt.Fprintf(r.w, "%s\n", strings.Repeat("─", 60))

	counts := res.Findings.CountBySeverity()
	order := []finding.Severity{
		finding.SeverityCritical,
		finding.SeverityHigh,
		finding.SeverityMedium,
		finding.SeverityLow,
		finding.SeverityInfo,
	}

	tw := tabwriter.NewWriter(r.w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "severity\tcount")
	for _, s := range order {
		if counts[s] > 0 {
			fmt.Fprintf(tw, "%s\t%d\n", s, counts[s])
		}
	}
	_ = tw.Flush()

	fmt.Fprintf(r.w, "\nfetched %d  failed %d  skipped %d  findings %d\n",
		res.Fetched, res.Failed, res.Skipped, res.Findings.Len())

	if len(res.Errors) > 0 {
		fmt.Fprintf(r.w, "\n%s\n", r.colour(ansiYellow, "failures"))
		for _, e := range res.Errors {
			fmt.Fprintf(r.w, "  %s\n", e)
		}
	}
	fmt.Fprintln(r.w)
}

// responseSummary is the observable HTTP metadata safe to include without
// serializing raw headers or the response body.
type responseSummary struct {
	URL                 string         `json:"url"`
	Status              int            `json:"status"`
	FetchedAt           time.Time      `json:"fetched_at"`
	ElapsedMS           int64          `json:"elapsed_ms"`
	Truncated           bool           `json:"body_truncated"`
	Redirects           []string       `json:"redirects,omitempty"`
	RedirectDestination string         `json:"redirect_destination,omitempty"`
	RedirectBlocked     bool           `json:"redirect_blocked,omitempty"`
	TLS                 *asset.TLSInfo `json:"tls,omitempty"`
}

type jsonReport struct {
	StaticAssets   []string                   `json:"static_assets"`
	APIDocs        []string                   `json:"api_docs"`
	APICandidates  []string                   `json:"api_candidates"`
	Observations   []engine.Observation       `json:"http_observations"`
	StageElapsedMS map[string]int64           `json:"stage_elapsed_ms,omitempty"`
	SchemaVersion  int                        `json:"schema_version"`
	Target         string                     `json:"target"`
	Page           *responseSummary           `json:"page,omitempty"`
	Hosts          []asset.Host               `json:"hosts"`
	Endpoints      []string                   `json:"endpoints"`
	Findings       []finding.Finding          `json:"findings"`
	Subdomains     *engine.SubdomainInventory `json:"subdomains,omitempty"`
	Fetched        int                        `json:"fetched"`
	Failed         int                        `json:"failed"`
	Skipped        int                        `json:"skipped"`
	Errors         []string                   `json:"errors"`
}

// JSON renders a versioned report without exposing in-memory snapshots.
func JSON(w io.Writer, res *engine.Result) error {
	if res == nil {
		return fmt.Errorf("report: nil result")
	}
	out := jsonReport{
		StageElapsedMS: res.StageElapsedMS,
		APICandidates:  []string{},
		APIDocs:        []string{},
		StaticAssets:   []string{},
		Observations:   append([]engine.Observation{}, res.Observations...),
		SchemaVersion:  1, Target: res.Target.String(), Subdomains: res.Subdomains,
		Hosts: []asset.Host{}, Endpoints: []string{}, Findings: []finding.Finding{},
		Fetched: res.Fetched, Failed: res.Failed, Skipped: res.Skipped,
		Errors: append([]string{}, res.Errors...),
	}
	inventory := classifyEndpoints(res)
	for _, entry := range inventory.api {
		out.APICandidates = append(out.APICandidates, entry.RequestedURL)
	}
	for _, entry := range inventory.docs {
		out.APIDocs = append(out.APIDocs, entry.RequestedURL)
	}
	for _, entry := range inventory.assets {
		out.StaticAssets = append(out.StaticAssets, entry.RequestedURL)
	}
	sort.Strings(out.Errors)
	sort.SliceStable(out.Observations, func(i, j int) bool {
		return out.Observations[i].RequestedURL < out.Observations[j].RequestedURL
	})
	if res.Graph != nil {
		out.Hosts = res.Graph.Hosts()
		out.Endpoints = SortedEndpoints(res.Graph)
	}
	if res.Findings != nil {
		out.Findings = res.Findings.Sorted()
	}
	if res.Page != nil && res.Page.Response != nil {
		response := res.Page.Response
		out.Page = &responseSummary{
			URL: res.Page.Endpoint.String(), Status: response.Status, FetchedAt: response.Fetched,
			ElapsedMS: response.Duration.Milliseconds(), Truncated: response.Truncated,
			Redirects: response.Chain, RedirectBlocked: response.RedirectBlocked, RedirectDestination: response.RedirectDestination, TLS: response.TLS,
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// joinAddrs renders host IPs as a comma-separated list.
func joinAddrs(h asset.Host) string {
	parts := make([]string, 0, len(h.IPs))
	for _, ip := range h.IPs {
		parts = append(parts, ip.String())
	}
	return strings.Join(parts, ", ")
}

// truncate shortens s to n runes, appending an ellipsis when cut.
func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// SortedEndpoints returns graph endpoints ordered by URL, for stable diffs.
func SortedEndpoints(g *asset.Graph) []string {
	if g == nil {
		return nil
	}
	out := make([]string, 0, g.EndpointCount())
	for _, e := range g.Endpoints() {
		out = append(out, e.String())
	}
	sort.Strings(out)
	return out
}

// renderEvidence turns the sealed Evidence interface into one display line.
//
// A type switch, not reflection: evidence is a discriminated union, so adding
// a variant must force a deliberate rendering decision here rather than
// silently printing nothing.
func renderEvidence(e finding.Evidence) string {
	switch ev := e.(type) {
	case nil:
		return ""
	case finding.HeaderEvidence:
		if !ev.Present {
			return ev.Name + ": absent"
		}
		return ev.Name + ": " + ev.Value
	case finding.CookieEvidence:
		return ev.Name + " missing " + ev.Missing
	case finding.TLSEvidence:
		if ev.Issuer != "" {
			return ev.Version + " · " + ev.Issuer
		}
		return ev.Version
	case finding.DNSEvidence:
		if ev.Value != "" {
			return ev.Record + " " + ev.Name + " → " + ev.Value
		}
		return ev.Record + " " + ev.Name
	case finding.TextEvidence:
		if ev.Location != "" {
			return ev.Location + ": " + ev.Match
		}
		return ev.Match
	case finding.StatusEvidence:
		return fmt.Sprintf("http %d", ev.Status)
	case finding.TechEvidence:
		return ev.Name + " (" + ev.Signal + ")"
	default:
		return ""
	}
}
