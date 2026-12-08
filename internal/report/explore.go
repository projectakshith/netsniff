package report

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/projectakshith/netsniff/internal/engine"
	"github.com/projectakshith/netsniff/internal/finding"
)

// Explore lets a terminal user open sections of an already completed scan.
func (r *Writer) Explore(input io.Reader, res *engine.Result) error {
	reader := bufio.NewScanner(input)
	if err := r.Overview(res); err != nil {
		return err
	}
	for {
		if _, err := fmt.Fprint(r.w, "\n[1] findings  [2] hosts & dns  [3] api & endpoints\n[4] http & tls  [5] coverage  [0] overview\nsection or [enter] to finish › "); err != nil {
			return err
		}
		if !reader.Scan() {
			return reader.Err()
		}
		switch strings.ToLower(strings.TrimSpace(reader.Text())) {
		case "", "q", "quit":
			return nil
		case "0":
			if err := r.Overview(res); err != nil {
				return err
			}
		case "1", "2", "3", "4", "5":
			if err := r.openSection(reader, res, strings.TrimSpace(reader.Text())); err != nil {
				return err
			}
		default:
			if _, err := fmt.Fprintln(r.w, "choose a section from 0 to 5, or q."); err != nil {
				return err
			}
		}
	}
}

// Overview prints the results most readers need before opening details.
func (r *Writer) Overview(res *engine.Result) error {
	buffer := bufio.NewWriter(r.w)
	fmt.Fprintf(buffer, "\n%s  %s\n", r.colour(ansiBold, "scan overview"), res.Target.String())
	serverBox(buffer, res)
	overviewInventory(buffer, res)
	table := tabwriter.NewWriter(buffer, 0, 0, 3, ' ', 0)
	fmt.Fprintf(table, "\n  inventory\t%d hosts\t%d endpoints\n", res.Graph.HostCount(), res.Graph.EndpointCount())
	fmt.Fprintf(table, "  coverage\t%d fetched\t%d failed · %d skipped\n", res.Fetched, res.Failed, res.Skipped)
	counts := res.Findings.CountBySeverity()
	fmt.Fprintf(table, "  findings\t%d total\t%d critical · %d high · %d medium\n",
		res.Findings.Len(), counts[finding.SeverityCritical], counts[finding.SeverityHigh], counts[finding.SeverityMedium])
	if err := table.Flush(); err != nil {
		return err
	}
	if len(res.Errors) > 0 || (res.Subdomains != nil && res.Subdomains.CoverageNote != "") {
		reason := "some checks failed"
		if res.Subdomains != nil && res.Subdomains.CoverageNote != "" {
			reason = "certificate discovery used a limited fallback"
		}
		fmt.Fprintf(buffer, "  partial coverage · %s [5]\n", reason)
	}
	minimum := max(r.opt.MinimalSeverity, finding.SeverityMedium)
	type findingGroup struct {
		severity finding.Severity
		title    string
	}
	var groups []findingGroup
	countByGroup := make(map[findingGroup]int)
	for _, item := range res.Findings.Sorted() {
		if item.Severity < minimum {
			break
		}
		group := findingGroup{item.Severity, item.Title}
		if countByGroup[group] == 0 {
			groups = append(groups, group)
		}
		countByGroup[group]++
	}
	if len(groups) > 0 {
		fmt.Fprintln(buffer, "\n  top findings")
	}
	for _, group := range groups[:min(3, len(groups))] {
		suffix := ""
		if count := countByGroup[group]; count > 1 {
			suffix = fmt.Sprintf(" (%d observations)", count)
		}
		severity := r.colour(severityColour(group.severity), fmt.Sprintf("%-8s", group.severity))
		fmt.Fprintf(buffer, "  %s  %s%s\n", severity, group.title, suffix)
	}
	return buffer.Flush()
}

func (r *Writer) openSection(reader *bufio.Scanner, res *engine.Result, choice string) error {
	var body bytes.Buffer
	section := *r
	section.w = &body
	title := ""
	switch choice {
	case "1":
		title = "findings"
		section.opt.ShowEvidence = true
		section.findings(res)
	case "2":
		title = "hosts & dns"
		section.hosts(res)
	case "3":
		title = "api & endpoints"
		section.endpoints(res)
	case "4":
		title = "http & tls"
		section.target(res)
		if res.Page != nil && res.Page.Response != nil {
			for _, hop := range res.Page.Response.Chain {
				fmt.Fprintln(&body, "redirect", hop)
			}
			fmt.Fprintln(&body, "effective url", res.Page.Endpoint.String())
			if tls := res.Page.Response.TLS; tls != nil {
				fmt.Fprintf(&body, "certificate %s\nvalid until %s\n", tls.Subject, tls.NotAfter.Format("2006-01-02"))
			}
		}
	case "5":
		title = "coverage"
		section.discovery(res)
		section.summary(res)
		for _, stage := range []string{"http", "dns", "subdomains"} {
			if ms, ok := res.StageElapsedMS[stage]; ok {
				fmt.Fprintf(&body, "  %s  %d ms\n", stage, ms)
			}
		}
	}
	lines := strings.Split(strings.TrimSpace(body.String()), "\n")
	const pageSize = 16
	for page := 0; page*pageSize < len(lines); page++ {
		start := page * pageSize
		end := min(start+pageSize, len(lines))
		if _, err := fmt.Fprintf(r.w, "\n%s  %d/%d\n\n%s\n", r.colour(ansiBold, title),
			page+1, (len(lines)+pageSize-1)/pageSize, strings.Join(lines[start:end], "\n")); err != nil {
			return err
		}
		if end < len(lines) {
			if _, err := fmt.Fprint(r.w, "\n[enter] more  [b] back › "); err != nil {
				return err
			}
			if !reader.Scan() {
				return reader.Err()
			}
			if strings.TrimSpace(reader.Text()) != "" {
				return nil
			}
		}
	}
	return nil
}

func (r *Writer) hosts(res *engine.Result) {
	if res.Graph == nil {
		return
	}
	groups := make(map[string][]string)
	for _, host := range res.Graph.Hosts() {
		addrs := joinAddrs(host)
		if addrs == "" {
			addrs = "no addresses recorded"
		}
		groups[addrs] = append(groups[addrs], host.Name)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return groups[keys[i]][0] < groups[keys[j]][0] })
	for _, key := range keys {
		fmt.Fprintf(r.w, "  %d hosts · %s\n", len(groups[key]), key)
		for _, name := range groups[key] {
			fmt.Fprintf(r.w, "    %s\n", name)
		}
	}
	if sub := res.Subdomains; sub != nil {
		for _, group := range []struct {
			label string
			names []string
		}{{"no dns addresses", sub.Unresolved}, {"dns lookup failed", sub.Unknown}, {"dns unchecked", sub.Unchecked}} {
			if len(group.names) == 0 {
				continue
			}
			fmt.Fprintf(r.w, "  %s (%d)\n", group.label, len(group.names))
			for _, name := range group.names {
				fmt.Fprintf(r.w, "    %s\n", name)
			}
		}
	}
	if res.Host.CNAME != "" {
		fmt.Fprintln(r.w, "\n  cname", res.Host.CNAME)
	}
	for _, name := range res.Host.NS {
		fmt.Fprintln(r.w, "  ns", name)
	}
	for _, mx := range res.Host.MX {
		fmt.Fprintln(r.w, "  mx", mx.Pref, mx.Host)
	}
	for _, txt := range res.Host.TXT {
		fmt.Fprintf(r.w, "  txt %q\n", txt)
	}
}

func (r *Writer) endpoints(res *engine.Result) {
	if len(res.Observations) > 0 {
		rows := append([]engine.Observation(nil), res.Observations...)
		sort.SliceStable(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			if aAPI, bAPI := apiCandidate(a.RequestedURL, a.ContentType), apiCandidate(b.RequestedURL, b.ContentType); aAPI != bAPI {
				return aAPI
			}
			return a.RequestedURL < b.RequestedURL
		})
		table := tabwriter.NewWriter(r.w, 0, 0, 3, ' ', 0)
		fmt.Fprintln(table, "  outcome\tstatus\ttime\turl")
		for _, row := range rows {
			status, elapsed := "—", "—"
			if row.Outcome == "fetched" {
				status = fmt.Sprint(row.Status)
				elapsed = fmt.Sprintf("%d ms", row.ElapsedMS)
			}
			fmt.Fprintf(table, "  %s\t%s\t%s\t%s\n", row.Outcome, status, elapsed, row.RequestedURL)
		}
		_ = table.Flush()
		return
	}
	if res.Graph == nil || res.Graph.EndpointCount() == 0 {
		fmt.Fprintln(r.w, "no endpoints recorded.")
		return
	}
	for _, endpoint := range res.Graph.Endpoints() {
		fmt.Fprintln(r.w, " ", endpoint.String())
	}
}
