package report

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sort"
	"strconv"

	"github.com/projectakshith/netsniff/internal/finding"
	"strings"

	"github.com/projectakshith/netsniff/internal/engine"
)

// Explore lets a terminal user open sections of an already completed scan.
func (r *Writer) Explore(input io.Reader, res *engine.Result) error {
	reader := bufio.NewScanner(input)
	if err := r.overview(res); err != nil {
		return err
	}
	for {
		if _, err := fmt.Fprint(r.w, "\n[1] findings  [2] hosts & dns  [3] endpoints\n[4] http & tls  [5] coverage  [0] overview  [q] quit\nopen section › "); err != nil {
			return err
		}
		if !reader.Scan() {
			return reader.Err()
		}
		switch strings.ToLower(strings.TrimSpace(reader.Text())) {
		case "q", "quit":
			return nil
		case "0":
			if err := r.overview(res); err != nil {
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

func (r *Writer) overview(res *engine.Result) error {
	status := "http unavailable"
	if res.Page != nil && res.Page.Response != nil {
		status = fmt.Sprintf("http %d", res.Page.Response.Status)
	}
	_, err := fmt.Fprintf(r.w,
		"\n%s  %s\n%s\n\n  %d findings  ·  %d hosts  ·  %d endpoints\n  %d fetched   ·  %d failed ·  %d skipped ·  %d scan errors\n",
		r.colour(ansiBold, "scan overview"), status, res.Target.String(),
		res.Findings.Len(), res.Graph.HostCount(), res.Graph.EndpointCount(),
		res.Fetched, res.Failed, res.Skipped, len(res.Errors))
	return err
}

func (r *Writer) openSection(reader *bufio.Scanner, res *engine.Result, choice string) error {
	var body bytes.Buffer
	section := *r
	section.w = &body
	title := ""
	switch choice {
	case "1":
		return r.exploreFindings(reader, res)
	case "2":
		title = "hosts & dns"
		section.hosts(res)
	case "3":
		title = "endpoints"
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

func (r *Writer) exploreFindings(reader *bufio.Scanner, res *engine.Result) error {
	var findings []finding.Finding
	for _, item := range res.Findings.Sorted() {
		if item.Severity >= r.opt.MinimalSeverity {
			findings = append(findings, item)
		}
	}
	if len(findings) == 0 {
		_, err := fmt.Fprintln(r.w, "\nno findings at the selected severity.")
		return err
	}

	const pageSize = 10
	start := 0
	for {
		end := min(start+pageSize, len(findings))
		if _, err := fmt.Fprintf(r.w, "\nfindings  %d–%d of %d\n\n", start+1, end, len(findings)); err != nil {
			return err
		}
		for i, item := range findings[start:end] {
			if _, err := fmt.Fprintf(r.w, "  [%d] %-8s %s\n", start+i+1, item.Severity, item.Title); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprint(r.w, "\nenter a finding number · [n] next · [p] previous · [b] back › "); err != nil {
			return err
		}
		if !reader.Scan() {
			return reader.Err()
		}
		switch answer := strings.ToLower(strings.TrimSpace(reader.Text())); answer {
		case "", "b":
			return nil
		case "n":
			if end < len(findings) {
				start = end
			}
		case "p":
			start = max(0, start-pageSize)
		default:
			index, err := strconv.Atoi(answer)
			if err != nil || index < start+1 || index > end {
				continue
			}
			var body bytes.Buffer
			detail := *r
			detail.w = &body
			detail.opt.ShowEvidence = true
			detail.finding(findings[index-1], index)
			if _, err := io.Copy(r.w, &body); err != nil {
				return err
			}
		}
	}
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
	if res.Graph == nil || res.Graph.EndpointCount() == 0 {
		fmt.Fprintln(r.w, "no endpoints recorded.")
		return
	}
	for _, endpoint := range res.Graph.Endpoints() {
		fmt.Fprintln(r.w, " ", endpoint.String())
	}
}
