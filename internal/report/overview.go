package report

import (
	"fmt"
	"mime"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/projectakshith/netsniff/internal/engine"
)

func (r *Writer) serverBox(res *engine.Result) {
	status, banner, tls, address := "unavailable", "unreported", "—", "unresolved"
	if res.Page != nil && res.Page.Response != nil {
		resp := res.Page.Response
		status = fmt.Sprintf("%d · %d ms", resp.Status, resp.Duration.Milliseconds())
		if value := resp.Header("Server"); value != "" {
			banner = value
		}
		if resp.TLS != nil {
			tls = strings.ToLower(resp.TLS.VersionName())
		}
	}
	if len(res.Host.IPs) > 0 {
		address = res.Host.IPs[0].String()
		if rest := len(res.Host.IPs) - 1; rest > 0 {
			address += fmt.Sprintf(" +%d", rest)
		}
	}
	const left, right = 25, 31
	fmt.Fprintf(r.w, "  %s %s %s\n",
		r.colour(ansiDim, "╭─"), r.colour(ansiBold, "server"),
		r.colour(ansiDim, strings.Repeat("─", left+right-5)+"╮"))
	for _, row := range [][2]string{
		{"http  " + status, tls},
		{"via   " + banner, "dns ip  " + address},
	} {
		fmt.Fprintf(r.w, "  %s %-*s  %-*s %s\n",
			r.colour(ansiDim, "│"), left, displayLine(row[0], left),
			right, displayLine(row[1], right), r.colour(ansiDim, "│"))
	}
	fmt.Fprintf(r.w, "  %s\n", r.colour(ansiDim, "╰"+strings.Repeat("─", left+right+4)+"╯"))
}

func (r *Writer) overviewEndpoints(res *engine.Result) {
	apis, docs := apiInventory(res)
	type row struct {
		kind string
		data engine.Observation
	}
	var rows []row
	seen := make(map[string]bool)
	for _, group := range []struct {
		label string
		limit int
		items []engine.Observation
	}{{"api", 3, apis}, {"docs", 1, docs}} {
		for i, item := range group.items {
			seen[item.RequestedURL] = true
			if i < group.limit {
				rows = append(rows, row{group.label, item})
			}
		}
	}
	others := append([]engine.Observation(nil), res.Observations...)
	sort.SliceStable(others, func(i, j int) bool {
		a, b := others[i], others[j]
		if aFetched, bFetched := a.Status != 0, b.Status != 0; aFetched != bFetched {
			return aFetched
		}
		return a.RequestedURL < b.RequestedURL
	})
	for _, item := range others {
		if seen[item.RequestedURL] || item.RequestedURL == res.Target.String() {
			continue
		}
		seen[item.RequestedURL] = true
		if len(rows) < 6 {
			rows = append(rows, row{"other", item})
		}
	}
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "endpoints"),
		r.colour(ansiDim, fmt.Sprintf("%d api candidates · %d docs", len(apis), len(docs))))
	if len(rows) == 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, "no additional endpoints observed"))
		return
	}
	header := fmt.Sprintf("    %-36s %-6s %-10s %s", "route", "type", "status", "time")
	fmt.Fprintln(r.w, r.colour(ansiDim, header))
	for _, entry := range rows {
		status, elapsed := entry.data.Outcome, "—"
		if entry.data.Status > 0 {
			status = fmt.Sprint(entry.data.Status)
			elapsed = fmt.Sprintf("%d ms", entry.data.ElapsedMS)
		}
		fmt.Fprintf(r.w, "    %-36s %-6s %-10s %s\n",
			displayLine(overviewURL(res, entry.data.RequestedURL), 36), entry.kind, status, elapsed)
	}
	if remaining := len(seen) - len(rows); remaining > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, fmt.Sprintf("+%d more in endpoints", remaining)))
	}
}

func (r *Writer) overviewSubdomains(res *engine.Result) {
	const preview = 3
	sub := res.Subdomains
	if sub == nil {
		return
	}
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "subdomains"),
		r.colour(ansiDim, fmt.Sprintf("%d resolved / %d discovered", sub.Resolved, sub.Discovered)))
	domain := strings.ToLower(strings.TrimSuffix(sub.Domain, "."))
	shown := 0
	for _, host := range res.Graph.Hosts() {
		if domain == "" || !strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host.Name, ".")), "."+domain) {
			continue
		}
		status := "no addresses"
		if len(host.IPs) > 0 {
			status = host.IPs[0].String()
			if rest := len(host.IPs) - 1; rest > 0 {
				status += fmt.Sprintf(" +%d", rest)
			}
		}
		if shown == 0 {
			fmt.Fprintln(r.w, r.colour(ansiDim, fmt.Sprintf("    %-40s %s", "hostname", "dns address")))
		}
		fmt.Fprintf(r.w, "    %-40s %s\n", displayLine(host.Name, 40), status)
		shown++
		if shown == preview {
			break
		}
	}
	if more := sub.Discovered - shown; more > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, fmt.Sprintf("+%d more in dns", more)))
	}
}

func overviewURL(res *engine.Result, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || res.Target.URL == nil || u.Host != res.Target.URL.Host ||
		u.Scheme != res.Target.URL.Scheme || u.User != nil {
		return raw
	}
	return u.RequestURI()
}

func apiInventory(res *engine.Result) (routes, docs []engine.Observation) {
	var entries []engine.Observation
	seen := make(map[string]bool)
	for _, item := range res.Observations {
		seen[item.RequestedURL] = true
		if apiDocumentation(item.RequestedURL) || apiCandidate(item.RequestedURL, item.ContentType) {
			entries = append(entries, item)
		}
	}
	if res.Graph != nil {
		for _, endpoint := range res.Graph.Endpoints() {
			value := endpoint.String()
			if !seen[value] && (apiDocumentation(value) || apiCandidate(value, "")) {
				entries = append(entries, engine.Observation{RequestedURL: value, Outcome: "discovered"})
			}
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if aFetched, bFetched := a.Status != 0, b.Status != 0; aFetched != bFetched {
			return aFetched
		}
		return a.RequestedURL < b.RequestedURL
	})
	for _, item := range entries {
		if apiDocumentation(item.RequestedURL) {
			docs = append(docs, item)
		} else {
			routes = append(routes, item)
		}
	}
	return routes, docs
}

func apiDocumentation(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	value := strings.ToLower(u.Path)
	switch path.Base(value) {
	case "openapi.json", "openapi.yaml", "openapi.yml", "swagger.json", "swagger.yaml", "swagger.yml", "api-docs":
		return true
	}
	if strings.HasPrefix(value, "/docs/") || strings.HasPrefix(value, "/documentation/") ||
		strings.HasPrefix(value, "/reference/") {
		return apiCandidate(raw, "")
	}
	return false
}

func apiCandidate(raw, contentType string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	for i, segment := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		segment = strings.ToLower(segment)
		switch segment {
		case "api", "apis", "graphql", "rest":
			return true
		}
		if i == 0 && strings.HasPrefix(segment, "v") {
			if _, err := strconv.ParseUint(segment[1:], 10, 16); err == nil {
				return true
			}
		}
	}
	kind, _, _ := mime.ParseMediaType(contentType)
	return path.Ext(u.Path) == "" && (kind == "application/json" || strings.HasSuffix(kind, "+json"))
}

func displayLine(value string, limit int) string {
	value = strings.Map(func(ch rune) rune {
		if ch < ' ' || ch == 127 {
			return ' '
		}
		return ch
	}, value)
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return value
}
