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

func (r *Writer) overviewInventory(res *engine.Result) {
	const preview = 3
	apis, docs := apiInventory(res)
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "api candidates"), r.colour(ansiDim, fmt.Sprint(len(apis))))
	if len(apis) == 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, "none observed"))
	}
	for _, entry := range apis[:min(preview, len(apis))] {
		status := entry.Outcome
		if entry.Status > 0 {
			status = fmt.Sprint(entry.Status)
		}
		fmt.Fprintf(r.w, "    %-40s %s\n", displayLine(overviewURL(res, entry.RequestedURL), 40), status)
	}
	if len(docs) > 0 {
		fmt.Fprintf(r.w, "    %-40s %s\n", displayLine(overviewURL(res, docs[0].RequestedURL), 40),
			r.colour(ansiDim, fmt.Sprintf("docs · %d", len(docs))))
	}
	if more := len(apis) - preview; more > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, fmt.Sprintf("+%d more in endpoints", more)))
	}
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
