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
	if res.Page != nil && res.Page.Response != nil && res.Page.Response.RedirectBlocked {
		fmt.Fprintf(r.w, "    %s  %s\n", r.colour(ansiYellow, "blocked redirect"),
			displayLine(res.Page.Response.RedirectDestination, 56))
	}
}

type endpointRow struct {
	kind string
	data engine.Observation
}

func (r *Writer) overviewEndpoints(res *engine.Result) {
	inventory := classifyEndpoints(res)
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "api"),
		r.colour(ansiDim, fmt.Sprintf("candidates %d · docs %d", len(inventory.api), len(inventory.docs))))
	var apiRows []endpointRow
	for _, entry := range inventory.api[:min(3, len(inventory.api))] {
		apiRows = append(apiRows, endpointRow{"api", entry})
	}
	if len(inventory.docs) > 0 {
		apiRows = append(apiRows, endpointRow{"docs", inventory.docs[0]})
	}
	r.overviewEndpointTable(res, apiRows, len(inventory.api)+len(inventory.docs), "[6] api")

	var routeRows []endpointRow
	for _, entry := range inventory.routes {
		if entry.RequestedURL != res.Target.String() && len(routeRows) < 3 {
			routeRows = append(routeRows, endpointRow{"route", entry})
		}
	}
	otherRoutes := len(inventory.routes)
	for _, entry := range inventory.routes {
		if entry.RequestedURL == res.Target.String() {
			otherRoutes--
			break
		}
	}
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "other routes"),
		r.colour(ansiDim, fmt.Sprintf("%d observed", otherRoutes)))
	r.overviewEndpointTable(res, routeRows, otherRoutes, "[3] routes")
	if len(inventory.assets) > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, fmt.Sprintf("static assets %d · [7] assets", len(inventory.assets))))
	}
}

func (r *Writer) overviewEndpointTable(res *engine.Result, rows []endpointRow, total int, section string) {
	if len(rows) == 0 {
		fmt.Fprintln(r.w, r.colour(ansiDim, "    none observed"))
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
	if remaining := total - len(rows); remaining > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, fmt.Sprintf("+%d more · %s", remaining, section)))
	}
}

func (r *Writer) overviewSubdomains(res *engine.Result) {
	const preview = 3
	sub := res.Subdomains
	if sub == nil {
		return
	}
	status := fmt.Sprintf("%d resolved / %d discovered", sub.Resolved, sub.Discovered)
	statusColour := ansiDim
	if sub.DiscoveryError != "" {
		statusColour = ansiYellow
		if sub.Discovered == 0 {
			status = "discovery unavailable"
		} else {
			status += " · partial"
		}
	} else if sub.CoverageNote != "" && sub.Discovered == 0 {
		status = "fallback returned no names"
		statusColour = ansiYellow
	}
	fmt.Fprintf(r.w, "\n  %s  %s\n", r.colour(ansiBold, "subdomains"), r.colour(statusColour, status))
	if sub.Discovered > 0 && len(sub.Sources) > 0 {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, "sources  "+strings.Join(sub.Sources, ", ")))
	}
	if sub.DiscoveryError != "" {
		for _, providerError := range strings.Split(sub.DiscoveryError, "\n") {
			fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, displayLine(providerError, 72)))
		}
	} else if sub.CoverageNote != "" {
		fmt.Fprintf(r.w, "    %s\n", r.colour(ansiDim, "limited fallback · details in [5] coverage"))
	}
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

type endpointInventory struct {
	api, docs, routes, assets []engine.Observation
}

func classifyEndpoints(res *engine.Result) endpointInventory {
	entries := append([]engine.Observation(nil), res.Observations...)
	seen := make(map[string]bool, len(entries))
	for _, item := range entries {
		seen[item.RequestedURL] = true
	}
	if res.Graph != nil {
		for _, endpoint := range res.Graph.Endpoints() {
			value := endpoint.String()
			if !seen[value] {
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
	var inventory endpointInventory
	for _, item := range entries {
		switch {
		case apiDocumentation(item.RequestedURL):
			inventory.docs = append(inventory.docs, item)
		case isStaticAsset(item.RequestedURL, item.ContentType):
			inventory.assets = append(inventory.assets, item)
		case apiCandidate(item.RequestedURL, item.ContentType):
			inventory.api = append(inventory.api, item)
		default:
			inventory.routes = append(inventory.routes, item)
		}
	}
	return inventory
}

func isStaticAsset(raw, contentType string) bool {
	kind, _, _ := mime.ParseMediaType(contentType)
	major, _, _ := strings.Cut(kind, "/")
	switch major {
	case "image", "font", "audio", "video":
		return true
	}
	switch kind {
	case "text/css", "text/javascript", "application/javascript", "application/wasm",
		"application/font-woff", "application/manifest+json":
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".css", ".js", ".mjs", ".wasm", ".map", ".png", ".apng", ".jpg", ".jpeg", ".webp",
		".gif", ".svg", ".ico", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".webmanifest",
		".mp3", ".wav", ".mp4", ".webm":
		return true
	}
	return false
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
