package report

import (
	"fmt"
	"io"
	"mime"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/projectakshith/netsniff/internal/engine"
)

func serverBox(w io.Writer, res *engine.Result) {
	status, banner, tls, addresses := "unavailable", "unreported", "—", "unresolved"
	if res.Page != nil && res.Page.Response != nil {
		resp := res.Page.Response
		status = fmt.Sprintf("%d · %d ms", resp.Status, resp.Duration.Milliseconds())
		if value := resp.Header("Server"); value != "" {
			banner = value
		}
		if resp.TLS != nil {
			tls = strings.ToLower(resp.TLS.VersionName()) + " · " + resp.TLS.Issuer
		}
	}
	if len(res.Host.IPs) > 0 {
		addresses = res.Host.IPs[0].String()
		if rest := len(res.Host.IPs) - 1; rest > 0 {
			addresses += fmt.Sprintf(" (+%d)", rest)
		}
	}

	const width = 58
	border := strings.Repeat("─", width+2)
	fmt.Fprintf(w, "\n  ╭%s╮\n", border)
	for _, row := range []string{
		"server details", "http    " + status, "server  " + banner,
		"ip      " + addresses, "tls     " + tls,
	} {
		line := displayLine(row, width)
		fmt.Fprintf(w, "  │ %-*s │\n", width, line)
	}
	fmt.Fprintf(w, "  ╰%s╯\n", border)
}

func overviewInventory(w io.Writer, res *engine.Result) {
	const preview = 3
	apis := apiObservations(res)
	fmt.Fprintf(w, "\n  api candidates (%d)\n", len(apis))
	for _, entry := range apis[:min(preview, len(apis))] {
		status := entry.Outcome
		if entry.Status > 0 {
			status = fmt.Sprint(entry.Status)
		}
		fmt.Fprintf(w, "  %-10s %s\n", status, displayLine(entry.RequestedURL, 60))
	}
	if more := len(apis) - preview; more > 0 {
		fmt.Fprintf(w, "  +%d more · [3] api & endpoints\n", more)
	}
	sub := res.Subdomains
	if sub == nil {
		return
	}
	fmt.Fprintf(w, "\n  subdomains (%d discovered · %d resolved)\n", sub.Discovered, sub.Resolved)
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
				status += fmt.Sprintf(" (+%d)", rest)
			}
		}
		fmt.Fprintf(w, "  %-31s %s\n", displayLine(host.Name, 31), status)
		shown++
		if shown == preview {
			break
		}
	}
	if more := sub.Discovered - shown; more > 0 {
		fmt.Fprintf(w, "  +%d more · [2] hosts & dns\n", more)
	}
}

func apiObservations(res *engine.Result) []engine.Observation {
	var entries []engine.Observation
	seen := make(map[string]bool)
	for _, item := range res.Observations {
		seen[item.RequestedURL] = true
		if apiCandidate(item.RequestedURL, item.ContentType) {
			entries = append(entries, item)
		}
	}
	if res.Graph == nil {
		return entries
	}
	for _, endpoint := range res.Graph.Endpoints() {
		value := endpoint.String()
		if !seen[value] && apiCandidate(value, "") {
			entries = append(entries, engine.Observation{RequestedURL: value, Outcome: "discovered"})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if aFetched, bFetched := a.Status != 0, b.Status != 0; aFetched != bFetched {
			return aFetched
		}
		return a.RequestedURL < b.RequestedURL
	})
	return entries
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
