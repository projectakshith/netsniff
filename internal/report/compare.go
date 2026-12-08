package report

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"

	"github.com/projectakshith/netsniff/internal/asset"
)

type baseline struct {
	Errors     []string `json:"errors"`
	Subdomains *struct {
		CoverageNote string   `json:"coverage_note"`
		Unknown      []string `json:"unknown"`
		Unchecked    []string `json:"unchecked"`
	} `json:"subdomains"`
	SchemaVersion int          `json:"schema_version"`
	Target        string       `json:"target"`
	Hosts         []asset.Host `json:"hosts"`
	Endpoints     []string     `json:"endpoints"`
	Findings      []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Asset struct {
			URL string `json:"url"`
		} `json:"asset"`
	} `json:"findings"`
	Page    *responseSummary `json:"page"`
	Failed  int              `json:"failed"`
	Skipped int              `json:"skipped"`
}

func readBaseline(path string) (baseline, error) {
	var data baseline
	file, err := os.Open(path)
	if err != nil {
		return data, err
	}
	defer file.Close()

	const maxReportSize = 64 << 20
	body, err := io.ReadAll(io.LimitReader(file, maxReportSize+1))
	if err != nil {
		return data, fmt.Errorf("%s: %w", path, err)
	}
	if len(body) > maxReportSize {
		return data, fmt.Errorf("%s exceeds 64 MiB", path)
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return data, fmt.Errorf("%s: %w", path, err)
	}
	if data.SchemaVersion != 1 || data.Target == "" || data.Hosts == nil ||
		data.Endpoints == nil || data.Findings == nil {
		return data, fmt.Errorf("%s: expected a version 1 netsniff report", path)
	}
	return data, nil
}

// CompareFiles reports differences between two saved scans of the same target.
func CompareFiles(w io.Writer, beforePath, afterPath string) error {
	before, err := readBaseline(beforePath)
	if err != nil {
		return err
	}
	after, err := readBaseline(afterPath)
	if err != nil {
		return err
	}
	if before.Target != after.Target {
		return fmt.Errorf("targets differ (%q and %q)", before.Target, after.Target)
	}
	return compare(w, before, after)
}

func compare(w io.Writer, before, after baseline) error {
	var output []string
	output = append(output, fmt.Sprintf("changes for %q", after.Target))
	if limitedCoverage(before) || limitedCoverage(after) {
		output = append(output, "coverage was limited in at least one report. missing observations may still exist.")
	}
	start := len(output)
	for _, group := range []struct {
		label string
		old   map[string]string
		new   map[string]string
	}{
		{"host", hostLabels(before.Hosts), hostLabels(after.Hosts)},
		{"endpoint", endpointLabels(before.Endpoints), endpointLabels(after.Endpoints)},
		{"finding", findingLabels(before), findingLabels(after)},
	} {
		for _, key := range slices.Sorted(maps.Keys(group.new)) {
			if _, exists := group.old[key]; !exists {
				output = append(output, fmt.Sprintf("+ %s %q", group.label, group.new[key]))
			}
		}
		for _, key := range slices.Sorted(maps.Keys(group.old)) {
			if _, exists := group.new[key]; !exists {
				output = append(output, fmt.Sprintf("- %s no longer observed %q", group.label, group.old[key]))
			}
		}
	}
	oldHosts := make(map[string]asset.Host, len(before.Hosts))
	for _, host := range before.Hosts {
		oldHosts[host.Name] = host
	}
	for _, host := range after.Hosts {
		if previous, exists := oldHosts[host.Name]; exists && !reflect.DeepEqual(previous, host) {
			output = append(output, fmt.Sprintf("~ dns changed for %q (ips %s → %s)", host.Name, joinAddrs(previous), joinAddrs(host)))
		}
	}
	if before.Page != nil && after.Page != nil {
		if before.Page.Status != after.Page.Status {
			output = append(output, fmt.Sprintf("~ http status %d → %d", before.Page.Status, after.Page.Status))
		}
		if !reflect.DeepEqual(before.Page.TLS, after.Page.TLS) {
			output = append(output, "~ tls details changed")
		}
	}
	if len(output) == start {
		output = append(output, "no changes in compared observations.")
	}
	for _, line := range output {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

func limitedCoverage(data baseline) bool {
	if data.Failed+data.Skipped+len(data.Errors) > 0 {
		return true
	}
	subdomains := data.Subdomains
	return subdomains != nil && (subdomains.CoverageNote != "" || len(subdomains.Unknown)+len(subdomains.Unchecked) > 0)
}

func hostLabels(hosts []asset.Host) map[string]string {
	out := make(map[string]string, len(hosts))
	for _, host := range hosts {
		out[host.Name] = host.Name
	}
	return out
}

func endpointLabels(endpoints []string) map[string]string {
	out := make(map[string]string, len(endpoints))
	for _, endpoint := range endpoints {
		out[endpoint] = endpoint
	}
	return out
}

func findingLabels(data baseline) map[string]string {
	out := make(map[string]string, len(data.Findings))
	for _, finding := range data.Findings {
		out[finding.ID] = finding.Title + " at " + finding.Asset.URL
	}
	return out
}
