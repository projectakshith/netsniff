package asset

import "sort"

// Deterministic ordering exists so every report, fingerprint and golden test
// sees the same sequence regardless of map iteration order. Go randomises map
// ordering; without this, output diffs are noise.

func sortHosts(hs []Host) {
	sort.Slice(hs, func(i, j int) bool { return hs[i].Name < hs[j].Name })
}

func sortEndpoints(es []Endpoint) {
	sort.Slice(es, func(i, j int) bool { return es[i].Key() < es[j].Key() })
}
