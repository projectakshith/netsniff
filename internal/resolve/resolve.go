// Package resolve turns a hostname into the facts a recon report needs:
// addresses, canonical name, nameservers, mail exchangers and TXT records.
//
// Every lookup is best-effort and independently failed. A host with no MX
// records is normal, not an error, so a partial answer is returned with the
// lookups that did succeed. Only a total failure to resolve any address is
// reported as an error, because that is the one result that makes the rest of
// the picture meaningless.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectakshith/netsniff/internal/asset"
)

// DefaultTimeout bounds a single resolver call.
const DefaultTimeout = 5 * time.Second

// Resolver performs DNS lookups. Safe for concurrent use.
type Resolver struct {
	// Resolver overrides the system resolver. Nil means net.DefaultResolver.
	Resolver *net.Resolver
	// Timeout bounds each individual lookup.
	Timeout time.Duration
}

// New returns a Resolver with sensible defaults.
func New() *Resolver {
	return &Resolver{Timeout: DefaultTimeout}
}

func (r *Resolver) resolver() *net.Resolver {
	if r.Resolver != nil {
		return r.Resolver
	}
	return net.DefaultResolver
}

func (r *Resolver) timeout() time.Duration {
	if r.Timeout <= 0 {
		return DefaultTimeout
	}
	return r.Timeout
}

// withTimeout derives a bounded context for one lookup.
func (r *Resolver) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, r.timeout())
}

// Resolve gathers every DNS fact about hostname.
//
// Lookups run concurrently because they are independent round trips; doing
// them serially makes a scan feel broken on a slow resolver.
//
// An error is returned only when the host has no addresses at all. Callers
// should still inspect the returned Host on error, since partial data (NS, MX)
// may be present.
func (r *Resolver) Resolve(ctx context.Context, hostname string) (asset.Host, error) {
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" {
		return asset.Host{}, errors.New("resolve: empty hostname")
	}

	host := asset.Host{Name: hostname}

	// Each field is written by exactly one goroutine, so no lock is needed.
	// Different goroutines never touch the same field.
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		host.IPs = r.lookupIPs(ctx, hostname)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		host.CNAME = r.lookupCNAME(ctx, hostname)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		host.NS = r.lookupNS(ctx, hostname)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		host.MX = r.lookupMX(ctx, hostname)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		host.TXT = r.lookupTXT(ctx, hostname)
	}()

	wg.Wait()

	if !host.Resolved() {
		return host, fmt.Errorf("resolve: %q has no A/AAAA records", hostname)
	}
	return host, nil
}

// lookupIPs returns sorted, de-duplicated addresses.
func (r *Resolver) lookupIPs(ctx context.Context, hostname string) []netip.Addr {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	addrs, err := r.resolver().LookupNetIP(cctx, "ip", hostname)
	if err != nil {
		return nil
	}

	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			if _, dup := seen[a]; dup {
				continue
			}
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}

	// IPv4 first, then IPv6, each numerically sorted: stable across runs so
	// reports diff cleanly.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Less(out[j])
	})
	return out
}

// lookupCNAME returns the canonical name when it differs from the query.
func (r *Resolver) lookupCNAME(ctx context.Context, hostname string) string {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	cname, err := r.resolver().LookupCNAME(cctx, hostname)
	if err != nil {
		return ""
	}
	cname = strings.TrimSuffix(strings.ToLower(cname), ".")
	// LookupCNAME returns the input unchanged when there is no aliasing.
	if cname == hostname {
		return ""
	}
	return cname
}

// lookupNS returns the authoritative nameservers.
func (r *Resolver) lookupNS(ctx context.Context, hostname string) []string {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	nss, err := r.resolver().LookupNS(cctx, hostname)
	if err != nil {
		return nil
	}

	out := make([]string, 0, len(nss))
	for _, ns := range nss {
		// A nameserver reaches into a package that may be nil.
		if ns == nil {
			continue
		}
		out = append(out, strings.TrimSuffix(strings.ToLower(ns.Host), "."))
	}
	sort.Strings(out)
	return dedupeStrings(out)
}

// lookupMX returns mail exchangers ordered by preference.
func (r *Resolver) lookupMX(ctx context.Context, hostname string) []asset.MailExchange {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	mxs, err := r.resolver().LookupMX(cctx, hostname)
	if err != nil {
		return nil
	}

	out := make([]asset.MailExchange, 0, len(mxs))
	for _, mx := range mxs {
		if mx == nil {
			continue
		}
		out = append(out, asset.MailExchange{
			Host: strings.TrimSuffix(strings.ToLower(mx.Host), "."),
			Pref: mx.Pref,
		})
	}
	return out
}

// lookupTXT returns TXT records with their segments joined.
func (r *Resolver) lookupTXT(ctx context.Context, hostname string) []string {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	records, err := r.resolver().LookupTXT(cctx, hostname)
	if err != nil {
		return nil
	}

	out := make([]string, 0, len(records))
	for _, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		out = append(out, rec)
	}
	sort.Strings(out)
	return dedupeStrings(out)
}

// dedupeStrings removes duplicates from a sorted slice.
func dedupeStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// Has checks whether a subdomain resolves. Used by enumeration, where a
// non-resolving name is the expected case and must not be an error.
func (r *Resolver) Has(ctx context.Context, hostname string) ([]netip.Addr, bool) {
	cctx, cancel := r.withTimeout(ctx)
	defer cancel()

	addrs, err := r.resolver().LookupNetIP(cctx, "ip", hostname)
	if err != nil || len(addrs) == 0 {
		return nil, false
	}

	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Less(out[j])
	})
	return out, true
}
