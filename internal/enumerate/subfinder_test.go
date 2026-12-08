package enumerate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSubfinderCommandKeepsPartialPassiveResults(t *testing.T) {
	script := filepath.Join(t.TempDir(), "subfinder")
	const fixture = `#!/bin/sh
[ "$#" -eq 6 ] && [ "$1" = "-silent" ] && [ "$2" = "-duc" ] &&
[ "$3" = "-d" ] && [ "$4" = "example.com" ] &&
[ "$5" = "-es" ] && [ "$6" = "crtsh,certspotter" ] || exit 91
printf 'api.example.com\npartial'
exit 1
`
	if err := os.WriteFile(script, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	names, err := (Subfinder{executable: script}).Names(context.Background(), "example.com")
	if err == nil || !slices.Equal(names, []string{"api.example.com"}) {
		t.Fatalf("names %v, error %v", names, err)
	}
}

type sourceFunc func(context.Context, string) ([]string, error)

func (s sourceFunc) Names(ctx context.Context, domain string) ([]string, error) {
	return s(ctx, domain)
}

func TestFinderMergesFallbackNamesAfterProviderFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := errors.New("provider failed")
	finder := New(nil, StaticSource{Names_: []string{"a.example.com"}, Err: upstream}, Options{
		AdditionalFallback: sourceFunc(func(_ context.Context, domain string) ([]string, error) {
			if domain != "example.com" {
				t.Fatalf("unexpected domain %q", domain)
			}
			cancel() // Stop before DNS verification, keeping the test offline.
			return []string{"A.example.com", "b.example.com", "unrelated.net"}, nil
		}),
	})
	res, err := finder.Find(ctx, "example.com")
	if !errors.Is(err, upstream) || res.Discovered != 2 ||
		!slices.Equal(res.Unchecked, []string{"a.example.com", "b.example.com"}) ||
		!slices.Equal(res.Sources, []string{"subfinder"}) {
		t.Fatalf("result %+v, error %v", res, err)
	}
}

func TestFinderSkipsSubfinderWhenCertificateDiscoverySucceeds(t *testing.T) {
	finder := New(nil, StaticSource{}, Options{
		AdditionalFallback: sourceFunc(func(context.Context, string) ([]string, error) {
			t.Fatal("subfinder ran after a successful lookup")
			return nil, nil
		}),
	})
	if _, err := finder.Find(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestFinderRunsFallbackProvidersInParallel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	certStarted, subfinderStarted := make(chan struct{}), make(chan struct{})
	certOverlap, subfinderOverlap := make(chan bool, 1), make(chan bool, 1)
	finder := New(nil, fallbackSource{
		primary: StaticSource{Err: errors.New("crt.sh unavailable")},
		secondary: sourceFunc(func(ctx context.Context, _ string) ([]string, error) {
			close(certStarted)
			select {
			case <-subfinderStarted:
				certOverlap <- true
			case <-ctx.Done():
				certOverlap <- false
			}
			return nil, errors.New("Cert Spotter unavailable")
		}),
	}, Options{AdditionalFallback: sourceFunc(func(ctx context.Context, _ string) ([]string, error) {
		close(subfinderStarted)
		select {
		case <-certStarted:
			subfinderOverlap <- true
		case <-ctx.Done():
			subfinderOverlap <- false
		}
		return nil, errors.New("subfinder unavailable")
	})})
	result, err := finder.Find(ctx, "example.com")
	if err == nil || len(result.Sources) != 0 {
		t.Fatalf("unexpected discovery result: %+v, %v", result, err)
	}
	certConcurrent := <-certOverlap
	select {
	case subfinderConcurrent := <-subfinderOverlap:
		if !certConcurrent || !subfinderConcurrent {
			t.Fatal("fallback providers did not overlap")
		}
	default:
		t.Fatal("Subfinder did not run")
	}
}
