package enumerate

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestFindPreservesNamesWhenVerificationIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	source := StaticSource{Names_: []string{"a.example.com", "B.example.com.", "badexample.com", "a.example.com"}}
	result, err := New(nil, source, Options{MaxCandidates: 1}).Find(ctx, "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want cancellation", err)
	}
	if result.Discovered != 2 || !slices.Equal(result.Unchecked, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("incomplete inventory: %+v", result)
	}
}
