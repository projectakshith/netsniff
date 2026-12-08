package main

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProgressPlainOutputHandlesConcurrentStages(t *testing.T) {
	var out bytes.Buffer
	progress := newScanProgress(&out, "example.com", false)
	var wg sync.WaitGroup
	for stage := httpStage; stage < stageCount; stage++ {
		wg.Go(func() {
			progress.start(stage)
			progress.finish(stage, "ok", "complete")
		})
	}
	wg.Wait()
	progress.close()

	got := out.String()
	for _, want := range []string{"netsniff", "target  example.com", "http & tls", "dns", "subdomains"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "Every response tells a story.") || strings.Count(got, "run") != 3 || strings.Count(got, "complete") != 3 || strings.Contains(got, "\x1b") {
		t.Fatalf("unexpected progress output: %q", got)
	}
}

func TestProgressShowsLiveEndpointCount(t *testing.T) {
	var out bytes.Buffer
	p := &scanProgress{out: &out, terminal: true, started: time.Now()}
	p.start(httpStage)
	p.start(dnsStage)
	p.endpoints(3, 12)
	p.draw('⠋')
	if got := out.String(); !strings.Contains(got, "http & tls 3/12 · dns") {
		t.Fatalf("unexpected active stages: %q", got)
	}
}

func TestTerminalProgressPublishesReadyResultsWhileAnotherStageRuns(t *testing.T) {
	var out bytes.Buffer
	p := &scanProgress{out: &out, terminal: true, started: time.Now()}
	p.start(httpStage)
	p.start(dnsStage)
	p.start(subdomainStage)
	p.ready("target", "http 200 · 35 ms")
	p.finish(dnsStage, "ok", "192.0.2.1 · 1 ip")
	p.finish(httpStage, "ok", "6 fetched")
	p.draw('⠋')
	text := out.String()
	for _, want := range []string{"http 200 · 35 ms", "192.0.2.1", "6 fetched", "⠋"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	if !strings.Contains(strings.Split(text, "\n")[3], "subdomains") {
		t.Fatalf("subdomains was no longer shown as active: %q", text)
	}
}
