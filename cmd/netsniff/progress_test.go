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
			progress.finish(stage, "OK", "complete")
		})
	}
	wg.Wait()
	progress.close()

	got := out.String()
	for _, want := range []string{"NETSNIFF", "Every response tells a story.", "Target  example.com", "HTTP & TLS", "DNS", "Subdomains"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Count(got, "RUN") != 3 || strings.Count(got, "complete") != 3 || strings.Contains(got, "\x1b") {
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
	if got := out.String(); !strings.Contains(got, "HTTP & TLS 3/12 · DNS") {
		t.Fatalf("unexpected active stages: %q", got)
	}
}
